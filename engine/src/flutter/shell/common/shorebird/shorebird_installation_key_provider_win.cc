// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#include "flutter/shell/common/shorebird/shorebird_installation_key_provider.h"

// Wincrypt defines macros with some of the same names as BoringSSL types.
#include "openssl/rand.h"
#include "openssl/sha.h"

#include <windows.h>

#include <aclapi.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <sddl.h>
#include <shlobj.h>
#include <tbs.h>
#include <wincrypt.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <string_view>
#include <utility>
#include <vector>

namespace flutter::shorebird {
namespace {

constexpr char kMarkerDomain[] = "open-shorebird.installation-marker.v3:";
constexpr wchar_t kMarkerFile[] = L"identity.dpapi";
constexpr size_t kAliasSize = 32;
constexpr size_t kMaxProtectedSize = 16384;
constexpr size_t kMaxClearSize = 512;

using Alias = std::array<uint8_t, kAliasSize>;

enum class Provider : uint8_t { kPlatform = 1, kSoftware = 2 };

struct Marker {
  Provider provider = Provider::kPlatform;
  Alias alias{};
  InstallationPublicPoint point{};
};

struct CloseHandleDeleter {
  void operator()(HANDLE handle) const { CloseHandle(handle); }
};
using File = std::unique_ptr<void, CloseHandleDeleter>;

File TakeFile(HANDLE handle) {
  return File(handle == INVALID_HANDLE_VALUE ? nullptr : handle);
}

struct LocalFreeDeleter {
  void operator()(void* memory) const { LocalFree(memory); }
};
using LocalMemory = std::unique_ptr<void, LocalFreeDeleter>;

struct CoTaskMemFreeDeleter {
  void operator()(wchar_t* memory) const { CoTaskMemFree(memory); }
};
using KnownFolderPath = std::unique_ptr<wchar_t, CoTaskMemFreeDeleter>;

class CngObject {
 public:
  CngObject() = default;
  ~CngObject() {
    if (handle_) {
      NCryptFreeObject(handle_);
    }
  }

  CngObject(const CngObject&) = delete;
  CngObject& operator=(const CngObject&) = delete;

  NCRYPT_HANDLE get() const { return handle_; }
  NCRYPT_HANDLE* receive() { return &handle_; }

  void DeleteCreatedKey() {
    if (handle_ && NCryptDeleteKey(handle_, NCRYPT_SILENT_FLAG) == ERROR_SUCCESS) {
      handle_ = 0;
    }
  }

 private:
  NCRYPT_HANDLE handle_ = 0;
};

struct CngInstallation {
  CngObject provider;
  CngObject key;
};

struct DpapiOutput {
  ~DpapiOutput() {
    if (blob.pbData) {
      CleanseInstallationSecret(blob.pbData, blob.cbData);
      LocalFree(blob.pbData);
    }
  }
  DATA_BLOB blob{};
};

struct ClearRecord {
  ~ClearRecord() { CleanseInstallationSecret(bytes.data(), bytes.size()); }
  std::array<uint8_t, kMaxClearSize> bytes{};
};

std::string Hex(const uint8_t* data, size_t size) {
  constexpr char kDigits[] = "0123456789abcdef";
  std::string hex;
  hex.reserve(2 * size);
  for (size_t i = 0; i < size; ++i) {
    hex.push_back(kDigits[data[i] >> 4]);
    hex.push_back(kDigits[data[i] & 15]);
  }
  return hex;
}

std::string ScopeHash(std::string_view scope) {
  std::array<uint8_t, SHA256_DIGEST_LENGTH> digest{};
  SHA256(reinterpret_cast<const uint8_t*>(scope.data()), scope.size(),
         digest.data());
  return Hex(digest.data(), digest.size());
}

std::wstring WidenAscii(const std::string& value) {
  return {value.begin(), value.end()};
}

bool ValidHandle(std::string_view handle) {
  return handle.size() == 64 &&
         handle.find_first_not_of("0123456789abcdef") == handle.npos;
}

class PrivateSecurity {
 public:
  bool Initialize() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
      return false;
    }
    File token_handle(token);
    DWORD size = 0;
    GetTokenInformation(token_handle.get(), TokenUser, nullptr, 0, &size);
    if (size == 0 || size > 4096) {
      return false;
    }
    token_buffer_.resize(size);
    if (!GetTokenInformation(token_handle.get(), TokenUser,
                             token_buffer_.data(), size, &size)) {
      return false;
    }
    user_ = reinterpret_cast<TOKEN_USER*>(token_buffer_.data())->User.Sid;
    wchar_t* sid_text = nullptr;
    if (!ConvertSidToStringSidW(user_, &sid_text)) {
      return false;
    }
    LocalMemory sid_owner(sid_text);
    const std::wstring sid(sid_text);
    // The protected DACL admits just the owner and the OS account.
    const std::wstring sddl =
        L"O:" + sid + L"D:P(A;;FA;;;SY)(A;;FA;;;" + sid + L")";
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) {
      return false;
    }
    descriptor_.reset(sd);
    attributes_.lpSecurityDescriptor = descriptor_.get();
    return true;
  }

  SECURITY_ATTRIBUTES* attributes() { return &attributes_; }

  bool IsPrivate(HANDLE handle) const {
    PSID owner = nullptr;
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetSecurityInfo(handle, SE_FILE_OBJECT,
                        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &owner, nullptr, &acl, nullptr, &sd) != ERROR_SUCCESS) {
      return false;
    }
    LocalMemory sd_owner(sd);
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    if (!owner || !EqualSid(user_, owner) || !acl || !IsValidAcl(acl) ||
        acl->AceCount != 2 ||
        !GetSecurityDescriptorControl(sd, &control, &revision) ||
        (control & SE_DACL_PROTECTED) == 0) {
      return false;
    }
    bool has_user = false;
    bool has_system = false;
    for (DWORD i = 0; i < acl->AceCount; ++i) {
      void* raw_ace = nullptr;
      if (!GetAce(acl, i, &raw_ace)) {
        return false;
      }
      const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw_ace);
      if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
          ace->Header.AceFlags != 0 ||
          ace->Header.AceSize < sizeof(ACCESS_ALLOWED_ACE) ||
          ace->Mask != FILE_ALL_ACCESS) {
        return false;
      }
      const PSID sid = const_cast<DWORD*>(&ace->SidStart);
      if (!IsValidSid(sid)) {
        return false;
      }
      const bool is_user = EqualSid(user_, sid) != FALSE;
      const bool is_system = IsWellKnownSid(sid, WinLocalSystemSid) != FALSE;
      if (!is_user && !is_system) {
        return false;
      }
      has_user = has_user || is_user;
      has_system = has_system || is_system;
    }
    return has_user && has_system;
  }

 private:
  std::vector<uint8_t> token_buffer_;
  PSID user_ = nullptr;
  LocalMemory descriptor_;
  SECURITY_ATTRIBUTES attributes_{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
};

bool FileInfo(HANDLE handle, bool directory, BY_HANDLE_FILE_INFORMATION& info) {
  if (GetFileType(handle) != FILE_TYPE_DISK ||
      !GetFileInformationByHandle(handle, &info) ||
      (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    return false;
  }
  return directory ? (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
                   : (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
                         info.nNumberOfLinks == 1;
}

enum class RecordState { kMissing, kInvalid, kPresent };

// Hold ancestors open without delete sharing so Windows cannot replace a
// validated component with a reparse point while a callback uses its children.
class MarkerDirectory {
 public:
  bool Open(const std::string& scope, bool create) {
    PWSTR path = nullptr;
    const auto result = SHGetKnownFolderPath(
        FOLDERID_LocalAppData, KF_FLAG_DONT_VERIFY, nullptr, &path);
    KnownFolderPath path_owner(path);
    if (FAILED(result) || !path_owner) {
      return false;
    }
    const std::wstring_view local(path);
    if (local.size() < 4 || local[1] != L':' || local[2] != L'\\' ||
        !((local[0] >= L'A' && local[0] <= L'Z') ||
          (local[0] >= L'a' && local[0] <= L'z')) ||
        !security_.Initialize()) {
      return false;
    }
    path_ = L"\\\\?\\";
    path_ += local.substr(0, 3);
    if (GetDriveTypeW(path_.substr(4).c_str()) != DRIVE_FIXED ||
        !OpenDirectory(false, false)) {
      return false;
    }
    auto suffix = local.substr(3);
    while (!suffix.empty()) {
      const auto separator = suffix.find(L'\\');
      const auto name = suffix.substr(0, separator);
      if (name.empty() || name == L"." || name == L".." ||
          name.find_first_of(L"/:") != name.npos) {
        return false;
      }
      if (path_.back() != L'\\') {
        path_ += L'\\';
      }
      path_ += name;
      if (!OpenDirectory(false, false)) {
        return false;
      }
      suffix.remove_prefix(separator == suffix.npos ? suffix.size()
                                                     : separator + 1);
    }
    path_ += L"\\shorebird-installation-v3";
    if (!OpenDirectory(create, true)) {
      return false;
    }
    path_ += L"\\" + WidenAscii(scope);
    if (!OpenDirectory(create, true)) {
      return false;
    }
    lock_ = TakeFile(CreateFileW(
        Path(L"lock").c_str(), GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE, security_.attributes(),
        create ? OPEN_ALWAYS : OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    BY_HANDLE_FILE_INFORMATION info{};
    OVERLAPPED lock_region{};
    return lock_ && FileInfo(lock_.get(), false, info) &&
           security_.IsPrivate(lock_.get()) &&
           LockFileEx(lock_.get(), LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &lock_region);
  }

  RecordState Read(const std::wstring& name, std::vector<uint8_t>& bytes) const {
    File file;
    const auto state = OpenRecord(name, GENERIC_READ, file);
    if (state != RecordState::kPresent) {
      return state;
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file.get(), &size) || size.QuadPart <= 0 ||
        size.QuadPart > kMaxProtectedSize) {
      return RecordState::kInvalid;
    }
    bytes.resize(static_cast<size_t>(size.QuadPart));
    DWORD count = 0;
    return ReadFile(file.get(), bytes.data(), static_cast<DWORD>(bytes.size()),
                    &count, nullptr) && count == bytes.size()
               ? RecordState::kPresent
               : RecordState::kInvalid;
  }

  bool Write(const std::wstring& name,
             const DpapiOutput& protected_record,
             bool replace) {
    if (protected_record.blob.cbData == 0 ||
        protected_record.blob.cbData > kMaxProtectedSize) {
      return false;
    }
    {
      File previous;
      const auto state = OpenRecord(name, GENERIC_READ, previous);
      if (state == RecordState::kInvalid ||
          (!replace && state != RecordState::kMissing)) {
        return false;
      }
    }
    Alias nonce{};
    if (!RAND_bytes(nonce.data(), nonce.size())) {
      return false;
    }
    const auto temporary =
        Path(L"tmp-" + WidenAscii(Hex(nonce.data(), nonce.size())));
    auto file = TakeFile(CreateFileW(
        temporary.c_str(), GENERIC_WRITE | READ_CONTROL, 0,
        security_.attributes(), CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!file) {
      return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    DWORD count = 0;
    const bool flushed =
        FileInfo(file.get(), false, info) && security_.IsPrivate(file.get()) &&
        WriteFile(file.get(), protected_record.blob.pbData,
                  protected_record.blob.cbData, &count, nullptr) &&
        count == protected_record.blob.cbData && FlushFileBuffers(file.get());
    file.reset();
    const DWORD flags =
        MOVEFILE_WRITE_THROUGH | (replace ? MOVEFILE_REPLACE_EXISTING : 0);
    if (flushed && MoveFileExW(temporary.c_str(), Path(name).c_str(), flags)) {
      return true;
    }
    DeleteFileW(temporary.c_str());
    return false;
  }

  bool Delete(const std::wstring& name) const {
    File file;
    const auto state = OpenRecord(name, DELETE, file);
    if (state == RecordState::kMissing) {
      return true;
    }
    FILE_DISPOSITION_INFO disposition{};
    disposition.DeleteFile = TRUE;
    return state == RecordState::kPresent &&
           SetFileInformationByHandle(file.get(), FileDispositionInfo,
                                      &disposition, sizeof(disposition));
  }

 private:
  std::wstring Path(const std::wstring& child) const {
    return path_ + L"\\" + child;
  }

  bool OpenDirectory(bool create, bool private_directory) {
    if (create && !CreateDirectoryW(path_.c_str(), security_.attributes()) &&
        GetLastError() != ERROR_ALREADY_EXISTS) {
      return false;
    }
    const auto access = FILE_READ_ATTRIBUTES |
                        (private_directory ? READ_CONTROL : 0);
    auto directory = TakeFile(CreateFileW(
        path_.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
        nullptr));
    BY_HANDLE_FILE_INFORMATION info{};
    if (!directory || !FileInfo(directory.get(), true, info) ||
        (private_directory && !security_.IsPrivate(directory.get()))) {
      return false;
    }
    directories_.push_back(std::move(directory));
    return true;
  }

  RecordState OpenRecord(const std::wstring& name,
                         DWORD access,
                         File& file) const {
    const auto path = Path(name);
    file = TakeFile(CreateFileW(
        path.c_str(), access | READ_CONTROL | FILE_READ_ATTRIBUTES, 0, nullptr,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!file) {
      return GetLastError() == ERROR_FILE_NOT_FOUND ? RecordState::kMissing
                                                    : RecordState::kInvalid;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    return FileInfo(file.get(), false, info) && security_.IsPrivate(file.get())
               ? RecordState::kPresent
               : RecordState::kInvalid;
  }

  PrivateSecurity security_;
  std::wstring path_;
  std::vector<File> directories_;
  File lock_;
};

DATA_BLOB Blob(const uint8_t* data, size_t size) {
  // DPAPI's input blobs have a mutable pointer type although the APIs
  // consume the referenced bytes as input only.
  return DATA_BLOB{static_cast<DWORD>(size), const_cast<uint8_t*>(data)};
}

DATA_BLOB Blob(std::string_view text) {
  return Blob(reinterpret_cast<const uint8_t*>(text.data()), text.size());
}

bool Protect(std::string_view context,
             const uint8_t* data,
             size_t size,
             DpapiOutput& output) {
  ClearRecord clear;
  if (context.size() + size > clear.bytes.size()) {
    return false;
  }
  memcpy(clear.bytes.data(), context.data(), context.size());
  memcpy(clear.bytes.data() + context.size(), data, size);
  auto input = Blob(clear.bytes.data(), context.size() + size);
  auto entropy = Blob(context);
  return CryptProtectData(&input, nullptr, &entropy, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &output.blob);
}

bool Unprotect(std::string_view context,
               const std::vector<uint8_t>& protected_record,
               uint8_t* data,
               size_t size) {
  auto input = Blob(protected_record.data(), protected_record.size());
  auto entropy = Blob(context);
  DpapiOutput output;
  if (!CryptUnprotectData(&input, nullptr, &entropy, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &output.blob) ||
      output.blob.cbData != context.size() + size ||
      memcmp(output.blob.pbData, context.data(), context.size()) != 0) {
    return false;
  }
  memcpy(data, output.blob.pbData + context.size(), size);
  return true;
}

std::wstring KeyName(const Marker& marker) {
  return L"open-shorebird.installation.v3." +
         WidenAscii(Hex(marker.alias.data(), marker.alias.size()));
}

const wchar_t* ProviderName(Provider provider) {
  return provider == Provider::kPlatform ? MS_PLATFORM_CRYPTO_PROVIDER
                                         : MS_KEY_STORAGE_PROVIDER;
}

SECURITY_STATUS ExportPublicPoint(const CngObject& key,
                                  InstallationPublicPoint& point) {
  DWORD policy = 0;
  DWORD written = 0;
  auto status = NCryptGetProperty(
      key.get(), NCRYPT_EXPORT_POLICY_PROPERTY, reinterpret_cast<PBYTE>(&policy),
      sizeof(policy), &written, NCRYPT_SILENT_FLAG);
  if (status != ERROR_SUCCESS) {
    return status;
  }
  if (written != sizeof(policy) || policy != 0) {
    return NTE_BAD_DATA;
  }
  std::array<uint8_t, sizeof(BCRYPT_ECCKEY_BLOB) + 64> blob{};
  status = NCryptExportKey(key.get(), 0, BCRYPT_ECCPUBLIC_BLOB, nullptr,
                           blob.data(), static_cast<DWORD>(blob.size()),
                           &written, NCRYPT_SILENT_FLAG);
  if (status != ERROR_SUCCESS) {
    return status;
  }
  if (written != blob.size()) {
    return NTE_BAD_DATA;
  }
  BCRYPT_ECCKEY_BLOB header{};
  memcpy(&header, blob.data(), sizeof(header));
  if (header.dwMagic != BCRYPT_ECDSA_PUBLIC_P256_MAGIC || header.cbKey != 32) {
    return NTE_BAD_DATA;
  }
  point[0] = 4;
  std::copy(blob.begin() + sizeof(header), blob.end(), point.begin() + 1);
  return ValidateInstallationPoint(point) ? ERROR_SUCCESS : NTE_BAD_DATA;
}

bool OpenInstallation(const Marker& marker, CngInstallation& installation) {
  InstallationPublicPoint point{};
  return NCryptOpenStorageProvider(installation.provider.receive(),
                                   ProviderName(marker.provider), 0) ==
             ERROR_SUCCESS &&
         NCryptOpenKey(installation.provider.get(), installation.key.receive(),
                       KeyName(marker).c_str(), 0,
                       NCRYPT_SILENT_FLAG) == ERROR_SUCCESS &&
         ExportPublicPoint(installation.key, point) == ERROR_SUCCESS &&
         point == marker.point;
}

enum class CreationState { kCreated, kUnsupported, kUnavailable };

CreationState PlatformFailure(SECURITY_STATUS result) {
  if (result == NTE_NOT_SUPPORTED || result == NTE_BAD_ALGID ||
      result == NTE_BAD_PROVIDER || result == NTE_PROV_TYPE_NOT_DEF) {
    return CreationState::kUnsupported;
  }
  // A key store error alone cannot distinguish an absent TPM from a TPM
  // that the current user cannot access.
  TPM_DEVICE_INFO info{};
  const auto tpm_status = Tbsi_GetDeviceInfo(sizeof(info), &info);
  return tpm_status == TBS_E_TPM_NOT_FOUND ||
                 (tpm_status == TBS_SUCCESS && info.tpmVersion == TPM_VERSION_12)
             ? CreationState::kUnsupported
             : CreationState::kUnavailable;
}

CreationState CreateInstallation(Marker& marker) {
  CngObject provider;
  CngObject key;
  auto result = NCryptOpenStorageProvider(
      provider.receive(), ProviderName(marker.provider), 0);
  if (result == ERROR_SUCCESS) {
    result = NCryptIsAlgSupported(provider.get(), NCRYPT_ECDSA_P256_ALGORITHM,
                                  NCRYPT_SILENT_FLAG);
  }
  if (result == ERROR_SUCCESS) {
    result = NCryptCreatePersistedKey(
        provider.get(), key.receive(), NCRYPT_ECDSA_P256_ALGORITHM,
        KeyName(marker).c_str(), 0, NCRYPT_SILENT_FLAG);
  }
  if (result == ERROR_SUCCESS) {
    DWORD disabled = 0;
    const auto policy_result =
        NCryptSetProperty(key.get(), NCRYPT_EXPORT_POLICY_PROPERTY,
                          reinterpret_cast<PBYTE>(&disabled), sizeof(disabled),
                          NCRYPT_PERSIST_FLAG | NCRYPT_SILENT_FLAG);
    // The CNG default is nonexportable. A provider may expose its default
    // policy read-only. Verify it explicitly after finalization either way.
    result = policy_result == NTE_NOT_SUPPORTED ? ERROR_SUCCESS : policy_result;
  }
  if (result == ERROR_SUCCESS) {
    result = NCryptFinalizeKey(key.get(), NCRYPT_SILENT_FLAG);
  }
  if (result == ERROR_SUCCESS) {
    result = ExportPublicPoint(key, marker.point);
  }
  if (result == ERROR_SUCCESS) {
    return CreationState::kCreated;
  }
  key.DeleteCreatedKey();
  return marker.provider == Provider::kPlatform
             ? PlatformFailure(result)
             : CreationState::kUnavailable;
}

using MarkerBytes =
    std::array<uint8_t, 1 + kAliasSize + InstallationPublicPoint{}.size()>;

RecordState ReadMarker(const MarkerDirectory& directory,
                       const std::string& scope,
                       Marker& marker) {
  std::vector<uint8_t> sealed;
  const auto state = directory.Read(kMarkerFile, sealed);
  if (state != RecordState::kPresent) {
    return state;
  }
  MarkerBytes bytes{};
  if (!Unprotect(kMarkerDomain + scope, sealed, bytes.data(), bytes.size()) ||
      (bytes[0] != static_cast<uint8_t>(Provider::kPlatform) &&
       bytes[0] != static_cast<uint8_t>(Provider::kSoftware))) {
    return RecordState::kInvalid;
  }
  marker.provider = static_cast<Provider>(bytes[0]);
  std::copy_n(bytes.begin() + 1, marker.alias.size(), marker.alias.begin());
  std::copy_n(bytes.begin() + 1 + marker.alias.size(), marker.point.size(),
              marker.point.begin());
  return ValidateInstallationPoint(marker.point) ? RecordState::kPresent
                                                  : RecordState::kInvalid;
}

bool CommitMarker(MarkerDirectory& directory,
                  const std::string& scope,
                  const Marker& marker) {
  MarkerBytes bytes{};
  bytes[0] = static_cast<uint8_t>(marker.provider);
  std::copy(marker.alias.begin(), marker.alias.end(), bytes.begin() + 1);
  std::copy(marker.point.begin(), marker.point.end(),
            bytes.begin() + 1 + marker.alias.size());
  DpapiOutput output;
  return Protect(kMarkerDomain + scope, bytes.data(), bytes.size(), output) &&
         directory.Write(kMarkerFile, output, false);
}

std::string GrantContext(const std::string& scope,
                         const Marker& marker,
                         const std::string& handle) {
  return kGrantKeyNamespace + scope + ":" +
         Hex(marker.alias.data(), marker.alias.size()) + ":" +
         ScopeHash(std::string_view(
             reinterpret_cast<const char*>(marker.point.data()),
             marker.point.size())) +
         ":" + handle + ":";
}

std::wstring GrantName(const std::string& context) {
  return L"grant-" + WidenAscii(ScopeHash(context)) + L".dpapi";
}

class WindowsInstallationKeyStore final : public InstallationKeyStore {
 public:
  explicit WindowsInstallationKeyStore(std::string scope)
      : scope_(std::move(scope)) {}

  bool PublicPoint(bool create_if_missing,
                   InstallationPublicPoint& point) override {
    point.fill(0);
    const auto scope = ScopeHash(scope_);
    MarkerDirectory directory;
    if (!directory.Open(scope, create_if_missing)) {
      return false;
    }
    Marker marker;
    const auto state = ReadMarker(directory, scope, marker);
    if (state == RecordState::kPresent) {
      CngInstallation installation;
      if (!OpenInstallation(marker, installation)) {
        return false;
      }
    } else {
      if (state != RecordState::kMissing || !create_if_missing ||
          !RAND_bytes(marker.alias.data(), marker.alias.size())) {
        return false;
      }
      auto created = CreateInstallation(marker);
      if (created == CreationState::kUnsupported) {
        marker.provider = Provider::kSoftware;
        created = CreateInstallation(marker);
      }
      CngInstallation reopened;
      if (created != CreationState::kCreated ||
          !OpenInstallation(marker, reopened) ||
          !CommitMarker(directory, scope, marker)) {
        return false;
      }
    }
    point = marker.point;
    return true;
  }

  bool SignProof(std::string_view message,
                 InstallationSignature& signature) override {
    signature.fill(0);
    const auto scope = ScopeHash(scope_);
    MarkerDirectory directory;
    Marker marker;
    CngInstallation installation;
    if (!OpenExisting(directory, scope, marker) ||
        !OpenInstallation(marker, installation)) {
      return false;
    }
    std::array<uint8_t, SHA256_DIGEST_LENGTH> digest{};
    SHA256(reinterpret_cast<const uint8_t*>(message.data()), message.size(),
           digest.data());
    InstallationSignature raw{};
    DWORD written = 0;
    if (NCryptSignHash(installation.key.get(), nullptr, digest.data(),
                       static_cast<DWORD>(digest.size()), raw.data(),
                       static_cast<DWORD>(raw.size()), &written,
                       NCRYPT_SILENT_FLAG) != ERROR_SUCCESS ||
        written != raw.size()) {
      return false;
    }
    signature = raw;
    return true;
  }

  bool ReadKey(const std::string& handle, GrantKey& key) override {
    CleanseInstallationSecret(key.data(), key.size());
    if (!ValidHandle(handle)) {
      return false;
    }
    const auto scope = ScopeHash(scope_);
    MarkerDirectory directory;
    Marker marker;
    CngInstallation installation;
    if (!OpenExisting(directory, scope, marker) ||
        !OpenInstallation(marker, installation)) {
      return false;
    }
    const auto context = GrantContext(scope, marker, handle);
    std::vector<uint8_t> protected_record;
    return directory.Read(GrantName(context), protected_record) ==
               RecordState::kPresent &&
           Unprotect(context, protected_record, key.data(), key.size());
  }

  bool WriteKey(const std::string& handle, const GrantKey& key) override {
    if (!ValidHandle(handle)) {
      return false;
    }
    const auto scope = ScopeHash(scope_);
    MarkerDirectory directory;
    Marker marker;
    CngInstallation installation;
    if (!OpenExisting(directory, scope, marker) ||
        !OpenInstallation(marker, installation)) {
      return false;
    }
    const auto context = GrantContext(scope, marker, handle);
    DpapiOutput output;
    return Protect(context, key.data(), key.size(), output) &&
           directory.Write(GrantName(context), output, true);
  }

  bool DeleteKey(const std::string& handle) override {
    if (!ValidHandle(handle)) {
      return false;
    }
    const auto scope = ScopeHash(scope_);
    MarkerDirectory directory;
    Marker marker;
    return OpenExisting(directory, scope, marker) &&
           directory.Delete(GrantName(GrantContext(scope, marker, handle)));
  }

 private:
  static bool OpenExisting(MarkerDirectory& directory,
                           const std::string& scope,
                           Marker& marker) {
    return directory.Open(scope, false) &&
           ReadMarker(directory, scope, marker) == RecordState::kPresent;
  }

  const std::string scope_;
};

}  // namespace

std::unique_ptr<InstallationKeyStore> CreatePlatformInstallationKeyStore(
    const std::string& app_storage_path) {
  return app_storage_path.empty()
             ? nullptr
             : std::make_unique<WindowsInstallationKeyStore>(app_storage_path);
}

}  // namespace flutter::shorebird
