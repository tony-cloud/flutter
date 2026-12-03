// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#include "flutter/shell/common/shorebird/shorebird_installation_key_provider.h"

#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>

#include "flutter/fml/build_config.h"
#if !FML_OS_IOS
#import <Security/SecTask.h>
#endif
#include "flutter/fml/logging.h"
#include "flutter/fml/platform/darwin/cf_utils.h"
#include "flutter/fml/unique_fd.h"
#include "openssl/rand.h"

namespace flutter::shorebird {
namespace {

constexpr char kMarker[] = "installation";

bool IsPrivateObject(int fd, mode_t type) {
  struct stat info {};
  return fstat(fd, &info) == 0 && (info.st_mode & S_IFMT) == type &&
         info.st_uid == geteuid() && (info.st_mode & 0077) == 0;
}

fml::UniqueFD OpenMarkerDirectory(const std::string& path, bool create) {
  if (create) {
    NSURL* url = [NSURL fileURLWithPath:@(path.c_str()) isDirectory:YES];
    NSDictionary* attributes = @{NSFilePosixPermissions : @0700};
    if (![NSFileManager.defaultManager createDirectoryAtURL:url
                               withIntermediateDirectories:YES
                                                attributes:attributes
                                                     error:nil] ||
        ![url setResourceValue:@YES forKey:NSURLIsExcludedFromBackupKey error:nil]) {
      return {};
    }
  }
  fml::UniqueFD directory(open(path.c_str(),
                               O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
  if (!directory.is_valid() || !IsPrivateObject(directory.get(), S_IFDIR)) {
    return {};
  }
  return directory;
}

bool ReadMarker(int dir,
                const std::string& scope,
                InstallationMarker& identity) {
  fml::UniqueFD marker(
      openat(dir, kMarker, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
  if (!marker.is_valid()) {
    return errno == ENOENT;
  }
  if (!IsPrivateObject(marker.get(), S_IFREG)) {
    return false;
  }
  // One extra byte detects oversized markers without reading the file again.
  std::array<char, kInstallationMarkerLength + 1> bytes{};
  size_t count = 0;
  while (count < bytes.size()) {
    const auto read_count = read(marker.get(), bytes.data() + count, bytes.size() - count);
    if (read_count < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (read_count == 0) {
      break;
    }
    count += read_count;
  }
  return DecodeInstallationMarker({bytes.data(), count}, scope, identity);
}

std::string NewAlias() {
  std::array<uint8_t, kInstallationIdentityLength / 2> random;
  if (RAND_bytes(random.data(), random.size()) != 1) {
    return {};
  }
  constexpr char hex[] = "0123456789abcdef";
  std::string alias;
  alias.reserve(kInstallationIdentityLength);
  for (uint8_t byte : random) {
    alias += hex[byte >> 4];
    alias += hex[byte & 0xf];
  }
  return alias;
}

bool WriteMarker(int dir,
                 const std::string& scope,
                 const InstallationMarker& identity) {
  auto temp = "pending-" + identity.alias;
  const auto encoded = EncodeInstallationMarker(scope, identity);
  fml::UniqueFD marker(openat(dir, temp.c_str(),
                              O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                              0600));
  if (!marker.is_valid()) {
    return false;
  }
  const bool success =
      write(marker.get(), encoded.data(), encoded.size()) ==
          static_cast<ssize_t>(encoded.size()) &&
      fsync(marker.get()) == 0 &&
      renameat(dir, temp.c_str(), dir, kMarker) == 0 &&
      fsync(dir) == 0;
  if (!success) {
    unlinkat(dir, temp.c_str(), 0);
  }
  return success;
}

NSData* KeyTag(const std::string& alias) {
  const auto tag = kInstallationKeyNamespace + alias;
  return [NSData dataWithBytes:tag.data() length:tag.size()];
}

NSString* AppPrivateAccessGroup() {
  NSDictionary* info = NSBundle.mainBundle.infoDictionary;
  id bundle_id = info[@"CFBundleIdentifier"];
  id group = nil;
#if FML_OS_IOS
  // The release verifier binds this signed Info.plist value to the app's
  // application-identifier entitlement.
  group = info[@"ShorebirdInstallationKeyAccessGroup"];
#else
  fml::CFRef<SecTaskRef> task(SecTaskCreateFromSelf(nullptr));
  if (!task) {
    return nil;
  }
  fml::CFRef<CFTypeRef> value(SecTaskCopyValueForEntitlement(
      task.Get(), CFSTR("com.apple.application-identifier"), nullptr));
  if (!value || CFGetTypeID(value.Get()) != CFStringGetTypeID()) {
    return nil;
  }
  group = (__bridge NSString*)value.Get();
#endif
  if (![bundle_id isKindOfClass:NSString.class] ||
      ![group isKindOfClass:NSString.class]) {
    return nil;
  }
  const auto ascii = [](NSString* text) {
    return [text dataUsingEncoding:NSASCIIStringEncoding
             allowLossyConversion:NO];
  };
  NSData* bundle_bytes = ascii(bundle_id);
  NSData* group_bytes = ascii(group);
  if (!bundle_bytes.length || !group_bytes.length ||
      !ValidAppleInstallationAccessGroup(
          {static_cast<const char*>(group_bytes.bytes), group_bytes.length},
          {static_cast<const char*>(bundle_bytes.bytes), bundle_bytes.length})) {
    return nil;
  }
  return group;
}

NSMutableDictionary* NonInteractiveQuery() {
  LAContext* context = [[LAContext alloc] init];
  context.interactionNotAllowed = YES;
  NSMutableDictionary* query = [@{
    (__bridge id)kSecUseAuthenticationContext : context,
    (__bridge id)kSecAttrSynchronizable : @NO,
  } mutableCopy];
#if !FML_OS_IOS
  query[(__bridge id)kSecUseDataProtectionKeychain] = @YES;
#endif
  return query;
}

NSMutableDictionary* KeyQuery(const std::string& alias, NSString* access_group) {
  auto* query = NonInteractiveQuery();
  query[(__bridge id)kSecClass] = (__bridge id)kSecClassKey;
  query[(__bridge id)kSecAttrApplicationTag] = KeyTag(alias);
  query[(__bridge id)kSecAttrAccessGroup] = access_group;
  query[(__bridge id)kSecAttrKeyClass] = (__bridge id)kSecAttrKeyClassPrivate;
  query[(__bridge id)kSecAttrKeyType] = (__bridge id)kSecAttrKeyTypeECSECPrimeRandom;
  return query;
}

struct StoredSigningKey {
  fml::CFRef<SecKeyRef> key;
  fml::CFRef<CFStringRef> access_group;
  InstallationPublicPoint point;
};

OSStatus OpenSigningKey(const std::string& alias,
                        NSString* expected_group,
                        StoredSigningKey* key) {
  auto* query = KeyQuery(alias, expected_group);
  query[(__bridge id)kSecReturnRef] = @YES;
  query[(__bridge id)kSecReturnAttributes] = @YES;
  CFTypeRef item = nullptr;
  const auto status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &item);
  const fml::CFRef<CFTypeRef> item_ref(item);
  if (status != errSecSuccess) {
    return status;
  }
  if (!item || CFGetTypeID(item) != CFDictionaryGetTypeID()) {
    return errSecDecode;
  }
  const auto attributes = static_cast<CFDictionaryRef>(item);
  auto* private_key = CFDictionaryGetValue(attributes, kSecValueRef);
  auto* access_group = CFDictionaryGetValue(attributes, kSecAttrAccessGroup);
  if (!private_key || CFGetTypeID(private_key) != SecKeyGetTypeID() ||
      !access_group || CFGetTypeID(access_group) != CFStringGetTypeID() ||
      !CFEqual(access_group, (__bridge CFStringRef)expected_group)) {
    return errSecDecode;
  }
  key->key.Retain(static_cast<SecKeyRef>(const_cast<void*>(private_key)));
  key->access_group.Retain(static_cast<CFStringRef>(access_group));
  return errSecSuccess;
}

fml::CFRef<SecKeyRef> CreateSigningKey(const std::string& alias,
                                       NSString* access_group,
                                       bool enclave,
                                       CFErrorRef* error) {
  auto* params = NonInteractiveQuery();
  params[(__bridge id)kSecAttrKeyType] = (__bridge id)kSecAttrKeyTypeECSECPrimeRandom;
  params[(__bridge id)kSecAttrKeySizeInBits] = @256;
  NSMutableDictionary* private_attrs = [@{
    (__bridge id)kSecAttrIsPermanent : @YES,
    (__bridge id)kSecAttrApplicationTag : KeyTag(alias),
    (__bridge id)kSecAttrAccessGroup : access_group,
    (__bridge id)kSecAttrSynchronizable : @NO,
  } mutableCopy];
  if (enclave) {
    fml::CFRef<SecAccessControlRef> access(SecAccessControlCreateWithFlags(
        nullptr, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        kSecAccessControlPrivateKeyUsage, error));
    if (!access) {
      return {};
    }
    params[(__bridge id)kSecAttrTokenID] = (__bridge id)kSecAttrTokenIDSecureEnclave;
    private_attrs[(__bridge id)kSecAttrAccessControl] = (__bridge id)access.Get();
  } else {
    private_attrs[(__bridge id)kSecAttrAccessible] =
        (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
  }
  params[(__bridge id)kSecPrivateKeyAttrs] = private_attrs;
  return fml::CFRef<SecKeyRef>(
      SecKeyCreateRandomKey((__bridge CFDictionaryRef)params, error));
}

bool ReadPublicKey(SecKeyRef key, InstallationPublicPoint& point) {
  fml::CFRef<SecKeyRef> public_key(SecKeyCopyPublicKey(key));
  if (!public_key) {
    return false;
  }
  fml::CFRef<CFDataRef> bytes(SecKeyCopyExternalRepresentation(public_key.Get(), nullptr));
  if (!bytes ||
      CFDataGetLength(bytes.Get()) != static_cast<CFIndex>(point.size())) {
    return false;
  }
  CFDataGetBytes(bytes.Get(), CFRangeMake(0, point.size()), point.data());
  return ValidateInstallationPoint(point);
}

NSMutableDictionary* CacheQuery(const std::string& alias,
                                const std::string& handle,
                                CFStringRef access_group) {
  auto* query = NonInteractiveQuery();
  query[(__bridge id)kSecClass] = (__bridge id)kSecClassGenericPassword;
  query[(__bridge id)kSecAttrAccessGroup] = (__bridge id)access_group;
  const auto service = kGrantKeyNamespace + alias;
  query[(__bridge id)kSecAttrService] = @(service.c_str());
  query[(__bridge id)kSecAttrAccount] = @(handle.c_str());
  return query;
}

class AppleKeyStore final : public InstallationKeyStore {
 public:
  explicit AppleKeyStore(const std::string& storage_path)
      : namespace_path_(storage_path) {}

  bool PublicPoint(bool create, InstallationPublicPoint& point) override {
    return WithSigningKey(create, [&](const StoredSigningKey& stored,
                                      const std::string&) {
      point = stored.point;
      if (!reported_storage_.exchange(true)) {
        fml::CFRef<CFDictionaryRef> attrs(SecKeyCopyAttributes(stored.key.Get()));
        NSDictionary* dictionary = (__bridge NSDictionary*)attrs.Get();
        const bool enclave = [dictionary[(__bridge id)kSecAttrTokenID]
            isEqual:(__bridge id)kSecAttrTokenIDSecureEnclave];
        FML_LOG(INFO) << "Installation key provider: "
                      << (enclave ? "Apple Secure Enclave" : "Apple device-local Keychain");
      }
      return true;
    });
  }

  bool SignProof(std::string_view message,
                 InstallationSignature& signature) override {
    return WithSigningKey(false, [&](const StoredSigningKey& stored,
                                     const std::string&) {
      fml::CFRef<CFDataRef> data(CFDataCreate(
          nullptr, reinterpret_cast<const uint8_t*>(message.data()), message.size()));
      if (!data) {
        return false;
      }
      fml::CFRef<CFDataRef> proof(SecKeyCreateSignature(
          stored.key.Get(), kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
          data.Get(), nullptr));
      return proof && DecodeInstallationSignature(
                          {reinterpret_cast<const char*>(CFDataGetBytePtr(proof.Get())),
                           static_cast<size_t>(CFDataGetLength(proof.Get()))},
                          signature);
    });
  }

  bool ReadKey(const std::string& handle, GrantKey& key) override {
    return WithSigningKey(false, [&](const StoredSigningKey& stored,
                                     const std::string& alias) {
      auto* query = CacheQuery(alias, handle, stored.access_group.Get());
      query[(__bridge id)kSecReturnData] = @YES;
      CFTypeRef value = nullptr;
      const auto status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &value);
      fml::CFRef<CFTypeRef> data(value);
      if (status != errSecSuccess || !value || CFGetTypeID(value) != CFDataGetTypeID()) {
        return false;
      }
      const auto entry = static_cast<CFDataRef>(value);
      const size_t size = key.size() + handle.size();
      if (CFDataGetLength(entry) != static_cast<CFIndex>(size)) {
        return false;
      }
      const uint8_t* bytes = CFDataGetBytePtr(entry);
      if (std::memcmp(bytes, handle.data(), handle.size()) != 0) {
        return false;
      }
      std::copy_n(bytes + handle.size(), key.size(), key.begin());
      return true;
    });
  }

  bool WriteKey(const std::string& handle, const GrantKey& key) override {
    return WithSigningKey(false, [&](const StoredSigningKey& stored,
                                     const std::string& alias) {
      auto* query = CacheQuery(alias, handle, stored.access_group.Get());
      NSMutableData* data = [NSMutableData dataWithLength:handle.size() + key.size()];
      if (!data) {
        return false;
      }
      auto* bytes = static_cast<uint8_t*>(data.mutableBytes);
      std::memcpy(bytes, handle.data(), handle.size());
      std::copy(key.begin(), key.end(), bytes + handle.size());
      // Cache entries share the install key's device-local access group.
      NSMutableDictionary* add = [query mutableCopy];
      add[(__bridge id)kSecAttrAccessible] =
          (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
      add[(__bridge id)kSecValueData] = data;
      auto status = SecItemAdd((__bridge CFDictionaryRef)add, nullptr);
      if (status == errSecDuplicateItem) {
        NSDictionary* update = @{(__bridge id)kSecValueData : data};
        status = SecItemUpdate((__bridge CFDictionaryRef)query,
                               (__bridge CFDictionaryRef)update);
      }
      CleanseInstallationSecret(data.mutableBytes, data.length);
      return status == errSecSuccess;
    });
  }

  bool DeleteKey(const std::string& handle) override {
    return WithSigningKey(false, [&](const StoredSigningKey& stored,
                                     const std::string& alias) {
      auto* query = CacheQuery(alias, handle, stored.access_group.Get());
      const auto status = SecItemDelete((__bridge CFDictionaryRef)query);
      return status == errSecSuccess || status == errSecItemNotFound;
    });
  }

 private:
  template <class Operation>
  bool WithSigningKey(bool create, Operation operation) {
    @autoreleasepool {
      NSString* access_group = AppPrivateAccessGroup();
      if (!access_group) {
        return false;
      }
      const auto scope =
          InstallationKeyScope(namespace_path_, access_group.UTF8String);
      auto dir = OpenMarkerDirectory(namespace_path_, create);
      if (!dir.is_valid()) {
        return false;
      }
      fml::UniqueFD lock(openat(dir.get(), "lock",
                               O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600));
      if (!lock.is_valid() || !IsPrivateObject(lock.get(), S_IFREG) ||
          flock(lock.get(), LOCK_EX) != 0) {
        return false;
      }
      InstallationMarker identity;
      if (!ReadMarker(dir.get(), scope, identity)) {
        return false;
      }
      StoredSigningKey stored;
      auto alias = scope + ":" + identity.alias;
      const auto status = identity.alias.empty()
                              ? errSecItemNotFound
                              : OpenSigningKey(alias, access_group, &stored);
      if (status == errSecItemNotFound && create) {
        identity.alias = NewAlias();
        alias = scope + ":" + identity.alias;
        if (identity.alias.empty() ||
            OpenSigningKey(alias, access_group, &stored) != errSecItemNotFound) {
          return false;
        }
        CFErrorRef error = nullptr;
        auto key = CreateSigningKey(alias, access_group, true, &error);
        const fml::CFRef<CFErrorRef> signing_error(error);
        if (!key && signing_error &&
            CFEqual(CFErrorGetDomain(signing_error.Get()), kCFErrorDomainOSStatus) &&
            (CFErrorGetCode(signing_error.Get()) == errSecUnimplemented ||
             CFErrorGetCode(signing_error.Get()) == errSecNotAvailable)) {
          key = CreateSigningKey(alias, access_group, false, nullptr);
        }
        if (!key || !ReadPublicKey(key.Get(), identity.point) ||
            OpenSigningKey(alias, access_group, &stored) != errSecSuccess ||
            !ReadPublicKey(stored.key.Get(), stored.point) ||
            stored.point != identity.point ||
            !WriteMarker(dir.get(), scope, identity)) {
          return false;
        }
      } else if (status != errSecSuccess ||
                 !ReadPublicKey(stored.key.Get(), stored.point) ||
                 stored.point != identity.point) {
        return false;
      }
      return operation(stored, alias);
    }
  }

  const std::string namespace_path_;
  std::atomic<bool> reported_storage_{false};
};

}  // namespace

std::unique_ptr<InstallationKeyStore> CreatePlatformInstallationKeyStore(
    const std::string& storage_path) {
  return storage_path.empty() ? nullptr : std::make_unique<AppleKeyStore>(storage_path);
}

}  // namespace flutter::shorebird
