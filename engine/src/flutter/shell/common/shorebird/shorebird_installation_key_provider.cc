// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#include "flutter/shell/common/shorebird/shorebird_installation_key_provider.h"

#include <algorithm>
#include <cstring>
#include <mutex>

#include "flutter/fml/build_config.h"
#include "openssl/bn.h"
#include "openssl/crypto.h"
#include "openssl/ec.h"
#include "openssl/ecdsa.h"
#include "openssl/sha.h"
#include "third_party/updater/library/include/updater_admission.h"
#include "third_party/updater/library/include/updater_engine.h"

namespace flutter::shorebird {
namespace {

constexpr size_t kCacheHandleSize = 64;

bool IsLowerHex(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

bool ValidHandle(const char* value) {
  if (!value) {
    return false;
  }
  for (size_t i = 0; i < kCacheHandleSize; ++i) {
    if (!IsLowerHex(value[i])) {
      return false;
    }
  }
  return value[kCacheHandleSize] == '\0';
}

bool NormalizeSignature(InstallationSignature& signature) {
  const EC_GROUP* group = EC_group_p256();
  const BIGNUM* order = EC_GROUP_get0_order(group);
  constexpr size_t kScalarSize = 32;
  bssl::UniquePtr<BIGNUM> r(BN_bin2bn(signature.data(), kScalarSize, nullptr));
  bssl::UniquePtr<BIGNUM> s(
      BN_bin2bn(signature.data() + kScalarSize, kScalarSize, nullptr));
  bssl::UniquePtr<BIGNUM> midpoint(BN_new());
  if (!r || !s || !midpoint || BN_is_zero(r.get()) || BN_is_zero(s.get()) ||
      BN_cmp(r.get(), order) >= 0 || BN_cmp(s.get(), order) >= 0 ||
      !BN_rshift1(midpoint.get(), order)) {
    return false;
  }
  if (BN_cmp(s.get(), midpoint.get()) > 0 &&
      !BN_sub(s.get(), order, s.get())) {
    return false;
  }
  return BN_bn2bin_padded(signature.data() + kScalarSize, kScalarSize, s.get());
}

bool GetPublicPoint(void* user_data, bool create, uint8_t* out) {
  if (!out) {
    return false;
  }
  InstallationPublicPoint point{};
  if (!static_cast<InstallationKeyStore*>(user_data)->PublicPoint(create, point) ||
      !ValidateInstallationPoint(point)) {
    std::fill_n(out, point.size(), 0);
    return false;
  }
  std::copy(point.begin(), point.end(), out);
  return true;
}

bool SignProof(void* user_data,
               const uint8_t* message,
               size_t length,
               uint8_t* out) {
  if (!out) {
    return false;
  }
  InstallationSignature signature{};
  constexpr std::string_view domain = "open-shorebird.install-proof.v3:";
  if (!message || length <= domain.size() || length > 8192 + domain.size()) {
    std::fill_n(out, signature.size(), 0);
    return false;
  }
  const std::string_view proof(reinterpret_cast<const char*>(message), length);
  if (!proof.starts_with(domain) ||
      !static_cast<InstallationKeyStore*>(user_data)->SignProof(proof, signature) ||
      !NormalizeSignature(signature)) {
    std::fill_n(out, signature.size(), 0);
    return false;
  }
  std::copy(signature.begin(), signature.end(), out);
  return true;
}

bool ReadKey(void* user_data, const char* handle, uint8_t* out) {
  if (!out) {
    return false;
  }
  GrantKey key{};
  const bool read = ValidHandle(handle) &&
                    static_cast<InstallationKeyStore*>(user_data)->ReadKey(handle, key);
  if (read) {
    std::copy(key.begin(), key.end(), out);
  } else {
    CleanseInstallationSecret(out, key.size());
  }
  CleanseInstallationSecret(key.data(), key.size());
  return read;
}

bool WriteKey(void* user_data, const char* handle, const uint8_t* input) {
  if (!input || !ValidHandle(handle)) {
    return false;
  }
  GrantKey key;
  std::copy_n(input, key.size(), key.begin());
  const auto written =
      static_cast<InstallationKeyStore*>(user_data)->WriteKey(handle, key);
  CleanseInstallationSecret(key.data(), key.size());
  return written;
}

bool DeleteKey(void* user_data, const char* handle) {
  return ValidHandle(handle) &&
         static_cast<InstallationKeyStore*>(user_data)->DeleteKey(handle);
}

}  // namespace

bool DecodeInstallationSignature(std::string_view der,
                                 InstallationSignature& signature) {
  bssl::UniquePtr<ECDSA_SIG> decoded(ECDSA_SIG_from_bytes(
      reinterpret_cast<const uint8_t*>(der.data()), der.size()));
  constexpr size_t kScalarSize = 32;
  return decoded &&
         BN_bn2bin_padded(signature.data(), kScalarSize,
                          ECDSA_SIG_get0_r(decoded.get())) &&
         BN_bn2bin_padded(signature.data() + kScalarSize, kScalarSize,
                          ECDSA_SIG_get0_s(decoded.get())) &&
         NormalizeSignature(signature);
}

bool ValidateInstallationPoint(const InstallationPublicPoint& point) {
  const EC_GROUP* group = EC_group_p256();
  bssl::UniquePtr<EC_POINT> parsed(EC_POINT_new(group));
  return point.front() == 4 && parsed &&
         EC_POINT_oct2point(group, parsed.get(), point.data(), point.size(),
                            nullptr) &&
         !EC_POINT_is_at_infinity(group, parsed.get()) &&
         EC_POINT_is_on_curve(group, parsed.get(), nullptr) == 1;
}

void CleanseInstallationSecret(void* data, size_t size) {
  OPENSSL_cleanse(data, size);
}

std::string InstallationKeyNamespacePath(std::string_view app_storage_path,
                                         std::string_view admitted_app_id) {
  if (app_storage_path.empty() ||
      app_storage_path.find('\0') != std::string_view::npos ||
      admitted_app_id.size() != 36) {
    return {};
  }
  for (size_t i = 0; i < admitted_app_id.size(); i++) {
    const bool dash = i == 8 || i == 13 || i == 18 || i == 23;
    if (dash ? admitted_app_id[i] != '-' : !IsLowerHex(admitted_app_id[i])) {
      return {};
    }
  }
  std::string path(app_storage_path);
  if (path.back() != '/' && path.back() != '\\') {
    path += '/';
  }
  return path + "installation-v3/" + std::string(admitted_app_id);
}

std::string InstallationKeyScope(std::string_view namespace_path,
                                 std::string_view access_group) {
  std::string context("open-shorebird.install-scope.v3:");
  context += namespace_path;
  context += '\0';
  context += access_group;
  uint8_t digest[SHA256_DIGEST_LENGTH];
  SHA256(reinterpret_cast<const uint8_t*>(context.data()), context.size(), digest);
  constexpr char hex[] = "0123456789abcdef";
  std::string result;
  result.reserve(kInstallationIdentityLength);
  for (uint8_t byte : digest) {
    result += hex[byte >> 4];
    result += hex[byte & 0xf];
  }
  return result;
}

bool ValidAppleInstallationAccessGroup(std::string_view access_group,
                                       std::string_view bundle_id) {
  constexpr size_t kPrefixLength = 10;
  if (bundle_id.empty() || bundle_id.size() > 255 ||
      bundle_id.front() == '.' || bundle_id.back() == '.' ||
      bundle_id.find("..") != std::string_view::npos ||
      access_group.size() != kPrefixLength + 1 + bundle_id.size() ||
      access_group[kPrefixLength] != '.' ||
      access_group.substr(kPrefixLength + 1) != bundle_id) {
    return false;
  }
  const auto valid_prefix_character = [](char c) {
    return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
  };
  return std::all_of(access_group.begin(),
                     access_group.begin() + kPrefixLength,
                     valid_prefix_character) &&
         std::all_of(bundle_id.begin(), bundle_id.end(), [&](char c) {
           return valid_prefix_character(c) || (c >= 'a' && c <= 'z') ||
                  c == '.' || c == '-';
         });
}

std::string EncodeInstallationMarker(std::string_view scope,
                                     const InstallationMarker& marker) {
  std::string bytes(scope);
  bytes += marker.alias;
  bytes.append(reinterpret_cast<const char*>(marker.point.data()),
               marker.point.size());
  return bytes;
}

bool DecodeInstallationMarker(std::string_view bytes,
                              std::string_view expected_scope,
                              InstallationMarker& marker) {
  if (bytes.size() != kInstallationMarkerLength ||
      expected_scope.size() != kInstallationIdentityLength ||
      !bytes.starts_with(expected_scope)) {
    return false;
  }
  const auto alias =
      bytes.substr(kInstallationIdentityLength, kInstallationIdentityLength);
  if (!std::all_of(alias.begin(), alias.end(), IsLowerHex)) {
    return false;
  }
  InstallationPublicPoint point{};
  std::memcpy(point.data(), bytes.data() + 2 * kInstallationIdentityLength,
              point.size());
  if (!ValidateInstallationPoint(point)) {
    return false;
  }
  marker = {std::string(alias), point};
  return true;
}

#if FML_OS_LINUX && !SHOREBIRD_HAS_LINUX_INSTALLATION_KEYS
std::unique_ptr<InstallationKeyStore> CreatePlatformInstallationKeyStore(
    const std::string&) {
  return nullptr;
}
#endif

bool EnsurePlatformInstallationKeyProvider(const std::string& app_storage_path,
                                            const std::string& admitted_app_id) {
  auto namespace_path =
      InstallationKeyNamespacePath(app_storage_path, admitted_app_id);
  if (namespace_path.empty()) {
    return false;
  }
  struct Registration {
    std::mutex mutex;
    std::string path;
    std::unique_ptr<InstallationKeyStore> store;
  };
  // Rust may invoke callbacks during process teardown from its updater thread.
  static auto* registration = new Registration();
  std::lock_guard<std::mutex> lock(registration->mutex);
  if (registration->store) {
    return registration->path == namespace_path;
  }
  auto store = CreatePlatformInstallationKeyStore(namespace_path);
  if (!store) {
    // Platforms without an available store can still select signed free BASE.
    return true;
  }
  const ShorebirdInstallationKeyProviderV3 table{
      3, sizeof(ShorebirdInstallationKeyProviderV3), store.get(),
      GetPublicPoint, SignProof, ReadKey, WriteKey, DeleteKey};
  if (!shorebird_set_installation_key_provider_v3(&table)) {
    // A native host can register its own table before constructing an engine.
    // Rust keeps the first valid v3 table and handles all its authorization.
    return shorebird_has_installation_key_provider_v3();
  }
  registration->path = std::move(namespace_path);
  registration->store = std::move(store);
  return true;
}

}  // namespace flutter::shorebird
