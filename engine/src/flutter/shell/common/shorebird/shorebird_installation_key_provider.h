// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#ifndef FLUTTER_SHELL_COMMON_SHOREBIRD_INSTALLATION_KEY_PROVIDER_H_
#define FLUTTER_SHELL_COMMON_SHOREBIRD_INSTALLATION_KEY_PROVIDER_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace flutter::shorebird {

using InstallationPublicPoint = std::array<uint8_t, 65>;
using InstallationSignature = std::array<uint8_t, 64>;
using GrantKey = std::array<uint8_t, 32>;

inline constexpr char kGrantKeyNamespace[] = "open-shorebird.key-cache.v3:";
inline constexpr char kInstallationKeyNamespace[] = "open-shorebird.install.v3:";
inline constexpr size_t kInstallationIdentityLength = 64;
inline constexpr size_t kInstallationMarkerLength =
    2 * kInstallationIdentityLength + InstallationPublicPoint{}.size();

struct InstallationMarker {
  std::string alias;
  InstallationPublicPoint point;
};

// Each store owns an installation marker and uses only aliases scoped to that
// marker. The Rust callbacks invoke these methods on any updater thread.
class InstallationKeyStore {
 public:
  virtual ~InstallationKeyStore() = default;

  virtual bool PublicPoint(bool create_if_missing,
                           InstallationPublicPoint& point) = 0;
  virtual bool SignProof(std::string_view message,
                         InstallationSignature& signature) = 0;
  virtual bool ReadKey(const std::string& handle, GrantKey& key) = 0;
  virtual bool WriteKey(const std::string& handle, const GrantKey& key) = 0;
  virtual bool DeleteKey(const std::string& handle) = 0;
};

// Strictly decode a DER P-256 signature and validate/normalize its scalars.
bool DecodeInstallationSignature(std::string_view der,
                                 InstallationSignature& signature);
bool ValidateInstallationPoint(const InstallationPublicPoint& point);
void CleanseInstallationSecret(void* data, size_t size);

// Release-independent storage scope of the admitted app. An invalid app ID
// or storage path cannot select a provider.
std::string InstallationKeyNamespacePath(std::string_view app_storage_path,
                                         std::string_view admitted_app_id);
std::string InstallationKeyScope(std::string_view namespace_path,
                                 std::string_view access_group = {});
bool ValidAppleInstallationAccessGroup(std::string_view access_group,
                                       std::string_view bundle_id);
std::string EncodeInstallationMarker(std::string_view scope,
                                     const InstallationMarker& marker);
bool DecodeInstallationMarker(std::string_view bytes,
                              std::string_view expected_scope,
                              InstallationMarker& marker);

// Construct the platform store without filesystem, Keychain, keystore, or
// user interaction. The path identifies the app's install namespace only.
std::unique_ptr<InstallationKeyStore> CreatePlatformInstallationKeyStore(
    const std::string& app_storage_path);

// Register the stock provider once before protocol-3 initialization. Repeats
// use the same namespace and process-lifetime store.
bool EnsurePlatformInstallationKeyProvider(const std::string& app_storage_path,
                                            const std::string& admitted_app_id);

}  // namespace flutter::shorebird

#endif  // FLUTTER_SHELL_COMMON_SHOREBIRD_INSTALLATION_KEY_PROVIDER_H_
