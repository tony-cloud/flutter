// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#ifndef FLUTTER_RUNTIME_SHOREBIRD_INTERPRETER_PATCH_H_
#define FLUTTER_RUNTIME_SHOREBIRD_INTERPRETER_PATCH_H_

#include <array>
#include <atomic>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

#include "flutter/fml/mapping.h"
#include "third_party/dart/runtime/include/dart_api.h"

namespace flutter::shorebird {

// Trusted platform expectation, never taken from an update envelope.
enum class InterpreterPatchTarget { kIOSArm64, kMacOSArm64, kMacOSX64 };

// Immutable expectations from the signed application bundle. The future patch
// hash comes from the authenticated envelope, never from baseline settings.
using InterpreterArtifactDigest = std::array<uint8_t, 32>;

struct InterpreterPatchConfig {
  std::string path;
  InterpreterPatchTarget target = InterpreterPatchTarget::kIOSArm64;
  std::string app_id;
  std::string app_build_id;
  std::string base_flavor_id;
  std::string base_license_type;
  std::string flavor_id;
  std::string license_type;
  std::string sdk_hash;
  std::string base_snapshot_hash;
  std::string obfuscation_map_hash;
  std::string key_id;
  bool strict_verification = false;
  bool full_replacement = false;
  std::string host_abi;
  // Checked authority is copied from the prepared updater token, never from YAML
  // or envelope strings. Keep the exact bytes alive across later engines.
  uint32_t selection_protocol = 1;
  bool UsesPreparedSelection() const { return selection_protocol > 1; }
  std::string release_version;
  std::string runtime_profile;
  std::string verified_selection_json;
  uint64_t selection_id = 0;
  uint64_t patch_number = 0;
  std::shared_ptr<const fml::Mapping> owned_artifact;
  bool owned_artifact_read_failed = false;
  std::function<bool()> allow_operation;
  std::function<bool(const InterpreterArtifactDigest&, std::string_view,
                     uint8_t*)>
      resolve_installation_key;
  std::function<bool()> begin_boot_source;
  std::function<bool(bool)> abort_boot_source;
  // Authorization is checked at cold process begin. Later engines reuse the
  // same begun authority; envelope content expiry remains a VM requirement.
  std::shared_ptr<std::atomic<bool>> boot_source_begun =
      std::make_shared<std::atomic<bool>>(false);
};

// Signed bundle data, independent of updater availability and licensed keys.
// An invalid compiled full-profile configuration is retained to fail startup;
// silently dropping it would try to run the inactive native application.
inline constexpr char kReplacementBaseAsset[] =
    "shorebird_replacement_base.sbr";
struct InterpreterReplacementBaseConfig {
  std::string path;
  std::string snapshot_hash;
  std::string host_abi;
  std::string validation_error;
  std::shared_ptr<const fml::Mapping> owned_artifact;
};

inline constexpr char kInterpreterBaseAsset[] =
    "shorebird_interpreter_base.bytecode";
inline constexpr size_t kMaxInterpreterArtifactBytes = 256 * 1024 * 1024;
inline constexpr size_t kMaxV3InterpreterArtifactBytes = 128 * 1024 * 1024;

using InterpreterKeyProviderV2 = std::function<
    bool(const char*, const std::string&, uint8_t*, intptr_t, intptr_t*)>;
bool RegisterInterpreterKeyProviderV2(InterpreterKeyProviderV2 provider);

using InterpreterKeyProvider =
    std::function<bool(const char*, uint8_t*, intptr_t, intptr_t*)>;

// Process-wide, immutable after registration. Must be supplied by the native
// app before constructing its first Flutter project/engine. Never logs keys.
bool RegisterInterpreterKeyProvider(InterpreterKeyProvider provider);
void SealInterpreterKeyProvider();
// Latch the process boot choice, including a base-only boot. Background
// downloads must not change code for a later independently created engine.
std::shared_ptr<const InterpreterPatchConfig> SelectInterpreterPatchForProcess(
    std::shared_ptr<const InterpreterPatchConfig> candidate);
// Commit the installed source before making its group runnable or invoking
// application callbacks. A racing BASE rejection invalidates a stale patch;
// once PATCH commits, later engine failures cannot switch this process to BASE.
// No provider or VM callback runs under this operation's lock.
bool CommitInterpreterSourceForProcess(
    const InterpreterPatchConfig* expected,
    const std::function<bool()>& commit = {});

// Outcome reporting and process selection are one ordered operation. These
// synchronous callbacks run under the selection lock and must not re-enter
// provider/selection APIs. Updater launch reports only take their own locks.
bool RejectInterpreterPatchForProcess(
    const std::function<void()>& report_outcome = {},
    const std::function<bool()>& allow_rejection = {});
void CompleteInterpreterMainForProcess(
    bool succeeded,
    const std::function<void()>& report_outcome = {},
    const std::function<bool(bool)>& report_checked_outcome = {});
void ResetInterpreterKeyProviderForTesting();

// Small seam for exercising the production install sequence without executing
// downloaded code or requiring a Dart isolate in unit tests.
class InterpreterPatchApi {
 public:
  virtual ~InterpreterPatchApi() = default;
  virtual void SetKeyCallback(Dart_AotPatchKeyCallback callback) = 0;
  virtual bool Install(const fml::Mapping& artifact,
                       const Dart_AotPatchInstallOptions& options,
                       uint8_t** payload,
                       intptr_t* length,
                       std::string* error,
                       Dart_AotPatchInstallStatus* status) = 0;
  virtual bool Reload(const uint8_t* payload,
                      intptr_t length,
                      std::string* error) = 0;
  virtual void FreePayload(uint8_t* payload) = 0;
};

// Reads a bounded file into owned storage. Verification and VM installation
// consume these same immutable bytes, independent of future path mutations.
std::shared_ptr<const fml::Mapping> LoadOwnedInterpreterArtifact(
    const std::string& path,
    size_t max_bytes = kMaxInterpreterArtifactBytes);
std::string ImageSourceIdentity(char kind, const fml::Mapping& image);

// Called inside the base root isolate's Dart scope, after libraries exist and
// before making it runnable. Failure requires destroying that isolate group.
bool ApplyInterpreterPatch(const InterpreterPatchConfig& config,
                           const fml::Mapping& artifact,
                           InterpreterPatchApi& api,
                           std::string* error,
                           Dart_AotPatchInstallStatus* status = nullptr,
                           bool* rejected_authenticated_image = nullptr);
bool ApplyInterpreterPatch(const InterpreterPatchConfig& config,
                           std::string* error,
                           Dart_AotPatchInstallStatus* status = nullptr,
                           bool* rejected_authenticated_image = nullptr);

// Only these typed, pre-execution SDK refusals can retain a candidate. A
// malformed envelope, authenticated payload rejection, or VM failure cannot.
bool IsInterpreterPatchKeyFailure(Dart_AotPatchInstallStatus status);
// An unavailable bounded owned read is retryable too: no corrupt artifact was
// proven and no VM code was installed. This is distinct from SDK key statuses.
bool IsInterpreterPatchRetryableFailure(const InterpreterPatchConfig& config,
                                        Dart_AotPatchInstallStatus status);

// Choose exactly one install in a fresh group. An update failure returns to
// the caller to destroy the group; it never installs base into a touched group.
// Install callbacks let native tests verify selection without executing code.
bool InstallInterpreterCodeForFreshGroup(
    const InterpreterPatchConfig* patch,
    const InterpreterReplacementBaseConfig* base,
    const std::function<bool()>& install_patch,
    const std::function<bool()>& install_base,
    std::string* error);

// Validation performs no VM mutation. The VM additionally validates the native
// descriptor, complete library domain, root and component before installation.
bool ValidateInterpreterReplacementBase(
    const InterpreterReplacementBaseConfig& config,
    const fml::Mapping& artifact,
    std::string* error);
bool ApplyInterpreterReplacementBase(
    const InterpreterReplacementBaseConfig& config,
    const fml::Mapping& artifact,
    InterpreterPatchApi& api,
    std::string* error);
bool ApplyInterpreterReplacementBase(
    const InterpreterReplacementBaseConfig& config,
    std::string* error);

}  // namespace flutter::shorebird
#endif
