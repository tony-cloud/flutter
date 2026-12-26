// Copyright 2013 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef FLUTTER_SHELL_COMMON_SHOREBIRD_UPDATER_H_
#define FLUTTER_SHELL_COMMON_SHOREBIRD_UPDATER_H_

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace flutter {
struct Settings;
namespace shorebird {

class CheckedStartupState;
using CheckedStartupAttempt = std::shared_ptr<CheckedStartupState>;

// Read the flat compiled marker after raw admission. Zero denotes an invalid
// or duplicate marker. Rust independently checks the admitted policy.
uint32_t CompiledSelectionProtocol(std::string_view yaml);

/// File callbacks for iOS patch loading.
/// Mirrors the FileCallbacks struct from the Rust updater.
struct FileCallbacks {
  void* (*open)(void);
  uintptr_t (*read)(void* file_handle, uint8_t* buffer, uintptr_t count);
  int64_t (*seek)(void* file_handle, int64_t offset, int32_t whence);
  void (*close)(void* file_handle);
};

/// One immutable updater selection. Owns its descriptor until TakeFD transfers
/// it to a consuming loader. PATH is copied before the Rust output is released.
/// MEMORY holds an immutable lease for the complete loader call.
class PreparedBootSource {
 public:
  enum class Kind : uint32_t { kBase = 0, kPath = 1, kFD = 2, kMemory = 3 };
  PreparedBootSource(Kind kind,
                     uint64_t selection_id,
                     uint64_t patch_number,
                     uint64_t image_size,
                     int fd,
                     std::string path,
                     std::shared_ptr<const uint8_t> memory = nullptr,
                     std::string verified_selection_json = "");
  ~PreparedBootSource();
  PreparedBootSource(const PreparedBootSource&) = delete;
  PreparedBootSource& operator=(const PreparedBootSource&) = delete;

  Kind kind() const { return kind_; }
  uint64_t selection_id() const { return selection_id_; }
  uint64_t patch_number() const { return patch_number_; }
  uint64_t image_size() const { return image_size_; }
  int fd() const { return fd_; }
  const std::string& path() const { return path_; }
  const uint8_t* memory() const { return memory_.get(); }
  int TakeFD();
  const std::string& verified_selection_json() const {
    return verified_selection_json_;
  }

 private:
  const Kind kind_;
  const uint64_t selection_id_;
  const uint64_t patch_number_;
  const uint64_t image_size_;
  int fd_;
  const std::string path_;
  const std::shared_ptr<const uint8_t> memory_;
  const std::string verified_selection_json_;
};

struct AotLinkActivation {
  uint64_t selection_id;
  uint64_t patch_number;
  uint64_t linked_entries;
  bool main_succeeded = false;
};

struct MacOSPolicyResource {
  std::string owner_bundle;
  std::string executable;
  std::string yaml;

  bool operator==(const MacOSPolicyResource&) const = default;
};

/// Configuration for initializing the Shorebird updater.
struct AppConfig {
  /// Version string for this release (e.g., "1.0.0+1").
  std::string release_version;

  /// Paths to the original AOT libraries (libapp.so on Android, App.framework
  /// on iOS).
  std::vector<std::string> original_libapp_paths;

  /// Directory for persistent updater state (survives app updates).
  std::string app_storage_dir;

  /// Directory for cached artifacts (cleared on app updates).
  std::string code_cache_dir;

  /// Callbacks for iOS patch file access (can be null callbacks on Android).
  FileCallbacks file_callbacks = {};

  /// YAML configuration from shorebird.yaml.
  std::string yaml_config;
  std::optional<MacOSPolicyResource> macos_resource;
  CheckedStartupAttempt startup_attempt;

  // Compiled release scope plus an independent stream over the ORIGINAL
  // interpreter bytecode. Native Mach-O snapshot callbacks are not bytecode.
  uint32_t selection_protocol = 1;
  bool UsesPreparedSelection() const { return selection_protocol > 1; }
  std::string release_scope_json;
  std::string installation_key_app_id;
  FileCallbacks release_baseline_callbacks = {};
  std::shared_ptr<const std::vector<uint8_t>> release_baseline;

  /// Release-owned decoded-image budget. Zero preserves the legacy route.
  /// Linux/Android advertise sealed FDs; Windows advertises verified memory.
  uint64_t max_native_image_bytes = 0;
  bool ios_aot_link = false;
};

/// Abstract interface for the Shorebird updater.
///
/// This abstraction allows for:
/// 1. Mocking in tests without requiring the real Rust library
/// 2. Future migration from Rust to C++ implementation
/// 3. Test instrumentation (call counting, logging)
///
/// ## Launch lifecycle (start/success/failure)
///
/// The Rust updater uses a start/success/failure protocol to detect crashes:
/// - `ReportLaunchStart` copies `next_boot` → `current_boot` in the Rust
///   state. If the app crashes before `ReportLaunchSuccess`, the updater
///   assumes the patch caused the crash and rolls back on the next launch.
///
/// These calls are guarded to execute at most once per process because:
/// 1. The Rust updater is a process-global singleton — calling
///    `report_launch_start` multiple times would repeatedly copy `next_boot`
///    → `current_boot`, which could promote a newly-downloaded (but not yet
///    booted) patch to "current" even though the running engine loaded the
///    old snapshot.
/// 2. In add-to-app, multiple FlutterEngines may be created and destroyed
///    within a single process. Each engine creation resolves snapshots and
///    constructs a Shell, but we must only report launch start/success once
///    — for the first engine that actually boots. Without this guard, a
///    background update that completes between engine creations would get
///    promoted to "current" by the second engine's `ReportLaunchStart`,
///    even though that engine is still running the old snapshot.
///
/// ## Update thread
///
/// `ReportLaunchSuccess` is also what starts the background update thread
/// (when `Init` succeeded and auto-update is enabled). The thread must not
/// run while a boot is in progress:
/// - The patch check it sends reports the running patch, which the Rust
///   updater only learns at `ReportLaunchStart`. A check sent before that
///   omits `current_patch_number`, and the server cannot attribute the
///   device to a patch.
/// - An install that completes during a first boot retires the patch being
///   booted (the Rust lifecycle only protects the last successfully booted
///   patch) and mislabels the boot breadcrumb. After `ReportLaunchSuccess`
///   the booted patch is the last booted patch, and installs are safe.
///
/// The start carries its own once-per-process guard rather than riding on
/// the success report's. A patch that fails to load reports launch failure
/// from `TryLoadFromPatch`, before any Shell exists, and that claims the
/// shared report guard. The base-code boot that follows still reports
/// success, and that launch is precisely the one that needs a replacement
/// patch. The failure report itself does not start the thread, because the
/// boot is still in progress at that point, which the bullets above rule
/// out.
///
/// Tests can call `ResetLaunchStateForTesting()` to re-enable the guards.
/// The release security profile compiled into this engine: the GN
/// `shorebird_security_profile` ("legacy", "hardened" or
/// "hardened-diversified"). docs/HARDENING_CONTRACTS.md (workspace) §2/§7/§11.
const char* EngineSecurityProfile();

enum class StartupResult {
  kAdmitted,
  kIntegrityRefused,
  kConfigurationRefused,
  kIncompatible,
  kUnconfigured,
};

enum class HostReadiness : int32_t {
  kIdentityUnavailable = -2,
  kIdentityMismatch = -1,
  kConfigurationRefused = 0,
  kReady = 1,
};

using EstablishShorebirdHost =
    std::function<HostReadiness(const std::string& compiled_scope,
                                uint8_t* fingerprint)>;

bool BindAndroidInstalledSigners(const uint8_t* digests, size_t signer_count);
bool BindLinuxInstallPaths(const std::string& yaml,
                           const std::string& original_aot,
                           const std::string& scope);
int OpenLinuxBundledBase();
int OpenAdmittedLinuxBase();
std::string PreparedSourceIdentity(uint64_t selection_id);

class Updater {
 public:
  virtual ~Updater() = default;

  /// The profile the linked Rust updater was compiled with. `Init` refuses
  /// to initialize when it differs from `EngineSecurityProfile()`, so a
  /// stale or mismatched updater library cannot run with weaker checks than
  /// the engine was built for.
  virtual std::string UpdaterSecurityProfile() const {
    return EngineSecurityProfile();
  }

  /// The Rust updater's startup integrity status (hardening P3):
  /// "not_checked" (legacy, or before init), "ok", or a stable failure code
  /// such as "config_digest_mismatch" or "module_mismatch".
  virtual std::string IntegrityStatus() const { return "not_checked"; }

  /// The integrity status observed when the last `Init` call failed in a
  /// hardened engine (empty otherwise). Recorded for support/diagnostics; a
  /// failure never deletes data and the engine runs the bundled base.
  const std::string& last_init_integrity_failure() const;

  virtual StartupResult AdmitInstalledYaml(const std::string& yaml);
  virtual StartupResult AdmitInstalledMacOSYaml(
      const std::string& yaml,
      const MacOSPolicyResource& resource) {
    return AdmitInstalledYaml(yaml);
  }
  virtual bool DynamicOperationAllowed() const { return true; }
  static CheckedStartupAttempt NewStartupAttempt();
  static bool IsCheckedStartup(const CheckedStartupAttempt& attempt);
  void TrackRawAdmission(const CheckedStartupAttempt& attempt,
                         StartupResult result);
  // The private host-readiness callback runs while its attempt is pending.
  bool AllowsStartupHost(const CheckedStartupAttempt& attempt) const;
  bool AllowsStartupWork(const CheckedStartupAttempt& attempt) const;
  // A later ordinary refusal leaves the confirmed engine's result reportable.
  bool CanReportStartup(const CheckedStartupAttempt& attempt) const;
  void RefuseStartup(const CheckedStartupAttempt& attempt);
  bool CommitStartupSource(const CheckedStartupAttempt& attempt,
                           bool bundled_base,
                           const std::string& identity,
                           bool independently_proven_base = false);
  bool CommitBundledRecoverySource(const std::string& identity);
  bool ReuseStartupSource(const CheckedStartupAttempt& previous,
                          const CheckedStartupAttempt& attempt);
  static void BindLaunchCallbacks(Settings& settings);
  // Diagnostic only. The selection and committed identity must agree before
  // the engine can record a successful VM link for this attempt.
  void RecordAotLink(const CheckedStartupAttempt& attempt,
                     const PreparedBootSource& source,
                     uint64_t linked_entries);
  std::optional<AotLinkActivation> CurrentAotLinkActivation() const;
  virtual bool ValidatePatchSource(const std::string& identity) const {
    return true;
  }
  virtual bool RejectStagedPatch(const std::string& identity) { return false; }
  virtual bool EnforcesInstalledPolicy() const { return false; }
  virtual bool CommitLoadSource(bool bundled_base,
                                const std::string& identity,
                                bool independently_proven_base = false) {
    return true;
  }
  virtual void RecordConfigurationRefusal() {}
  StartupResult InitForStartup(
      const AppConfig& config,
      const EstablishShorebirdHost& establish_host = {});

  /// Initialize the updater with configuration. Checked startup retains the
  /// caller's own admission handle through loading and launch reporting.
  /// @param config Configuration containing release version, paths, and
  /// callbacks
  /// @return true if initialization succeeded
  bool Init(const AppConfig& config);

  /// Validate the next boot patch. If invalid, falls back to last good state.
  virtual void ValidateNextBootPatch() = 0;

  /// Get the path to the patch that will boot on next run.
  /// @return Path to patch, or empty string if no patch available
  virtual std::string NextBootPatchPath() = 0;

  // Require checked selection before native configuration parsing/init.
  virtual bool SupportsPreparedBootSources() const { return false; }
  void RequireCheckedStartup(const CheckedStartupAttempt& attempt);
  void RequirePreparedBootSource(const CheckedStartupAttempt& attempt);
  void RequireSelectionProtocol(const CheckedStartupAttempt& attempt,
                                uint32_t protocol);
  bool RequiresPreparedSelection() const;
  bool UsesPreparedBootSource() const;
  virtual std::unique_ptr<PreparedBootSource> PrepareBootSource();
  std::unique_ptr<PreparedBootSource> PrepareStartupSource(
      const CheckedStartupAttempt& attempt);
  virtual bool ResolveInterpreterKeyV3(uint64_t,
                                       const uint8_t*,
                                       std::string_view,
                                       uint8_t*) {
    return false;
  }
  bool BeginBootSource(uint64_t selection_id,
                       const CheckedStartupAttempt& attempt);
  // Opaque loader failures are retryable; they never condemn signed bytes.
  bool AbortBootSource(uint64_t selection_id);
  bool AbortInvalidBootSource(uint64_t selection_id);
  /// Loads only a begun selection. A returned loader failure freezes BASE;
  /// successful bookkeeping begins the new BASE token before its loader.
  /// Failed bookkeeping permits bundled code only and suppresses success.
  bool LoadPreparedBootSource(
      const CheckedStartupAttempt& attempt,
      const std::function<bool(PreparedBootSource&)>& load_patch,
      const std::function<bool()>& load_base);

  // Boot lifecycle methods. The reports themselves run at most once per
  // process, and later calls are silently ignored. `ReportLaunchSuccess`
  // still attempts the update-thread start on every call, which carries its
  // own guard. See the class comment.
  void ReportLaunchStart(const CheckedStartupAttempt& attempt = {});
  bool ReportLaunchSuccess(const CheckedStartupAttempt& attempt = {});
  bool ReportLaunchFailure(const CheckedStartupAttempt& attempt = {});
  // A typed key refusal freezes BASE for this process, retaining the encrypted
  // candidate for a fresh process. False suppresses updates after I/O failure.
  bool ReportLaunchDeferred(const std::string& expected_patch_path,
                            const CheckedStartupAttempt& attempt = {});

  // Update checking
  virtual bool ShouldAutoUpdate() = 0;
  virtual void StartUpdateThread() = 0;

  // Singleton access
  static Updater& Instance();

  // Test support - allows injecting a mock implementation
  static void SetInstanceForTesting(std::unique_ptr<Updater> instance);
  static void ResetInstanceForTesting();

  /// Resets the once-per-process launch guards, the update-thread guard, and
  /// the remembered `Init` outcome so tests can verify start/success/failure
  /// calls on fresh Updater instances.
  static void ResetLaunchStateForTesting();

 protected:
  Updater() = default;

  // Subclass hooks — called by the public guarded methods above.
  virtual bool DoInit(const AppConfig& config) = 0;
  virtual bool StartupIntegrityOpen() const {
    return DynamicOperationAllowed();
  }
  virtual bool DoInitWithHost(const AppConfig& config,
                              const EstablishShorebirdHost& establish_host);
  virtual StartupResult InitFailureResult() const;
  virtual bool DoBeginBootSource(uint64_t selection_id) { return false; }
  virtual bool DoAbortBootSource(uint64_t selection_id) { return false; }
  virtual bool DoAbortInvalidBootSource(uint64_t selection_id) { return false; }
  virtual void DoReportLaunchStart() = 0;
  virtual void DoReportLaunchSuccess() = 0;
  virtual void DoReportLaunchFailure() = 0;
  virtual bool DoReportLaunchDeferred(const std::string& expected_patch_path) {
    return false;
  }

 private:
  // Starts the update thread at most once per process, if the updater is
  // configured and auto-update is on. Called from `ReportLaunchSuccess`.
  void MaybeStartUpdateThread(const CheckedStartupAttempt& attempt);
  StartupResult FinishCheckedStartup(const CheckedStartupAttempt& attempt,
                                     StartupResult result);
  bool IsCurrentAdmitted(const CheckedStartupAttempt& attempt) const;
  void ArmCheckedStartup(const CheckedStartupAttempt& attempt, bool refused);

  static std::unique_ptr<Updater> instance_;
  static std::mutex instance_mutex_;
  static std::mutex prepared_load_mutex_;
  static std::atomic<uint64_t> loaded_selection_id_;
  static std::mutex startup_mutex_;
  static CheckedStartupAttempt current_startup_;

  // Once-per-process guards for launch lifecycle.
  static std::atomic<bool> prepared_sources_;
  static std::atomic<uint32_t> required_selection_protocol_;
  static std::atomic<bool> prepared_recovery_failed_;
  static std::atomic<bool> launch_started_;
  static std::atomic<bool> launch_completed_;
  static std::atomic<bool> launch_report_finished_;
  // Whether any `Init` succeeded; the update thread needs a configured
  // updater. Latched, never cleared outside tests.
  static std::atomic<bool> initialized_;
  // Separate from the launch guards above: a reported failure must not stop
  // a later successful boot from starting the thread. See the class comment.
  static std::atomic<bool> update_thread_started_;
};

/// No-op implementation for unsupported platforms.
/// All methods are safe to call but do nothing.
class NoOpUpdater : public Updater {
 public:
  NoOpUpdater() = default;
  ~NoOpUpdater() override = default;

  bool DoInit(const AppConfig& config) override {
    return config.max_native_image_bytes == 0 && !config.UsesPreparedSelection();
  }
  void ValidateNextBootPatch() override {}
  std::string NextBootPatchPath() override { return ""; }
  void DoReportLaunchStart() override {}
  void DoReportLaunchSuccess() override {}
  void DoReportLaunchFailure() override {}
  bool ShouldAutoUpdate() override { return false; }
  void StartUpdateThread() override {}
};

#if SHOREBIRD_PLATFORM_SUPPORTED
/// Production implementation that wraps the Rust updater C API.
/// Only available on supported platforms (Android, iOS, macOS, Windows, Linux).
class RealUpdater : public Updater {
 public:
  RealUpdater() = default;
  ~RealUpdater() override = default;

  bool SupportsPreparedBootSources() const override;
  std::string UpdaterSecurityProfile() const override;
  std::string IntegrityStatus() const override;
  StartupResult AdmitInstalledYaml(const std::string& yaml) override;
  StartupResult AdmitInstalledMacOSYaml(
      const std::string& yaml,
      const MacOSPolicyResource& resource) override;
  bool DynamicOperationAllowed() const override;
  bool StartupIntegrityOpen() const override;
  bool ValidatePatchSource(const std::string& identity) const override;
  bool RejectStagedPatch(const std::string& identity) override;
#if SHOREBIRD_SECURITY_HARDENED
  bool EnforcesInstalledPolicy() const override { return true; }
#endif
  bool CommitLoadSource(bool bundled_base,
                        const std::string& identity,
                        bool independently_proven_base = false) override;
  void RecordConfigurationRefusal() override;
  StartupResult InitFailureResult() const override;
  bool DoInit(const AppConfig& config) override;
  bool DoInitWithHost(const AppConfig& config,
                      const EstablishShorebirdHost& establish_host) override;
  std::unique_ptr<PreparedBootSource> PrepareBootSource() override;
  bool ResolveInterpreterKeyV3(uint64_t selection_id,
                               const uint8_t* sha256,
                               std::string_view key_id,
                               uint8_t* out) override;
  bool DoBeginBootSource(uint64_t selection_id) override;
  bool DoAbortBootSource(uint64_t selection_id) override;
  bool DoAbortInvalidBootSource(uint64_t selection_id) override;
  void ValidateNextBootPatch() override;
  std::string NextBootPatchPath() override;
  void DoReportLaunchStart() override;
  void DoReportLaunchSuccess() override;
  void DoReportLaunchFailure() override;
  bool DoReportLaunchDeferred(const std::string& expected_patch_path) override;
  bool ShouldAutoUpdate() override;
  void StartUpdateThread() override;
};
#endif  // SHOREBIRD_PLATFORM_SUPPORTED

/// Mock implementation for testing.
/// Tracks call counts and can be queried to verify behavior.
class MockUpdater : public Updater {
 public:
  MockUpdater() = default;
  ~MockUpdater() override = default;

  bool DoInit(const AppConfig& config) override;
  void ValidateNextBootPatch() override;
  std::string NextBootPatchPath() override;
  void DoReportLaunchStart() override;
  void DoReportLaunchSuccess() override;
  void DoReportLaunchFailure() override;
  bool DoReportLaunchDeferred(const std::string& expected_patch_path) override;
  bool ShouldAutoUpdate() override;
  void StartUpdateThread() override;

  // Test accessors
  int init_count() const { return init_count_; }
  int validate_count() const { return validate_count_; }
  int launch_start_count() const { return launch_start_count_; }
  int launch_success_count() const { return launch_success_count_; }
  int launch_failure_count() const { return launch_failure_count_; }
  int launch_deferred_count() const { return launch_deferred_count_; }
  int start_update_thread_count() const { return start_update_thread_count_; }
  const std::vector<std::string>& call_log() const { return call_log_; }

  // Last init parameters (for verification)
  const std::string& last_release_version() const {
    return last_release_version_;
  }
  const std::string& last_yaml_config() const { return last_yaml_config_; }

  // Test configuration
  void set_init_result(bool value) { init_result_ = value; }
  void set_should_auto_update(bool value) { should_auto_update_ = value; }
  void set_launch_deferred_result(bool value) {
    launch_deferred_result_ = value;
  }
  void set_next_boot_patch_path(const std::string& path) {
    next_boot_patch_path_ = path;
  }
  void set_updater_security_profile(const std::string& profile) {
    updater_security_profile_ = profile;
  }
  std::string UpdaterSecurityProfile() const override {
    return updater_security_profile_.empty() ? EngineSecurityProfile()
                                             : updater_security_profile_;
  }
  void set_integrity_status(const std::string& status) {
    integrity_status_ = status;
  }
  std::string IntegrityStatus() const override {
    return integrity_status_.empty() ? Updater::IntegrityStatus()
                                     : integrity_status_;
  }

  // Reset all counters and logs
  void Reset();

 private:
  int init_count_ = 0;
  int validate_count_ = 0;
  int launch_start_count_ = 0;
  int launch_success_count_ = 0;
  int launch_failure_count_ = 0;
  int launch_deferred_count_ = 0;
  int start_update_thread_count_ = 0;
  bool init_result_ = true;
  bool should_auto_update_ = false;
  bool launch_deferred_result_ = true;
  std::string next_boot_patch_path_;
  std::string updater_security_profile_;
  std::string integrity_status_;
  std::string last_release_version_;
  std::string last_yaml_config_;
  std::vector<std::string> call_log_;
};

}  // namespace shorebird
}  // namespace flutter

#endif  // FLUTTER_SHELL_COMMON_SHOREBIRD_UPDATER_H_
