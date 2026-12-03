#ifndef FLUTTER_SHELL_COMMON_SHOREBIRD_SHOREBIRD_H_
#define FLUTTER_SHELL_COMMON_SHOREBIRD_SHOREBIRD_H_

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "flutter/common/settings.h"
#include "flutter/fml/memory/ref_ptr.h"
#include "flutter/runtime/shorebird/interpreter_patch.h"
#include "flutter/shell/common/shorebird/updater.h"
#include "shell/platform/embedder/embedder.h"

namespace flutter {

class DartSnapshot;
namespace shorebird {
struct AppConfig;
}

// Installed policy is admitted before platform metadata or YAML-driven
// routing. Nested configuration consumes these exact owned bytes.
class InstalledShorebirdPolicy {
 public:
  explicit InstalledShorebirdPolicy(
      std::string bytes,
      std::optional<shorebird::MacOSPolicyResource> macos_resource =
          std::nullopt);
  const std::string& bytes() const { return bytes_; }
  shorebird::StartupResult result() const { return result_; }
  bool admitted() const {
    return result_ == shorebird::StartupResult::kAdmitted;
  }
  const shorebird::CheckedStartupAttempt& attempt() const { return attempt_; }
  bool requires_prepared_selection() const { return requires_prepared_selection_; }
  const std::optional<shorebird::MacOSPolicyResource>& macos_resource() const {
    return macos_resource_;
  }

 private:
  const std::string bytes_;
  const std::optional<shorebird::MacOSPolicyResource> macos_resource_;
  const shorebird::StartupResult result_;
  const shorebird::CheckedStartupAttempt attempt_;
  bool requires_prepared_selection_ = false;
};

constexpr size_t kMaxInstalledShorebirdYamlBytes = 1024 * 1024;
std::string ReadInstalledShorebirdYaml(const std::string& path);
shorebird::StartupResult RefuseShorebirdConfiguration(
    const shorebird::CheckedStartupAttempt& attempt);

// The first-party embedders call the public Initialize proc synchronously.
// Only their admitted attempt may enable updater accounting in its Settings.
class ScopedShorebirdLaunch {
 public:
  explicit ScopedShorebirdLaunch(bool configured,
                                 shorebird::CheckedStartupAttempt attempt,
                                 const Settings* native_snapshot = nullptr);
  ~ScopedShorebirdLaunch();
  static void Apply(Settings& settings);

 private:
  const bool previous_;
  const shorebird::CheckedStartupAttempt previous_attempt_;
  const Settings* const previous_native_snapshot_;
};

// Release-owned resource policy, independent of unsigned patch metadata. The
// current measured fixtures top out at 13,336,480 bytes (~40x below this
// budget); they do not represent every application. Larger releases can
// override this in compiled shorebird.yaml using native_patch_max_bytes.
constexpr uint64_t kDefaultNativePatchMaxBytes = 512ULL * 1024 * 1024;
bool ResolveNativePatchMaxBytes(const std::string& compiled_yaml,
                                uint64_t explicit_max_bytes,
                                uint64_t& max_bytes);

/// Version and build number of the release.
/// Used by ShorebirdConfigArgs.
struct ReleaseVersion {
  std::string version;
  std::string build_number;
};

/// Arguments for ConfigureShorebird.
/// Used by Desktop implementations.
struct ShorebirdConfigArgs {
  std::string code_cache_path;
  std::string app_storage_path;
  std::string release_app_library_path;
  std::string shorebird_yaml;
  ReleaseVersion release_version;
  uint64_t max_native_image_bytes = 0;
  std::string assets_path;
  // Borrowed only for a synchronous first-party startup.
  const InstalledShorebirdPolicy* installed_policy = nullptr;

  ShorebirdConfigArgs(std::string code_cache_path,
                      std::string app_storage_path,
                      std::string release_app_library_path,
                      std::string shorebird_yaml,
                      ReleaseVersion release_version)
      : code_cache_path(code_cache_path),
        app_storage_path(app_storage_path),
        release_app_library_path(release_app_library_path),
        shorebird_yaml(shorebird_yaml),
        release_version(release_version) {}
};

/// Newer api, used by Desktop implementations.
/// Does not directly manipulate Settings.
/// Sets |patch_path| to the patch to boot, or clears it when there is none.
/// Load it with LoadPatchOrBase.
bool ConfigureShorebird(const ShorebirdConfigArgs& args,
                        std::string& patch_path);
shorebird::StartupResult ConfigureShorebird(
    const ShorebirdConfigArgs& args,
    const InstalledShorebirdPolicy& policy,
    std::string& patch_path,
    bool select_legacy_patch = true,
    const shorebird::EstablishShorebirdHost& establish_host = {});

// Private macOS full-profile settings route. Preserves the desktop updater's
// app-id cache scope and whole-framework input. V1 updater/key availability
// never prevents installing bundled base; v2 requires checked initialization.
bool ConfigureShorebirdInterpreter(
    const ShorebirdConfigArgs& args,
    Settings& settings,
    const InstalledShorebirdPolicy* policy = nullptr,
    const std::function<shorebird::HostReadiness(const std::string&)>&
        establish_host = {});

// Shared signed release expectations; callers supply their trusted platform.
std::shared_ptr<const shorebird::InterpreterPatchConfig>
CreateInterpreterPatchConfig(
    const std::string& yaml,
    const std::string& release_version,
    const std::string& active_path,
    const shorebird::InterpreterReplacementBaseConfig* base,
    shorebird::InterpreterPatchTarget target);

// Invalid or duplicate compiled markers also require checked selection.
bool PreparedSelectionIsMarked(const std::string& compiled_yaml);
std::string ShorebirdHostArch();
std::string ReleaseScopeAssetName(const std::string& platform,
                                  const std::string& arch);
// Copies a bounded platform asset into owned bytes (used by APK transport).
bool LoadCompiledReleaseScopeAsset(
    const std::string& platform,
    const std::string& arch,
    const std::function<std::unique_ptr<fml::Mapping>(const std::string&)>&
        load,
    std::string* scope_json);
// Prepared selection uses the packaged Android libapp.so baseline. The
// loader's optional prepended overrides must not disagree with APK measurement.
bool ValidateAndroidNativeReleaseLibraryPaths(
    const std::vector<std::string>& paths);

void ResetReleaseBaselineForTesting();
// Returns false for a malformed protocol marker or invalid compiled scope.
// A prepared protocol marker requires checked tokens even if configuration fails.
bool ConfigurePreparedSelection(shorebird::AppConfig& config,
                          const std::string& assets_path,
                          const std::string& platform,
                          const std::string& arch,
                          const std::string* compiled_scope_json = nullptr);
shorebird::StartupResult InitializeWithReleaseBaseline(
    const shorebird::AppConfig& config,
    const shorebird::EstablishShorebirdHost& establish_host = {});

/// Loads the AOT code for this boot with |load|, which returns whether it
/// loaded the library at the path it is given. Tries |patch_path| first,
/// unless it is empty. If the patch does not load, reports the launch as
/// failed, so the updater marks the patch bad and sends a failure event, and
/// loads |base_path|, the release's own code, instead. Returns whether the
/// last load succeeded. Used by the desktop embedders, which load the AOT
/// library themselves before any Shell exists.
bool LoadPatchOrBase(const std::string& patch_path,
                     const std::string& base_path,
                     const std::function<bool(const std::string&)>& load);

/// Older api used by iOS and Android, directly manipulates Settings.
shorebird::StartupResult ConfigureShorebird(
    std::string code_cache_path,
    std::string app_storage_path,
    Settings& settings,
    const std::string& shorebird_yaml,
    const std::string& version,
    const std::string& version_code,
    uint64_t max_native_image_bytes = 0,
    const std::string* compiled_scope_json = nullptr);
shorebird::StartupResult ConfigureShorebird(
    std::string code_cache_path,
    std::string app_storage_path,
    Settings& settings,
    const InstalledShorebirdPolicy& policy,
    const std::string& version,
    const std::string& version_code,
    uint64_t max_native_image_bytes = 0,
    const std::string* compiled_scope_json = nullptr);

// Parse the signed compiled profile before updater initialization. Retain an
// invalid full-profile config so runtime startup fails closed. Absent/false is
// the legacy profile and returns nullptr. Exposed for focused config tests.
std::shared_ptr<const shorebird::InterpreterReplacementBaseConfig>
LoadInterpreterReplacementBaseConfig(const std::string& yaml,
                                     const std::string& assets_path);

/// Used for reading app_id from shorebird.yaml.
/// Exposed for testing.
std::string GetValueFromYaml(const std::string& yaml, const std::string& key);

}  // namespace flutter

#endif  // FLUTTER_SHELL_COMMON_SHOREBIRD_SHOREBIRD_H_
