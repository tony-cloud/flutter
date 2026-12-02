#include "flutter/shell/platform/linux/fl_shorebird.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <fstream>
#include <string>

#include "flutter/fml/file.h"
#include "flutter/fml/logging.h"
#include "flutter/fml/paths.h"
#include "flutter/shell/common/shorebird/shorebird.h"
#include "rapidjson/document.h"

// Namespaced to avoid Google style warnings.
namespace flutter {

gboolean SetUpShorebird(const char* assets_path,
                        const char* original_aot_path,
                        std::string& patch_path) {
  shorebird::CheckedStartupAttempt attempt;
  return SetUpShorebirdForStartup(assets_path, original_aot_path, patch_path,
                                  attempt) ==
         shorebird::StartupResult::kAdmitted;
}

shorebird::StartupResult SetUpShorebirdForStartup(
    const char* assets_path,
    const char* original_aot_path,
    std::string& patch_path,
    shorebird::CheckedStartupAttempt& attempt,
    bool* development_fixture) {
  patch_path.clear();
  if (development_fixture) {
    *development_fixture = false;
  }
  const std::string assets = assets_path ? assets_path : "";
  const auto yaml_path =
      assets.empty() ? std::string()
                     : fml::paths::JoinPaths({assets, "shorebird.yaml"});
#if SHOREBIRD_SECURITY_HARDENED
  const auto scope_path = fml::paths::JoinPaths(
      {assets, ReleaseScopeAssetName("linux", ShorebirdHostArch())});
  shorebird::BindLinuxInstallPaths(
      yaml_path, original_aot_path ? original_aot_path : "", scope_path);
#endif
  const InstalledShorebirdPolicy policy(ReadInstalledShorebirdYaml(yaml_path));
  attempt = policy.attempt();
  if (!policy.admitted()) {
    return policy.result();
  }
#if !SHOREBIRD_SECURITY_HARDENED
  if (policy.bytes().empty()) {
    return shorebird::StartupResult::kUnconfigured;
  }
#endif
  if (!original_aot_path || !*original_aot_path) {
    return RefuseShorebirdConfiguration(attempt);
  }
  std::string code_cache_path =
      fml::paths::JoinPaths({g_get_home_dir(), ".shorebird_cache"});
  auto version_json_path = fml::paths::JoinPaths({assets, "version.json"});
  std::ifstream input(version_json_path);
  if (!input) {
    return RefuseShorebirdConfiguration(attempt);
  }
  std::string json_contents{std::istreambuf_iterator<char>(input),
                            std::istreambuf_iterator<char>()};

  rapidjson::Document json_doc;
  json_doc.Parse(json_contents.c_str());
  if (json_doc.HasParseError()) {
    // Could not parse version file, aborting.
    return RefuseShorebirdConfiguration(attempt);
  }

  if (!json_doc.IsObject() || !json_doc.HasMember("version") ||
      !json_doc["version"].IsString() || !json_doc.HasMember("build_number") ||
      !json_doc["build_number"].IsString())
    return RefuseShorebirdConfiguration(attempt);
  const auto version_map = json_doc.GetObject();
  ReleaseVersion release_version{version_map["version"].GetString(),
                                 version_map["build_number"].GetString()};

  ShorebirdConfigArgs shorebird_args(code_cache_path, code_cache_path,
                                     original_aot_path, "", release_version);
  shorebird_args.assets_path = assets;
  const auto result = ConfigureShorebird(shorebird_args, policy, patch_path);
  if (development_fixture && result == shorebird::StartupResult::kAdmitted) {
    *development_fixture =
        GetValueFromYaml(policy.bytes(), "deployment_trust") ==
        "development-fixture";
  }
  return result;
}

bool LoadLinuxBundledAot(const char* original_aot_path,
                         shorebird::StartupResult startup,
                         const shorebird::CheckedStartupAttempt& attempt,
                         bool development_fixture,
                         const std::function<bool(int)>& load_fd) {
  using shorebird::StartupResult;
  if (!original_aot_path || !load_fd ||
      (startup != StartupResult::kAdmitted &&
       startup != StartupResult::kIntegrityRefused)) {
    return false;
  }
  fml::UniqueFD fd(startup == StartupResult::kIntegrityRefused
                       ? shorebird::OpenLinuxBundledBase()
                       : shorebird::OpenAdmittedLinuxBase());
  struct stat installed = {};
  struct stat requested = {};
  const bool matches_packaged_original =
      fd.is_valid() && fstat(fd.get(), &installed) == 0 &&
      stat(original_aot_path, &requested) == 0 &&
      installed.st_dev == requested.st_dev &&
      installed.st_ino == requested.st_ino;
  if (!matches_packaged_original) {
    if (startup != StartupResult::kAdmitted || !development_fixture) {
      return false;
    }
    fd.reset(open(original_aot_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
  }
  if (!fd.is_valid() || fstat(fd.get(), &installed) != 0 ||
      !S_ISREG(installed.st_mode)) {
    return false;
  }
  fml::FileMapping image(fd);
  const auto identity = shorebird::ImageSourceIdentity('B', image) + ":" +
                        std::to_string(installed.st_dev) + ":" +
                        std::to_string(installed.st_ino);
  auto& updater = shorebird::Updater::Instance();
  const bool recovery = startup == StartupResult::kIntegrityRefused;
  if (!image.GetMapping() ||
      !(recovery ? updater.CommitBundledRecoverySource(identity)
                 : updater.CommitStartupSource(attempt, true, identity))) {
    return false;
  }
  const bool loaded = load_fd(fd.release());
  if (!loaded && !recovery) {
    updater.ReportLaunchFailure(attempt);
  }
  return loaded;
}

}  // namespace flutter
