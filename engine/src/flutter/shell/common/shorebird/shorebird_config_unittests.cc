// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#include "flutter/shell/common/shorebird/shorebird.h"

#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <utility>
#include <vector>

#include "flutter/fml/closure.h"
#include "flutter/fml/file.h"
#include "flutter/fml/paths.h"
#include "flutter/runtime/shorebird/interpreter_patch.h"
#include "flutter/shell/common/shorebird/updater.h"
#include "gtest/gtest.h"

namespace flutter::testing {

namespace {

class ScopedMockUpdater final {
 public:
  ScopedMockUpdater() {
    shorebird::Updater::ResetLaunchStateForTesting();
    auto updater = std::make_unique<shorebird::MockUpdater>();
    updater_ = updater.get();
    shorebird::Updater::SetInstanceForTesting(std::move(updater));
  }

  ~ScopedMockUpdater() {
    shorebird::Updater::ResetInstanceForTesting();
    shorebird::Updater::ResetLaunchStateForTesting();
  }

  ScopedMockUpdater(const ScopedMockUpdater&) = delete;
  ScopedMockUpdater& operator=(const ScopedMockUpdater&) = delete;

  shorebird::MockUpdater& updater() { return *updater_; }

 private:
  shorebird::MockUpdater* updater_;
};

}  // namespace

TEST(Shorebird, V3InterpreterUsesCompiledReleaseTrustWithoutLegacyRsa) {
  const std::string policy =
      "aot_patch_runtime_mode: dart-bytecode-interpreter\n"
      "patch_response_verification: required\n"
      "patch_verification: strict\n"
      "aot_patch_key_id: legacy-key\n";
  const auto config = [&](const std::string& marker) {
    return CreateInterpreterPatchConfig(
        policy + marker, "1.0+1", "/selected/envelope", nullptr,
        shorebird::InterpreterPatchTarget::kIOSArm64);
  };
  const auto v3 = config("selection_protocol: 3\n");
  ASSERT_TRUE(v3);
  EXPECT_EQ(v3->selection_protocol, 3u);
  EXPECT_TRUE(v3->strict_verification);
  EXPECT_TRUE(v3->key_id.empty());
  const auto v2 = config("selection_protocol: 2\n");
  ASSERT_TRUE(v2);
  EXPECT_FALSE(v2->strict_verification);
  EXPECT_EQ(v2->key_id, "legacy-key");
}

TEST(Shorebird, PreparedScopeNeverDowngradesWhenMissingOrAmbiguous) {
  for (const auto& yaml : {"selection_protocol: 2\n", "selection_protocol: 3\n",
                           "selection_protocol: 9\n",
                           "selection_protocol: 1\nselection_protocol: 2\n"}) {
    shorebird::Updater::ResetLaunchStateForTesting();
    shorebird::AppConfig config;
    config.yaml_config = yaml;
    EXPECT_FALSE(
        ConfigurePreparedSelection(config, "/missing/assets", "macos", "aarch64"));
    EXPECT_NE(config.selection_protocol, 1u);
    EXPECT_TRUE(shorebird::Updater::Instance().UsesPreparedBootSource());
    // A different engine's legacy initializer cannot recover by downgrading.
    shorebird::MockUpdater mock;
    EXPECT_FALSE(mock.Init(shorebird::AppConfig{}));
    EXPECT_EQ(mock.init_count(), 0);
  }
  shorebird::Updater::ResetLaunchStateForTesting();
}
TEST(Shorebird, V2OriginalBytecodeStreamIsIndependentOwnedAndFreshOnEveryOpen) {
  ResetReleaseBaselineForTesting();
  const fml::ScopedCleanupClosure reset_baseline(
      ResetReleaseBaselineForTesting);
  ScopedMockUpdater fixture;
  auto& updater = fixture.updater();
  fml::ScopedTemporaryDirectory assets;
  auto write = [&](const char* name, const std::string& data) {
    std::ofstream stream(fml::paths::JoinPaths({assets.path(), name}),
                         std::ios::binary);
    stream << data;
  };
  const std::string hash(64, 'a');
  const auto scope =
      R"({"app_id":"app","release_version":"1.0+1","platform":"ios","arch":"aarch64","base_artifact_hash":")" +
      hash +
      R"(","host_abi_hash":null,"runtime_profile":"interpreter-structural"})";
  const char* scope_name = "shorebird_release_scope_ios_aarch64.json";
  write(scope_name, scope);
  write(shorebird::kInterpreterBaseAsset, "original-released-bytecode");
  shorebird::AppConfig config;
  config.release_version = "1.0+1";
  config.yaml_config =
      "selection_protocol: 2\napp_id: app\n"
      "aot_patch_runtime_mode: dart-bytecode-interpreter\n"
      "aot_patch_structural_updates: true\naot_patch_base_snapshot_hash: " +
      hash + "\n";
  const InstalledShorebirdPolicy refused_policy(config.yaml_config);
  ASSERT_TRUE(refused_policy.admitted());
  config.startup_attempt = refused_policy.attempt();
  ASSERT_TRUE(ConfigurePreparedSelection(config, assets.path(), "ios", "aarch64"));
  EXPECT_EQ(config.release_scope_json, scope);
  EXPECT_EQ(config.file_callbacks.open, nullptr);
  const auto& callbacks = config.release_baseline_callbacks;
  ASSERT_NE(callbacks.open, nullptr);
  EXPECT_EQ(callbacks.open(), nullptr);
  updater.set_init_result(false);
  EXPECT_EQ(InitializeWithReleaseBaseline(config),
            shorebird::StartupResult::kConfigurationRefused);
  EXPECT_EQ(callbacks.open(), nullptr);

  updater.set_init_result(true);
  EXPECT_EQ(InitializeWithReleaseBaseline(config),
            shorebird::StartupResult::kIncompatible);
  EXPECT_EQ(updater.init_count(), 1);
  EXPECT_EQ(callbacks.open(), nullptr);

  const InstalledShorebirdPolicy admitted_policy(config.yaml_config);
  ASSERT_TRUE(admitted_policy.admitted());
  config.startup_attempt = admitted_policy.attempt();
  ASSERT_TRUE(ConfigurePreparedSelection(config, assets.path(), "ios", "aarch64"));
  // Changes to the asset path after configuration cannot alter these streams.
  write(shorebird::kInterpreterBaseAsset, "another-file-at-the-same-path");
  EXPECT_EQ(callbacks.open(), nullptr);
  ASSERT_EQ(InitializeWithReleaseBaseline(config),
            shorebird::StartupResult::kAdmitted);
  EXPECT_EQ(updater.init_count(), 2);
  EXPECT_FALSE(updater.AllowsStartupWork(refused_policy.attempt()));
  EXPECT_TRUE(updater.AllowsStartupWork(admitted_policy.attempt()));
  void* first = callbacks.open();
  void* second = callbacks.open();
  ASSERT_NE(first, nullptr);
  ASSERT_NE(second, nullptr);
  uint8_t bytes[64] = {};
  EXPECT_EQ(callbacks.read(first, bytes, 8), 8u);
  const auto count = callbacks.read(second, bytes, sizeof(bytes));
  EXPECT_EQ(std::string(reinterpret_cast<char*>(bytes), count),
            "original-released-bytecode");
  EXPECT_EQ(callbacks.seek(first, 0, SEEK_SET), 0);
  EXPECT_EQ(callbacks.read(first, bytes, 8), 8u);
  EXPECT_EQ(std::string(reinterpret_cast<char*>(bytes), 8), "original");
  EXPECT_EQ(callbacks.seek(first, -100, SEEK_CUR), -1);
  callbacks.close(first);
  callbacks.close(second);
  // Duplicate/extra scope members and a different host architecture fail.
  write(scope_name, scope.substr(0, scope.size() - 1) + ",\"unknown\":null}");
  EXPECT_FALSE(ConfigurePreparedSelection(config, assets.path(), "ios", "aarch64"));
  write(scope_name, scope);
  EXPECT_FALSE(ConfigurePreparedSelection(config, assets.path(), "ios", "x86_64"));
}

TEST(Shorebird, InitializeWithReleaseBaselineRejectsMismatchedBaseline) {
  ResetReleaseBaselineForTesting();
  const fml::ScopedCleanupClosure reset_baseline(
      ResetReleaseBaselineForTesting);
  ScopedMockUpdater fixture;
  fml::ScopedTemporaryDirectory assets;
  auto write = [&](const char* name, const std::string& data) {
    std::ofstream stream(fml::paths::JoinPaths({assets.path(), name}),
                         std::ios::binary);
    stream << data;
  };
  const std::string hash(64, 'a');
  const auto scope =
      R"({"app_id":"app","release_version":"1.0+1","platform":"ios","arch":"aarch64","base_artifact_hash":")" +
      hash +
      R"(","host_abi_hash":null,"runtime_profile":"interpreter-structural"})";
  write("shorebird_release_scope_ios_aarch64.json", scope);
  write(shorebird::kInterpreterBaseAsset, "original-released-bytecode");

  shorebird::AppConfig first;
  first.release_version = "1.0+1";
  first.yaml_config =
      "selection_protocol: 2\napp_id: app\n"
      "aot_patch_runtime_mode: dart-bytecode-interpreter\n"
      "aot_patch_structural_updates: true\naot_patch_base_snapshot_hash: " +
      hash + "\n";
  const InstalledShorebirdPolicy first_policy(first.yaml_config);
  ASSERT_TRUE(first_policy.admitted());
  first.startup_attempt = first_policy.attempt();
  ASSERT_TRUE(
      ConfigurePreparedSelection(first, assets.path(), "ios", "aarch64"));
  ASSERT_EQ(InitializeWithReleaseBaseline(first),
            shorebird::StartupResult::kAdmitted);

  write(shorebird::kInterpreterBaseAsset, "mutated-released-bytecode");
  shorebird::AppConfig second = first;
  const InstalledShorebirdPolicy second_policy(second.yaml_config);
  ASSERT_TRUE(second_policy.admitted());
  second.startup_attempt = second_policy.attempt();
  ASSERT_TRUE(
      ConfigurePreparedSelection(second, assets.path(), "ios", "aarch64"));
  EXPECT_EQ(InitializeWithReleaseBaseline(second),
            shorebird::StartupResult::kConfigurationRefused);
  EXPECT_FALSE(fixture.updater().AllowsStartupWork(second_policy.attempt()));
}

TEST(Shorebird, MacFullScopeAcceptsBothWireArchitecturesAndRejectsReplay) {
  fml::ScopedTemporaryDirectory assets;
  {
    std::ofstream file(fml::paths::JoinPaths(
        {assets.path(), shorebird::kReplacementBaseAsset}));
    file << "signed-original-full-baseline";
  }
  for (const auto* arch : {"aarch64", "x86_64"}) {
    ResetReleaseBaselineForTesting();
    shorebird::Updater::ResetLaunchStateForTesting();
    shorebird::AppConfig config;
    config.release_version = "1.0+1";
    config.yaml_config =
        "selection_protocol: 2\napp_id: app\n"
        "aot_patch_runtime_mode: dart-bytecode-interpreter\n"
        "aot_patch_full_replacement: true\naot_patch_host_abi: " +
        std::string(64, 'a') +
        "\naot_patch_base_snapshot_hash: " + std::string(64, 'b') + "\n";
    const auto scope =
        R"({"app_id":"app","release_version":"1.0+1","platform":"macos","arch":")" +
        std::string(arch) + R"(","base_artifact_hash":")" +
        std::string(64, 'b') + R"(","host_abi_hash":")" + std::string(64, 'a') +
        R"(","runtime_profile":"interpreter-full"})";
    ASSERT_TRUE(
        ConfigurePreparedSelection(config, assets.path(), "macos", arch, &scope));
    EXPECT_EQ(config.release_scope_json, scope);
    ASSERT_NE(config.release_baseline_callbacks.open, nullptr);
    // A swapped scope remains invalid even at the host's expected asset name.
    EXPECT_FALSE(ConfigurePreparedSelection(
        config, assets.path(), "macos",
        std::string(arch) == "x86_64" ? "aarch64" : "x86_64", &scope));
    EXPECT_FALSE(
        ConfigurePreparedSelection(config, assets.path(), "ios", arch, &scope));
    EXPECT_FALSE(ConfigurePreparedSelection(
        config, assets.path(), "macos",
        std::string(arch) == "x86_64" ? "x64" : "arm64", &scope));
    for (const auto* profile : {"interpreter-body", "interpreter-structural"}) {
      auto unsupported = scope;
      unsupported.replace(unsupported.find("interpreter-full"),
                          std::strlen("interpreter-full"), profile);
      EXPECT_FALSE(ConfigurePreparedSelection(config, assets.path(), "macos", arch,
                                        &unsupported));
    }
  }
  ResetReleaseBaselineForTesting();
  shorebird::Updater::ResetLaunchStateForTesting();
}

std::string NativeScope(const std::string& platform, const std::string& arch) {
  return R"({"app_id":"app","release_version":"1.0+1","platform":")" +
         platform + R"(","arch":")" + arch + R"(","base_artifact_hash":")" +
         std::string(64, 'a') +
         R"(","host_abi_hash":null,"runtime_profile":"native-aot"})";
}

TEST(Shorebird, IosAotLinkRequiresV3HardenedDeviceScope) {
  ScopedMockUpdater fixture;
  auto scope = NativeScope("ios", "aarch64");
  scope.replace(scope.find("native-aot"), 10, "ios-aot-link");
  const std::string policy =
      "app_id: app\nselection_protocol: 3\nsecurity_profile: hardened\n"
      "aot_patch_runtime_mode: ios-aot-link\n";
  const auto accepts = [](const std::string& yaml, const std::string& json) {
    shorebird::AppConfig config;
    config.release_version = "1.0+1";
    config.yaml_config = yaml;
    return ConfigurePreparedSelection(config, "", "ios", "aarch64", &json) &&
           config.ios_aot_link && config.installation_key_app_id == "app" &&
           !config.release_baseline;
  };
  ASSERT_TRUE(accepts(policy, scope));
  for (const auto* extra : {"aot_patch_host_abi: invalid\n",
                            "diversification_profile_id: invalid\n",
                            "security_development_exceptions: true\n",
                            "aot_patch_structural_updates: true\n",
                            "aot_patch_full_replacement: true\n",
                            "aot_patch_base_snapshot_hash: invalid\n"}) {
    EXPECT_FALSE(accepts(policy + extra, scope));
  }
  for (const auto* version : {"1", "2"}) {
    auto yaml = policy;
    yaml.replace(yaml.find('3'), 1, version);
    EXPECT_FALSE(accepts(yaml, scope));
  }
  auto diversified = policy;
  diversified.insert(diversified.find("hardened") + 8, "-diversified");
  EXPECT_FALSE(accepts(diversified, scope));
  auto invalid_hash = scope;
  invalid_hash[invalid_hash.find(std::string(64, 'a'))] = 'A';
  EXPECT_FALSE(accepts(policy, invalid_hash));
  EXPECT_FALSE(accepts(policy, NativeScope("ios", "aarch64")));
  auto wrong_arch = scope;
  wrong_arch.replace(wrong_arch.find("aarch64"), 7, "x86_64");
  EXPECT_FALSE(accepts(policy, wrong_arch));
}

TEST(Shorebird, LegacyAotLinkFixtureRequiresAbsentSelectionMarker) {
  ScopedMockUpdater fixture;
  shorebird::AppConfig config;
  config.yaml_config = "aot_patch_runtime_mode: ios-aot-link\n";
  EXPECT_EQ(ConfigurePreparedSelection(config, "", "ios", "aarch64"),
            std::string_view(shorebird::EngineSecurityProfile()) == "legacy");
  EXPECT_FALSE(config.ios_aot_link);
  config.yaml_config += "selection_protocol: 1\n";
  EXPECT_FALSE(ConfigurePreparedSelection(config, "", "ios", "aarch64"));
}

TEST(Shorebird, V3InstallationNamespaceFollowsTheAdmittedAppId) {
  ScopedMockUpdater fixture;
  shorebird::AppConfig config;
  config.release_version = "1.0+1";
  constexpr char kAppA[] = "11111111-1111-4111-8111-111111111111";
  constexpr char kAppB[] = "22222222-2222-4222-8222-222222222222";
  const auto configure_app = [&](const std::string& app_id) {
    config.yaml_config = "app_id: " + app_id + "\nselection_protocol: 3\n";
  };
  auto scope = NativeScope("android", "aarch64");
  scope.replace(scope.find("\"app\"") + 1, 3, kAppA);
  configure_app(kAppA);
  ASSERT_TRUE(ConfigurePreparedSelection(config, "", "android", "aarch64", &scope));
  EXPECT_EQ(config.installation_key_app_id, kAppA);

  configure_app(kAppB);
  EXPECT_FALSE(ConfigurePreparedSelection(config, "", "android", "aarch64", &scope));
  EXPECT_TRUE(config.installation_key_app_id.empty());
  scope.replace(scope.find(kAppA), sizeof(kAppA) - 1, kAppB);
  ASSERT_TRUE(ConfigurePreparedSelection(config, "", "android", "aarch64", &scope));
  EXPECT_EQ(config.installation_key_app_id, kAppB);
}
TEST(Shorebird, EarlyMarkerPreventsLegacyMetadataFailureFallback) {
  for (const auto& yaml :
       {"selection_protocol: 2\n", "selection_protocol: 3\n",
        "selection_protocol: bad\n",
        "selection_protocol: 1\nselection_protocol: 2\n"}) {
    SCOPED_TRACE(yaml);
    ScopedMockUpdater fixture;
    auto& updater = fixture.updater();
    const InstalledShorebirdPolicy policy(yaml);
    ASSERT_TRUE(policy.admitted());
    ASSERT_TRUE(policy.requires_prepared_selection());
    EXPECT_TRUE(updater.AllowsStartupHost(policy.attempt()));
    const ShorebirdConfigArgs args("", "", "", yaml, {"1.0", "1"});
    std::string patch_path;
    EXPECT_EQ(ConfigureShorebird(args, policy, patch_path),
              shorebird::StartupResult::kConfigurationRefused);
    EXPECT_FALSE(updater.AllowsStartupHost(policy.attempt()));
    EXPECT_FALSE(updater.AllowsStartupWork(policy.attempt()));
    EXPECT_EQ(updater.InitForStartup(shorebird::AppConfig{}),
              shorebird::StartupResult::kConfigurationRefused);
    EXPECT_TRUE(updater.RequiresPreparedSelection());
    EXPECT_TRUE(updater.UsesPreparedBootSource());
    EXPECT_EQ(updater.init_count(), 0);
  }
  EXPECT_FALSE(PreparedSelectionIsMarked("selection_protocol: '1'\n"));
  EXPECT_FALSE(PreparedSelectionIsMarked("app_id: app\n"));
}
TEST(Shorebird, AndroidV2RejectsLibraryOverridesBeforeSnapshotResolution) {
  EXPECT_TRUE(ValidateAndroidNativeReleaseLibraryPaths(
      {"libapp.so", "/data/app/pkg/lib/arm64/libapp.so"}));
  for (const auto& paths : std::vector<std::vector<std::string>>{
           {},
           {"libapp.so"},
           {"/data/app/pkg/lib/arm64/libapp.so"},
           {"/data/user/0/pkg/override.so", "libapp.so",
            "/data/app/pkg/lib/arm64/libapp.so"},
           {"other.so", "/data/app/pkg/lib/arm64/other.so"},
           {"libapp.so", "relative/libapp.so"},
           {"libapp.so", "/data/app/pkg/../other/libapp.so"},
           {"libapp.so", "/data/app/pkg/./libapp.so"}}) {
    EXPECT_FALSE(ValidateAndroidNativeReleaseLibraryPaths(paths));
  }
}
TEST(Shorebird, ApkScopeTransportOwnsBoundedFixedArchitectureBytes) {
  for (const auto& arch : {"arm", "aarch64", "x86", "x86_64"}) {
    const auto json = NativeScope("android", arch);
    std::string copied;
    int loads = 0;
    ASSERT_TRUE(LoadCompiledReleaseScopeAsset(
        "android", arch,
        [&](const std::string& name) {
          ++loads;
          EXPECT_EQ(name, "shorebird_release_scope_android_" +
                              std::string(arch) + ".json");
          return std::make_unique<fml::DataMapping>(json);
        },
        &copied));
    EXPECT_EQ(copied,
              json);  // The mapping was destroyed before this comparison.
    EXPECT_EQ(loads, 1);
  }
  std::string copied = "old";
  bool loaded = false;
  EXPECT_FALSE(LoadCompiledReleaseScopeAsset(
      "android", "arm64",
      [&](const std::string&) {
        loaded = true;
        return std::make_unique<fml::DataMapping>("{}");
      },
      &copied));
  EXPECT_FALSE(loaded);
  EXPECT_TRUE(copied.empty());
  class OversizedLazyAsset final : public fml::Mapping {
   public:
    size_t GetSize() const override { return 65537; }
    const uint8_t* GetMapping() const override {
      ADD_FAILURE()
          << "Oversized APK scope must not allocate/decompress its buffer";
      return nullptr;
    }
    bool IsDontNeedSafe() const override { return false; }
  };
  EXPECT_FALSE(LoadCompiledReleaseScopeAsset(
      "android", "aarch64",
      [&](const std::string&) {
        return std::make_unique<OversizedLazyAsset>();
      },
      &copied));
  EXPECT_TRUE(copied.empty());
  EXPECT_FALSE(LoadCompiledReleaseScopeAsset(
      "android", "aarch64",
      [&](const std::string&) {
        return std::make_unique<fml::DataMapping>("");
      },
      &copied));
  EXPECT_FALSE(
      LoadCompiledReleaseScopeAsset("android", "aarch64", {}, &copied));
}
TEST(Shorebird,
     NativeScopeJsonRequiresExactNativeProfilePlatformAndWireArchitecture) {
  for (const auto& platform : {"android", "linux", "windows"}) {
    shorebird::Updater::ResetLaunchStateForTesting();
    shorebird::AppConfig config;
    config.release_version = "1.0+1";
    config.yaml_config = "app_id: app\nselection_protocol: 2\n";
    auto json = NativeScope(platform, "aarch64");
    ASSERT_TRUE(ConfigurePreparedSelection(config, "", platform, "aarch64", &json));
    EXPECT_EQ(config.release_scope_json, json);
    EXPECT_EQ(config.release_baseline_callbacks.open, nullptr);
    const auto native_yaml = config.yaml_config;
    config.yaml_config += "aot_patch_full_replacement: true\n";
    EXPECT_FALSE(ConfigurePreparedSelection(config, "", platform, "aarch64", &json));
    config.yaml_config = native_yaml;
    EXPECT_FALSE(ConfigurePreparedSelection(config, "", platform, "x86_64", &json));
    EXPECT_FALSE(ConfigurePreparedSelection(config, "", platform, "arm64", &json));
    EXPECT_FALSE(ConfigurePreparedSelection(config, "", "ios", "aarch64", &json));
    auto altered = json;
    altered.replace(altered.find("native-aot"), 10, "interpreter-body");
    EXPECT_FALSE(
        ConfigurePreparedSelection(config, "", platform, "aarch64", &altered));
    altered = json.substr(0, json.size() - 1) + ",\"extra\":null}";
    EXPECT_FALSE(
        ConfigurePreparedSelection(config, "", platform, "aarch64", &altered));
    altered = json + std::string(1, '\0') + "ignored";
    EXPECT_FALSE(
        ConfigurePreparedSelection(config, "", platform, "aarch64", &altered));
    altered = std::string(65537, ' ');
    EXPECT_FALSE(
        ConfigurePreparedSelection(config, "", platform, "aarch64", &altered));
    altered.clear();
    EXPECT_FALSE(
        ConfigurePreparedSelection(config, "", platform, "aarch64", &altered));
  }
  shorebird::Updater::ResetLaunchStateForTesting();
}
TEST(Shorebird, NativeScopeFileReaderSupportsUnicodeWindowsAssetsPath) {
  shorebird::Updater::ResetLaunchStateForTesting();
  fml::ScopedTemporaryDirectory temporary;
  const auto assets = std::filesystem::path(std::u8string(
                          temporary.path().begin(), temporary.path().end())) /
                      u8"发布-данные";
  ASSERT_TRUE(std::filesystem::create_directory(assets));
  const auto json = NativeScope("windows", "aarch64");
  {
    std::ofstream file(assets / "shorebird_release_scope_windows_aarch64.json",
                       std::ios::binary);
    file << json;
  }
  shorebird::AppConfig config;
  config.release_version = "1.0+1";
  config.yaml_config = "app_id: app\nselection_protocol: 2\n";
  const auto utf8 = assets.u8string();
  ASSERT_TRUE(ConfigurePreparedSelection(
      config, std::string(utf8.begin(), utf8.end()), "windows", "aarch64"));
  EXPECT_EQ(config.release_scope_json, json);
  std::filesystem::remove_all(assets);
  shorebird::Updater::ResetLaunchStateForTesting();
}

TEST(Shorebird, GetValueFromYamlValueExists) {
  std::string yaml = "appid: com.example.app\nversion: 1.0.0\n";
  std::string key = "appid";
  std::string value = GetValueFromYaml(yaml, key);
  EXPECT_EQ(value, "com.example.app");
}

TEST(Shorebird, GetValueFromYamlValueDoesNotExist) {
  std::string yaml = "appid: com.example.app\nversion: 1.0.0\n";
  std::string key = "appid2";
  std::string value = GetValueFromYaml(yaml, key);
  EXPECT_EQ(value, "");
}

TEST(Shorebird, CompiledYamlScalarsUseExactKeysAndUnquoteStrings) {
  EXPECT_EQ(GetValueFromYaml("other_app_id: wrong\napp_id: '123'\n", "app_id"),
            "123");
  EXPECT_EQ(GetValueFromYaml("# app_id: wrong\napp_id: \"app\"\n", "app_id"),
            "app");
  EXPECT_EQ(GetValueFromYaml("app_id: 'customer''s'\n", "app_id"),
            "customer's");
}

TEST(Shorebird, NativePatchBudgetUsesReleaseDefaultOrExplicitOverride) {
  uint64_t budget = 0;
  ASSERT_TRUE(ResolveNativePatchMaxBytes("", 0, budget));
  EXPECT_EQ(budget, 512ULL * 1024 * 1024);
  ASSERT_TRUE(ResolveNativePatchMaxBytes("", 4096, budget));
  EXPECT_EQ(budget, 4096u);
  ASSERT_TRUE(
      ResolveNativePatchMaxBytes("native_patch_max_bytes: 4096\n", 0, budget));
  EXPECT_EQ(budget, 4096u);
  EXPECT_TRUE(ResolveNativePatchMaxBytes("native_patch_max_bytes: 4096\n", 4096,
                                         budget));
  EXPECT_FALSE(ResolveNativePatchMaxBytes("native_patch_max_bytes: 4096\n",
                                          8192, budget));
  EXPECT_TRUE(ResolveNativePatchMaxBytes(
      "native_patch_max_bytes: 9223372036854775807\n", 0, budget));
  EXPECT_EQ(budget, 9223372036854775807ULL);
}

TEST(Shorebird, NativePatchBudgetRejectsMalformedAmbiguousAndOverflowValues) {
  for (const auto& value : {"", "0", "-1", "+1", "1.0", "1e6", "0x1000", "null",
                            "true", "1 # comment", "9223372036854775808",
                            "18446744073709551616", "'bad'", "[1024]"}) {
    uint64_t budget = 123;
    EXPECT_FALSE(ResolveNativePatchMaxBytes(
        "native_patch_max_bytes: " + std::string(value) + "\n", 0, budget))
        << value;
    EXPECT_EQ(budget, 0u);
  }
  uint64_t budget = 0;
  EXPECT_FALSE(ResolveNativePatchMaxBytes(
      "native_patch_max_bytes: 1\nnative_patch_max_bytes: 1\n", 0, budget));
  EXPECT_FALSE(ResolveNativePatchMaxBytes("", 9223372036854775808ULL, budget));
}

std::string FullReplacementYaml() {
  return "aot_patch_full_replacement: true\n"
         "aot_patch_runtime_mode: dart-bytecode-interpreter\n"
         "aot_patch_replacement_base: shorebird_replacement_base.sbr\n"
         "aot_patch_host_abi: " +
         std::string(64, 'a') +
         "\n"
         "aot_patch_base_snapshot_hash: " +
         std::string(64, 'b') + "\n";
}

TEST(Shorebird, FullReplacementBaseUsesSignedAssetsWithoutAesOrUpdaterConfig) {
  const auto base = LoadInterpreterReplacementBaseConfig(
      FullReplacementYaml(), "/signed/flutter_assets");
  ASSERT_NE(base, nullptr);
  EXPECT_TRUE(base->validation_error.empty());
  EXPECT_EQ(base->path,
            fml::paths::JoinPaths(
                {"/signed/flutter_assets", "shorebird_replacement_base.sbr"}));
  EXPECT_EQ(base->host_abi, std::string(64, 'a'));
  EXPECT_EQ(base->snapshot_hash, std::string(64, 'b'));
}

TEST(Shorebird, LegacyProfilesDoNotRequireReplacementBase) {
  EXPECT_EQ(LoadInterpreterReplacementBaseConfig("", ""), nullptr);
  EXPECT_EQ(LoadInterpreterReplacementBaseConfig(
                "aot_patch_full_replacement: false\n", ""),
            nullptr);
}

TEST(Shorebird, InvalidFullProfileIsRetainedToFailClosed) {
  const auto yaml = FullReplacementYaml();
  auto expect_invalid = [](const std::string& source,
                           const std::string& assets =
                               "/signed/flutter_assets") {
    const auto base = LoadInterpreterReplacementBaseConfig(source, assets);
    ASSERT_NE(base, nullptr);
    EXPECT_FALSE(base->validation_error.empty());
    EXPECT_TRUE(base->path.empty());
  };
  expect_invalid(yaml, "");
  expect_invalid(yaml + "aot_patch_structural_updates: true\n");
  expect_invalid(yaml + "aot_patch_structural_updates: yes\n");
  expect_invalid(yaml + "aot_patch_full_replacement: false\n");
  expect_invalid(yaml + "aot_patch_host_abi: " + std::string(64, 'a') + "\n");
  expect_invalid("aot_patch_full_replacement:\n");
  for (const auto& replacement :
       std::vector<std::pair<std::string, std::string>>{
           {"true", "yes"},
           {"dart-bytecode-interpreter", "native-aot"},
           {"shorebird_replacement_base.sbr",
            "../shorebird_replacement_base.sbr"},
           {"shorebird_replacement_base.sbr", "/updater/base.sbr"},
           {std::string(64, 'a'), std::string(64, 'A')},
           {std::string(64, 'b'), "123"}}) {
    auto malformed = yaml;
    malformed.replace(malformed.find(replacement.first),
                      replacement.first.size(), replacement.second);
    expect_invalid(malformed);
  }
}

}  // namespace flutter::testing
