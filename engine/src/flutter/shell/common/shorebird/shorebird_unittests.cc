#include "flutter/shell/common/shorebird/shorebird.h"

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <memory>

#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include "flutter/fml/file.h"
#include "flutter/fml/paths.h"

#include "flutter/runtime/shorebird/interpreter_patch.h"
#include "flutter/shell/common/shorebird/updater.h"
#include "gtest/gtest.h"

#if SHOREBIRD_PLATFORM_SUPPORTED && SHOREBIRD_SECURITY_HARDENED && \
    !SHOREBIRD_SECURITY_DIVERSIFIED && GTEST_HAS_DEATH_TEST
#include "flutter/third_party/updater/library/include/updater_admission.h"
#endif

namespace flutter {
namespace testing {
class LoadPatchOrBaseTest : public ::testing::Test {
 protected:
  void SetUp() override {
    auto mock = std::make_unique<shorebird::MockUpdater>();
    mock_ = mock.get();
    shorebird::Updater::SetInstanceForTesting(std::move(mock));
    shorebird::Updater::ResetLaunchStateForTesting();
  }

  void TearDown() override {
    mock_ = nullptr;
    shorebird::Updater::ResetInstanceForTesting();
    shorebird::Updater::ResetLaunchStateForTesting();
  }

  // Loads only the paths in |loadable|, recording every attempt.
  bool Load(const std::string& path) {
    attempts_.push_back(path);
    return std::find(loadable_.begin(), loadable_.end(), path) !=
           loadable_.end();
  }

  bool Run(const std::string& patch_path) {
    return LoadPatchOrBase(
        patch_path, "base.so",
        [this](const std::string& path) { return Load(path); });
  }

  shorebird::MockUpdater* mock_ = nullptr;
  std::vector<std::string> loadable_;
  std::vector<std::string> attempts_;
};

TEST_F(LoadPatchOrBaseTest, LoadsBaseWithoutAPatch) {
  loadable_ = {"base.so"};

  EXPECT_TRUE(Run(""));
  EXPECT_EQ(attempts_, std::vector<std::string>({"base.so"}));
  EXPECT_TRUE(mock_->call_log().empty());
}

TEST_F(LoadPatchOrBaseTest, LoadsPatchWithoutReporting) {
  loadable_ = {"patch.vmcode", "base.so"};

  EXPECT_TRUE(Run("patch.vmcode"));
  EXPECT_EQ(attempts_, std::vector<std::string>({"patch.vmcode"}));
  // The Shell reports the boot once it exists.
  EXPECT_TRUE(mock_->call_log().empty());
}

TEST_F(LoadPatchOrBaseTest, ReportsAFailedPatchAndLoadsBase) {
  loadable_ = {"base.so"};

  EXPECT_TRUE(Run("patch.vmcode"));
  EXPECT_EQ(attempts_, std::vector<std::string>({"patch.vmcode", "base.so"}));
  const auto& log = mock_->call_log();
  ASSERT_EQ(log.size(), 2u);
  EXPECT_EQ(log[0], "ReportLaunchStart");
  EXPECT_EQ(log[1], "ReportLaunchFailure");
}

// The Shell that boots the base code reports start and success. Neither may
// reach the updater, or it would record the failed patch as booted.
TEST_F(LoadPatchOrBaseTest, BaseBootAfterAFailedPatchIsNotReportedAsSuccess) {
  loadable_ = {"base.so"};
  ASSERT_TRUE(Run("patch.vmcode"));

  shorebird::Updater::Instance().ReportLaunchStart();
  shorebird::Updater::Instance().ReportLaunchSuccess();

  EXPECT_EQ(mock_->launch_start_count(), 1);
  EXPECT_EQ(mock_->launch_failure_count(), 1);
  EXPECT_EQ(mock_->launch_success_count(), 0);
}

TEST_F(LoadPatchOrBaseTest, FailsWhenNeitherLoads) {
  EXPECT_FALSE(Run("patch.vmcode"));
  EXPECT_EQ(attempts_, std::vector<std::string>({"patch.vmcode", "base.so"}));
  EXPECT_EQ(mock_->launch_failure_count(), 1);
}

namespace {
class RecordingUpdater : public shorebird::MockUpdater {
 public:
  shorebird::AppConfig last_config;
  int prepared_count = 0;
  int begun_count = 0;
  bool prepared_available = true;
  bool prepared_patch = false;
  bool enforce_installed_policy = false;
  bool refuse_next_admission = false;
  bool integrity_refused = false;
  int ordinary_refusals = 0;
  shorebird::StartupResult AdmitInstalledYaml(
      const std::string& yaml) override {
    integrity_refused |= refuse_next_admission;
    return integrity_refused ? shorebird::StartupResult::kIntegrityRefused
                             : MockUpdater::AdmitInstalledYaml(yaml);
  }
  shorebird::StartupResult AdmitInstalledMacOSYaml(
      const std::string& yaml,
      const shorebird::MacOSPolicyResource& resource) override {
    return resource.owner_bundle == "/unavailable.app"
               ? shorebird::StartupResult::kConfigurationRefused
               : AdmitInstalledYaml(yaml);
  }
  bool DynamicOperationAllowed() const override { return !integrity_refused; }
  bool EnforcesInstalledPolicy() const override {
    return enforce_installed_policy;
  }
  void RecordConfigurationRefusal() override { ++ordinary_refusals; }
  std::unique_ptr<shorebird::PreparedBootSource> PrepareBootSource() override {
    ++prepared_count;
    if (!prepared_available) {
      return nullptr;
    }
    if (prepared_patch) {
      return std::make_unique<shorebird::PreparedBootSource>(
          shorebird::PreparedBootSource::Kind::kMemory, 42, 7, 1, -1, "",
          std::make_shared<const uint8_t>(11));
    }
    return std::make_unique<shorebird::PreparedBootSource>(
        shorebird::PreparedBootSource::Kind::kBase, 42, 0, 0, -1, "");
  }
  bool DoBeginBootSource(uint64_t id) override {
    EXPECT_EQ(id, 42u);
    ++begun_count;
    return true;
  }
  bool DoInit(const shorebird::AppConfig& config) override {
    last_config = config;
    return MockUpdater::DoInit(config);
  }
};

std::string SignedFullProfile() {
  return "app_id: app\n"
         "aot_patch_full_replacement: true\n"
         "aot_patch_runtime_mode: dart-bytecode-interpreter\n"
         "aot_patch_replacement_base: shorebird_replacement_base.sbr\n"
         "aot_patch_host_abi: " +
         std::string(64, 'a') +
         "\n"
         "aot_patch_base_snapshot_hash: " +
         std::string(64, 'b') + "\n";
}

class DesktopInterpreterConfigTest : public ::testing::Test {
 protected:
  void SetUp() override {
    shorebird::ResetInterpreterKeyProviderForTesting();
    shorebird::Updater::ResetLaunchStateForTesting();
    ResetReleaseBaselineForTesting();
    auto updater = std::make_unique<RecordingUpdater>();
    updater_ = updater.get();
    shorebird::Updater::SetInstanceForTesting(std::move(updater));
    settings_.assets_path = "/signed/custom/flutter_assets";
  }
  void TearDown() override {
    shorebird::Updater::ResetInstanceForTesting();
    shorebird::ResetInterpreterKeyProviderForTesting();
    shorebird::Updater::ResetLaunchStateForTesting();
    ResetReleaseBaselineForTesting();
  }
  ShorebirdConfigArgs Args() {
    return {"/root/cache",
            "/root/storage",
            "/signed/Custom.framework/Custom",
            SignedFullProfile(),
            {"1.0", "2"}};
  }
  RecordingUpdater* updater_;
  Settings settings_;
};
}  // namespace

TEST_F(DesktopInterpreterConfigTest,
       V2MissingAppIdStillRequiresCheckedStartup) {
  auto args = Args();
  args.shorebird_yaml = "selection_protocol: 2\n";
  std::string patch;
  EXPECT_FALSE(ConfigureShorebird(args, patch));
  EXPECT_TRUE(updater_->RequiresPreparedSelection());
  EXPECT_TRUE(updater_->UsesPreparedBootSource());
  EXPECT_EQ(updater_->init_count(), 0);
}

TEST_F(DesktopInterpreterConfigTest,
       InstalledPolicyRawRefusalClosesOnlyNewWork) {
  using shorebird::StartupResult;
  auto args = Args();
  updater_->enforce_installed_policy = true;
  const InstalledShorebirdPolicy earlier(args.shorebird_yaml);
  std::string patch;
  ASSERT_EQ(ConfigureShorebird(args, earlier, patch), StartupResult::kAdmitted);
  ASSERT_TRUE(
      updater_->CommitStartupSource(earlier.attempt(), true, "Bfixture-image"));

  const InstalledShorebirdPolicy later(
      args.shorebird_yaml,
      shorebird::MacOSPolicyResource{"/unavailable.app", "/unavailable.app/App",
                                     "/unavailable.app/shorebird.yaml"});
  EXPECT_EQ(ConfigureShorebird(args, later, patch),
            StartupResult::kConfigurationRefused);
  EXPECT_TRUE(shorebird::Updater::IsCheckedStartup(later.attempt()));
  EXPECT_FALSE(updater_->AllowsStartupWork(earlier.attempt()));
  EXPECT_FALSE(updater_->AllowsStartupWork(later.attempt()));
  EXPECT_EQ(updater_->init_count(), 1);
  EXPECT_EQ(updater_->ordinary_refusals, 0);
  EXPECT_TRUE(updater_->ReportLaunchSuccess(earlier.attempt()));
  EXPECT_EQ(updater_->launch_success_count(), 1);
  EXPECT_EQ(updater_->start_update_thread_count(), 0);
}

TEST_F(DesktopInterpreterConfigTest, CompiledV2MissingScopeRefusesStartup) {
  auto args = Args();
  args.shorebird_yaml += "selection_protocol: 2\n";
  EXPECT_FALSE(ConfigureShorebirdInterpreter(args, settings_));
  EXPECT_EQ(updater_->init_count(), 0);
  EXPECT_EQ(updater_->prepared_count, 0);
  EXPECT_EQ(settings_.shorebird_interpreter_patch, nullptr);
  EXPECT_EQ(updater_->ordinary_refusals, 1);
}

TEST_F(DesktopInterpreterConfigTest, RefusedAttemptCannotInheritPriorPatch) {
  auto args = Args();
  updater_->set_next_boot_patch_path("/cache/prior.aotpatch");
  ASSERT_TRUE(ConfigureShorebirdInterpreter(args, settings_));
  ASSERT_NE(settings_.shorebird_interpreter_patch, nullptr);

  auto tampered = args;
  tampered.shorebird_yaml = "selection_protocol: 2\napp_id: changed\n";
  updater_->refuse_next_admission = true;
  std::string native_patch = "/cache/prior.aotpatch";
  ASSERT_FALSE(ConfigureShorebird(tampered, native_patch));
  EXPECT_TRUE(native_patch.empty());
  EXPECT_FALSE(updater_->RequiresPreparedSelection());
  EXPECT_FALSE(ConfigureShorebirdInterpreter(tampered, settings_));
  EXPECT_FALSE(ConfigureShorebirdInterpreter(args, settings_));
  EXPECT_EQ(settings_.shorebird_interpreter_patch, nullptr);
  EXPECT_EQ(settings_.shorebird_interpreter_replacement_base, nullptr);
  EXPECT_EQ(updater_->ordinary_refusals, 0);
  EXPECT_EQ(updater_->init_count(), 1);
  int loader_calls = 0;
  EXPECT_FALSE(updater_->LoadPreparedBootSource(
      {},
      [&](auto&) {
        ++loader_calls;
        return true;
      },
      [&] {
        ++loader_calls;
        return true;
      }));
  updater_->ReportLaunchStart();
  updater_->ReportLaunchSuccess();
  updater_->ReportLaunchFailure();
  EXPECT_EQ(loader_calls, 0);
  EXPECT_EQ(updater_->prepared_count, 0);
  EXPECT_EQ(updater_->begun_count, 0);
  EXPECT_EQ(updater_->launch_start_count(), 0);
  EXPECT_EQ(updater_->launch_success_count(), 0);
  EXPECT_EQ(updater_->launch_failure_count(), 0);
  EXPECT_EQ(updater_->start_update_thread_count(), 0);
}

#if SHOREBIRD_SECURITY_HARDENED && SHOREBIRD_PLATFORM_SUPPORTED && \
    GTEST_HAS_DEATH_TEST
TEST(InstalledShorebirdPolicyDeathTest, RawFailurePrecedesBadScopeAndRoute) {
  for (const auto& yaml :
       {std::string(), std::string("selection_protocol: 2\n"),
        std::string("selection_protocol: 3\n"),
        std::string("aot_patch_full_replacement: false\n"),
        std::string("app_id: app\n\0", 13), std::string(1, '\xff')}) {
    EXPECT_EXIT(
        {
          ShorebirdConfigArgs args("", "", "", yaml, {"", ""});
          args.assets_path = "/missing/scope";
          std::string patch = "/old/patch";
          const InstalledShorebirdPolicy policy(yaml);
          const auto state = ConfigureShorebird(args, policy, patch);
          const auto status =
              shorebird::Updater::Instance().last_init_integrity_failure();
          std::_Exit(
              state == shorebird::StartupResult::kIntegrityRefused &&
                      !status.empty() && patch.empty() &&
                      !shorebird::Updater::Instance().RequiresPreparedSelection()
                  ? 0
                  : 1);
        },
        ::testing::ExitedWithCode(0), "");
  }
}
#endif

#if SHOREBIRD_PLATFORM_SUPPORTED && SHOREBIRD_SECURITY_HARDENED && \
    !SHOREBIRD_SECURITY_DIVERSIFIED && GTEST_HAS_DEATH_TEST
TEST(ShorebirdHardenedAdmissionDeathTest,
     EngineProfileMismatchRefusesBeforePolicy) {
  ::testing::FLAGS_gtest_death_test_style = "threadsafe";
  EXPECT_EXIT(
      {
        constexpr uint8_t malformed_policy = 0xff;
        const auto result = shorebird_admit_installed_yaml(
            &malformed_policy, sizeof(malformed_policy), "legacy", nullptr);
        const char* status = shorebird_last_admission_status();
        constexpr char source[] = "Bmismatched-profile-fixture";
        const bool refused = result == ShorebirdAdmissionIntegrityRefused &&
                             shorebird_last_admission_result() ==
                                 ShorebirdAdmissionIntegrityRefused &&
                             status &&
                             std::string_view(status) == "profile_mismatch" &&
                             !shorebird_admission_open() &&
                             !shorebird_dynamic_operation_allowed() &&
                             !shorebird_commit_load_source(
                                 true, reinterpret_cast<const uint8_t*>(source),
                                 sizeof(source) - 1, false);
        std::_Exit(refused ? EXIT_SUCCESS : EXIT_FAILURE);
      },
      ::testing::ExitedWithCode(EXIT_SUCCESS), "");
}
#endif

#if FML_OS_MACOSX && !FML_OS_IOS && (FML_ARCH_CPU_ARM64 || FML_ARCH_CPU_X86_64)
TEST_F(DesktopInterpreterConfigTest,
       BadCompiledScopeBlocksNewLoadsButPreservesPriorSettingsMainResult) {
  fml::ScopedTemporaryDirectory assets;
  auto args = Args();
  args.assets_path = assets.path();
  args.shorebird_yaml = "app_id: app\nselection_protocol: 2\n";
  const auto scope_path = fml::paths::JoinPaths(
      {assets.path(), ReleaseScopeAssetName("macos", ShorebirdHostArch())});
  {
    std::ofstream scope(scope_path);
    scope
        << R"({"app_id":"app","release_version":"1.0+2","platform":"macos","arch":")"
        << ShorebirdHostArch() << R"(","base_artifact_hash":")"
        << std::string(64, 'a')
        << R"(","host_abi_hash":null,"runtime_profile":"native-aot"})";
  }
  updater_->enforce_installed_policy = true;
  updater_->prepared_patch = true;
  updater_->set_should_auto_update(true);
  const InstalledShorebirdPolicy earlier(args.shorebird_yaml);
  std::string patch;
  ASSERT_EQ(ConfigureShorebird(args, earlier, patch),
            shorebird::StartupResult::kAdmitted);
  auto load = [&](const InstalledShorebirdPolicy& policy) {
    return updater_->LoadPreparedBootSource(
        policy.attempt(),
        [](auto& source) { return source.memory() && *source.memory() == 11; },
        [] { return false; });
  };
  ASSERT_TRUE(load(earlier));
  Settings running;
  running.shorebird_startup_attempt = earlier.attempt();
  running.shorebird_updater_configured = true;
  shorebird::Updater::BindLaunchCallbacks(running);

  std::ofstream(scope_path) << "{ invalid scope";
  const InstalledShorebirdPolicy later(args.shorebird_yaml);
  EXPECT_EQ(ConfigureShorebird(args, later, patch),
            shorebird::StartupResult::kConfigurationRefused);
  EXPECT_FALSE(load(later));
  EXPECT_FALSE(load(earlier));
  EXPECT_EQ(updater_->prepared_count, 1);
  EXPECT_TRUE(running.shorebird_checked_main_result_callback(true));
  running.shorebird_launch_success_callback();
  EXPECT_EQ(updater_->launch_success_count(), 1);
  EXPECT_EQ(updater_->start_update_thread_count(), 0);
}

TEST_F(DesktopInterpreterConfigTest,
       V2CheckedInitFailureRefusesUnpreparedBase) {
  fml::ScopedTemporaryDirectory assets;
  settings_.assets_path = assets.path();
  auto args = Args();
  args.shorebird_yaml += "selection_protocol: 2\n";
  const auto scope =
      R"({"app_id":"app","release_version":"1.0+2","platform":"macos","arch":")" +
      ShorebirdHostArch() + R"(","base_artifact_hash":")" +
      std::string(64, 'b') + R"(","host_abi_hash":")" + std::string(64, 'a') +
      R"(","runtime_profile":"interpreter-full"})";
  {
    std::ofstream file(fml::paths::JoinPaths(
        {assets.path(), ReleaseScopeAssetName("macos", ShorebirdHostArch())}));
    file << scope;
    std::ofstream baseline(fml::paths::JoinPaths(
        {assets.path(), shorebird::kReplacementBaseAsset}));
    baseline << "original-full-baseline";
  }
  updater_->set_init_result(false);
  EXPECT_FALSE(ConfigureShorebirdInterpreter(args, settings_));
  EXPECT_EQ(updater_->init_count(), 1);
  EXPECT_EQ(updater_->prepared_count, 0);
  EXPECT_EQ(updater_->last_config.selection_protocol, 2u);
  EXPECT_NE(updater_->last_config.release_baseline_callbacks.open, nullptr);
}
TEST_F(DesktopInterpreterConfigTest, ValidV2NoGrantBeginsPreparedFreeBase) {
  fml::ScopedTemporaryDirectory assets;
  settings_.assets_path = assets.path();
  auto args = Args();
  args.shorebird_yaml += "selection_protocol: 2\n";
  {
    std::ofstream file(fml::paths::JoinPaths(
        {assets.path(), ReleaseScopeAssetName("macos", ShorebirdHostArch())}));
    file
        << R"({"app_id":"app","release_version":"1.0+2","platform":"macos","arch":")" +
               ShorebirdHostArch() + R"(","base_artifact_hash":")" +
               std::string(64, 'b') + R"(","host_abi_hash":")" +
               std::string(64, 'a') +
               R"(","runtime_profile":"interpreter-full"})";
    std::ofstream baseline(fml::paths::JoinPaths(
        {assets.path(), shorebird::kReplacementBaseAsset}));
    baseline << "original-full-baseline";
  }
  ASSERT_TRUE(ConfigureShorebirdInterpreter(args, settings_));
  EXPECT_EQ(settings_.shorebird_interpreter_patch, nullptr);
  ASSERT_TRUE(settings_.shorebird_interpreter_begin_base);
  EXPECT_EQ(updater_->begun_count, 0);
  EXPECT_TRUE(settings_.shorebird_interpreter_begin_base());
  EXPECT_EQ(updater_->begun_count, 1);
  EXPECT_EQ(updater_->validate_count(), 0);
}

TEST_F(DesktopInterpreterConfigTest,
       HostFailureDoesNotPrepareInterpreterSource) {
  fml::ScopedTemporaryDirectory assets;
  settings_.assets_path = assets.path();
  auto args = Args();
  args.shorebird_yaml += "selection_protocol: 2\n";
  const auto scope_path = fml::paths::JoinPaths(
      {assets.path(), ReleaseScopeAssetName("macos", ShorebirdHostArch())});
  {
    std::ofstream file(scope_path);
    file
        << R"({"app_id":"app","release_version":"1.0+2","platform":"macos","arch":")" +
               ShorebirdHostArch() + R"(","base_artifact_hash":")" +
               std::string(64, 'b') + R"(","host_abi_hash":")" +
               std::string(64, 'a') +
               R"(","runtime_profile":"interpreter-full"})";
    std::ofstream baseline(fml::paths::JoinPaths(
        {assets.path(), shorebird::kReplacementBaseAsset}));
    baseline << "original-full-baseline";
  }
  int host_attempts = 0;
  EXPECT_FALSE(ConfigureShorebirdInterpreter(
      args, settings_, nullptr, [&](const std::string& scope) {
        EXPECT_FALSE(scope.empty());
        ++host_attempts;
        return shorebird::HostReadiness::kConfigurationRefused;
      }));
  EXPECT_EQ(host_attempts, 1);
  EXPECT_EQ(updater_->init_count(), 0);
  EXPECT_EQ(updater_->prepared_count, 0);
  EXPECT_EQ(updater_->validate_count(), 0);
  EXPECT_EQ(updater_->begun_count, 0);

  updater_->prepared_available = false;
  EXPECT_FALSE(ConfigureShorebirdInterpreter(
      args, settings_, nullptr, [&](const std::string& scope) {
        EXPECT_FALSE(scope.empty());
        ++host_attempts;
        settings_.shorebird_interpreter_base_identity = "Bfixture-host";
        return shorebird::HostReadiness::kReady;
      }));
  EXPECT_EQ(host_attempts, 2);
  EXPECT_EQ(updater_->init_count(), 1);
  EXPECT_EQ(updater_->prepared_count, 1);
  EXPECT_FALSE(settings_.shorebird_interpreter_begin_base);
  EXPECT_EQ(settings_.shorebird_interpreter_patch, nullptr);
  auto candidate = std::make_shared<shorebird::InterpreterPatchConfig>();
  EXPECT_EQ(shorebird::SelectInterpreterPatchForProcess(candidate), candidate);
}

TEST_F(DesktopInterpreterConfigTest,
       V2WrongScopeOsOrArchRefusesBeforeUpdaterInit) {
  fml::ScopedTemporaryDirectory assets;
  settings_.assets_path = assets.path();
  auto args = Args();
  args.shorebird_yaml += "selection_protocol: 2\n";
  const std::string other_arch =
      ShorebirdHostArch() == "x86_64" ? "aarch64" : "x86_64";
  for (const auto& target :
       {std::make_pair(std::string("macos"), other_arch),
        std::make_pair(std::string("ios"), ShorebirdHostArch())}) {
    std::ofstream file(fml::paths::JoinPaths(
        {assets.path(), ReleaseScopeAssetName("macos", ShorebirdHostArch())}));
    file << R"({"app_id":"app","release_version":"1.0+2","platform":")" +
                target.first + R"(","arch":")" + target.second +
                R"(","base_artifact_hash":")" + std::string(64, 'b') +
                R"(","host_abi_hash":")" + std::string(64, 'a') +
                R"(","runtime_profile":"interpreter-full"})";
    file.close();
    EXPECT_FALSE(ConfigureShorebirdInterpreter(args, settings_));
    EXPECT_EQ(updater_->init_count(), 0);
    EXPECT_EQ(updater_->prepared_count, 0);
    EXPECT_TRUE(updater_->RequiresPreparedSelection());
    EXPECT_EQ(settings_.shorebird_interpreter_patch, nullptr);
  }
}
TEST_F(DesktopInterpreterConfigTest,
       MacBodyAndStructuralProfilesRefuseStartup) {
  auto args = Args();
  for (const auto* structural : {"false", "true"}) {
    args.shorebird_yaml =
        "selection_protocol: 2\napp_id: app\n"
        "aot_patch_runtime_mode: dart-bytecode-interpreter\n"
        "aot_patch_full_replacement: false\naot_patch_structural_updates: " +
        std::string(structural) + "\n";
    EXPECT_FALSE(ConfigureShorebirdInterpreter(args, settings_));
    EXPECT_EQ(updater_->init_count(), 0);
    EXPECT_EQ(updater_->prepared_count, 0);
    EXPECT_EQ(settings_.shorebird_interpreter_patch, nullptr);
  }
}

#endif

TEST_F(DesktopInterpreterConfigTest, PreservesDesktopScopeAndWholeFramework) {
  updater_->set_next_boot_patch_path("/cache/update.aotpatch");
  const auto args = Args();
  ASSERT_TRUE(ConfigureShorebirdInterpreter(args, settings_));
  EXPECT_EQ(updater_->last_config.code_cache_dir,
            fml::paths::JoinPaths(
                {args.code_cache_path, "shorebird_updater", "app"}));
  EXPECT_EQ(updater_->last_config.app_storage_dir,
            fml::paths::JoinPaths(
                {args.app_storage_path, "shorebird_updater", "app"}));
  EXPECT_EQ(updater_->last_config.original_libapp_paths,
            std::vector<std::string>{"/signed/Custom.framework/Custom"});
  EXPECT_EQ(updater_->last_config.release_version, "1.0+2");
  ASSERT_NE(settings_.shorebird_interpreter_patch, nullptr);
  EXPECT_EQ(settings_.shorebird_interpreter_patch->target,
            ShorebirdHostArch() == "x86_64"
                ? shorebird::InterpreterPatchTarget::kMacOSX64
                : shorebird::InterpreterPatchTarget::kMacOSArm64);
  EXPECT_TRUE(settings_.shorebird_interpreter_patch->full_replacement);
  EXPECT_EQ(settings_.shorebird_interpreter_patch->app_build_id, "1.0+2");
  EXPECT_EQ(settings_.shorebird_interpreter_replacement_base->path,
            fml::paths::JoinPaths(
                {settings_.assets_path, "shorebird_replacement_base.sbr"}));
  // Initialization never reports a boot or loads an executable patch image.
  EXPECT_EQ(updater_->launch_start_count(), 0);
}

TEST_F(DesktopInterpreterConfigTest,
       UpdaterFailureRetainsSignedBaseWithoutKey) {
  updater_->set_init_result(false);
  updater_->set_next_boot_patch_path("/cache/stale.aotpatch");
  ASSERT_TRUE(ConfigureShorebirdInterpreter(Args(), settings_));
  EXPECT_EQ(settings_.shorebird_interpreter_patch, nullptr);
  ASSERT_NE(settings_.shorebird_interpreter_replacement_base, nullptr);
  EXPECT_TRUE(settings_.shorebird_interpreter_replacement_base->validation_error
                  .empty());
  EXPECT_FALSE(shorebird::RegisterInterpreterKeyProvider(
      [](const char*, uint8_t*, intptr_t, intptr_t*) { return false; }));
}

TEST_F(DesktopInterpreterConfigTest, InvalidBaseRetainedAndStartupRejected) {
  auto args = Args();
  args.shorebird_yaml += "aot_patch_structural_updates: true\n";
  EXPECT_FALSE(ConfigureShorebirdInterpreter(args, settings_));
  ASSERT_NE(settings_.shorebird_interpreter_replacement_base, nullptr);
  EXPECT_FALSE(settings_.shorebird_interpreter_replacement_base
                   ->validation_error.empty());
  EXPECT_EQ(updater_->init_count(), 0);
}

TEST_F(DesktopInterpreterConfigTest, SettingsOwnSelectionAfterArgumentsGoAway) {
  {
    auto args = Args();
    updater_->set_next_boot_patch_path("/cache/first.aotpatch");
    ASSERT_TRUE(ConfigureShorebirdInterpreter(args, settings_));
  }
  Settings retained(settings_);
  settings_ = Settings();
  EXPECT_EQ(retained.shorebird_interpreter_patch->path,
            "/cache/first.aotpatch");
  EXPECT_EQ(retained.shorebird_interpreter_replacement_base->host_abi,
            std::string(64, 'a'));
  updater_->set_next_boot_patch_path("/cache/background.aotpatch");
  settings_.assets_path = retained.assets_path;
  ASSERT_TRUE(ConfigureShorebirdInterpreter(Args(), settings_));
  EXPECT_EQ(settings_.shorebird_interpreter_patch,
            retained.shorebird_interpreter_patch);
}

TEST_F(DesktopInterpreterConfigTest, BaseOnlyChoiceIsSealedAcrossLaterEngines) {
  ASSERT_TRUE(ConfigureShorebirdInterpreter(Args(), settings_));
  updater_->set_next_boot_patch_path("/cache/background.aotpatch");
  ASSERT_TRUE(ConfigureShorebirdInterpreter(Args(), settings_));
  EXPECT_EQ(settings_.shorebird_interpreter_patch, nullptr);
}

}  // namespace testing
}  // namespace flutter
