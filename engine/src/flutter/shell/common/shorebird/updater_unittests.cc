// Copyright 2013 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "flutter/shell/common/shorebird/updater.h"

#include <algorithm>
#include <condition_variable>
#include <thread>
#include <utility>
#include <vector>

#include "flutter/common/settings.h"
#include "flutter/fml/build_config.h"
#if !FML_OS_WIN
#include <fcntl.h>
#include <unistd.h>
#endif

#include "gtest/gtest.h"

namespace flutter {
namespace shorebird {
namespace testing {

TEST(UpdaterV2Marker, DirectConfigurationCannotIgnoreCompiledProtocol) {
  Updater::ResetLaunchStateForTesting();
  MockUpdater updater;
  AppConfig config;
  config.yaml_config = "selection_protocol: 2\n";
  EXPECT_FALSE(updater.Init(config));
  EXPECT_EQ(updater.init_count(), 0);
  EXPECT_TRUE(updater.UsesPreparedBootSource());
  config.yaml_config.clear();
  EXPECT_FALSE(updater.Init(config));
  EXPECT_EQ(updater.init_count(), 0);
  Updater::ResetLaunchStateForTesting();
}

TEST(UpdaterV3Marker, RefusalCannotDowngradeToEitherEarlierRoute) {
  Updater::ResetLaunchStateForTesting();
  MockUpdater updater;
  AppConfig config;
  config.yaml_config = "selection_protocol: 3\n";
  EXPECT_FALSE(updater.Init(config));
  config.selection_protocol = 2;
  EXPECT_FALSE(updater.Init(config));
  config.yaml_config = "selection_protocol: 2\n";
  EXPECT_FALSE(updater.Init(config));
  EXPECT_EQ(updater.init_count(), 0);

  config.selection_protocol = 3;
  config.yaml_config = "selection_protocol: 3\n";
  EXPECT_TRUE(updater.Init(config));
  EXPECT_EQ(updater.init_count(), 1);
  Updater::ResetLaunchStateForTesting();
}
TEST(UpdaterSecurityProfile, EngineProfileIsOneOfTheContractProfiles) {
  const std::string profile = EngineSecurityProfile();
#if SHOREBIRD_SECURITY_DIVERSIFIED
  EXPECT_EQ(profile, "hardened-diversified");
#elif SHOREBIRD_SECURITY_HARDENED
  EXPECT_EQ(profile, "hardened");
#else
  EXPECT_EQ(profile, "legacy");
#endif
}

#if SHOREBIRD_PLATFORM_SUPPORTED
TEST(UpdaterSecurityProfile, LinkedRustUpdaterMatchesTheEngineProfile) {
  // The real updater library was built by build_rust_updater.py from the
  // same GN args; a stale or mismatched library would differ here.
  RealUpdater updater;
  EXPECT_EQ(updater.UpdaterSecurityProfile(), EngineSecurityProfile());
}
#endif

#if SHOREBIRD_PLATFORM_SUPPORTED && SHOREBIRD_SECURITY_HARDENED && \
    !SHOREBIRD_SECURITY_DIVERSIFIED
TEST(UpdaterSecurityProfile, CanonicalHardenedEngineAndRustProfilesMatch) {
  RealUpdater updater;
  EXPECT_STREQ(EngineSecurityProfile(), "hardened");
  EXPECT_EQ(updater.UpdaterSecurityProfile(), "hardened");
}
#endif

TEST(UpdaterSecurityProfile, MismatchedUpdaterLibraryIsNeverInitialized) {
  Updater::ResetLaunchStateForTesting();
  const std::string engine = EngineSecurityProfile();
  // Every other contract profile (P5: three), and garbage.
  std::vector<std::string> others;
  for (const char* profile : {"legacy", "hardened", "hardened-diversified"}) {
    if (engine != profile) {
      others.emplace_back(profile);
    }
  }
  others.emplace_back("hardened-diversified-v4");
  others.emplace_back();
  ASSERT_EQ(others.size(), 4u);
  for (const std::string& other : others) {
    MockUpdater updater;
    updater.set_updater_security_profile(other.empty() ? "unknown" : other);
    AppConfig config;
    int host_calls = 0;
    const auto result =
        updater.InitForStartup(config, [&](const std::string&, uint8_t*) {
          ++host_calls;
          return HostReadiness::kReady;
        });
    EXPECT_EQ(result, StartupResult::kIntegrityRefused) << other;
    EXPECT_EQ(updater.last_init_integrity_failure(), "profile_mismatch")
        << other;
    EXPECT_EQ(host_calls, 0) << other;
    EXPECT_EQ(updater.init_count(), 0) << other;
  }
  MockUpdater matching;
  AppConfig config;
  EXPECT_TRUE(matching.Init(config));
  EXPECT_EQ(matching.init_count(), 1);
  Updater::ResetLaunchStateForTesting();
}

TEST(UpdaterIntegrity, HardenedInitFailureRecordsTheTypedReason) {
  Updater::ResetLaunchStateForTesting();
  MockUpdater updater;
  updater.set_init_result(false);
  updater.set_should_auto_update(true);
  updater.set_integrity_status("config_digest_mismatch");
  AppConfig config;
  EXPECT_FALSE(updater.Init(config));
  EXPECT_EQ(updater.init_count(), 1);
#if SHOREBIRD_SECURITY_HARDENED
  EXPECT_EQ(updater.last_init_integrity_failure(), "config_digest_mismatch");
#else
  // Legacy engines never run the gate and record nothing.
  EXPECT_EQ(updater.last_init_integrity_failure(), "");
#endif
  // A refused install is not latched as initialized: no update thread.
  updater.ReportLaunchSuccess();
  EXPECT_EQ(updater.start_update_thread_count(), 0);
  Updater::ResetLaunchStateForTesting();
}

TEST(UpdaterIntegrity, SuccessfulInitRecordsNoFailure) {
  Updater::ResetLaunchStateForTesting();
  MockUpdater updater;
  updater.set_integrity_status("ok");
  AppConfig config;
  EXPECT_TRUE(updater.Init(config));
  EXPECT_EQ(updater.last_init_integrity_failure(), "");
  Updater::ResetLaunchStateForTesting();
}

class PreparedUpdater : public MockUpdater {
 public:
  std::vector<std::string> events;
  bool patch = true;
  bool prepare_result = true;
  bool begin_result = true;
  bool abort_result = true;

  std::unique_ptr<PreparedBootSource> PrepareBootSource() override {
    events.push_back("prepare");
    if (!prepare_result) {
      return nullptr;
    }
    return std::make_unique<PreparedBootSource>(
        patch ? PreparedBootSource::Kind::kPath
              : PreparedBootSource::Kind::kBase,
        patch ? 1 : 2, patch ? 7 : 0, 0, -1, patch ? "patch.so" : "");
  }
  bool DoBeginBootSource(uint64_t selection_id) override {
    events.push_back("begin:" + std::to_string(selection_id));
    if (!begin_result) {
      patch = false;
      begin_result = true;
      return false;
    }
    return true;
  }
  bool DoAbortBootSource(uint64_t selection_id) override {
    events.push_back("abort:" + std::to_string(selection_id));
    patch = false;
    return abort_result;
  }
};

class PreparedUpdaterTest : public ::testing::Test {
 protected:
  void SetUp() override {
    Updater::ResetLaunchStateForTesting();
    auto updater = std::make_unique<PreparedUpdater>();
    updater_ = updater.get();
    Updater::SetInstanceForTesting(std::move(updater));
    AppConfig config = {};
    config.max_native_image_bytes = 1024;
    attempt_ = config.startup_attempt = Updater::NewStartupAttempt();
    ASSERT_TRUE(updater_->Init(config));
  }
  void TearDown() override {
    Updater::ResetInstanceForTesting();
    Updater::ResetLaunchStateForTesting();
  }
  bool Load(bool patch_succeeds) {
    return updater_->LoadPreparedBootSource(
        attempt_,
        [this, patch_succeeds](PreparedBootSource& source) {
          EXPECT_EQ(source.patch_number(), 7u);
          updater_->events.push_back("load:patch");
          return patch_succeeds;
        },
        [this]() {
          updater_->events.push_back("load:base");
          return true;
        });
  }
  PreparedUpdater* updater_;
  CheckedStartupAttempt attempt_;
};

TEST_F(PreparedUpdaterTest, KeyRefusalAbortsSameTokenAndAllowsFreshBase) {
  ASSERT_TRUE(updater_->BeginBootSource(1, attempt_));
  EXPECT_TRUE(updater_->ReportLaunchDeferred("patch.so", attempt_));
  EXPECT_EQ(updater_->launch_deferred_count(), 0);
  EXPECT_EQ(updater_->events,
            (std::vector<std::string>{"begin:1", "prepare", "abort:1"}));
  auto base = updater_->PrepareStartupSource(attempt_);
  ASSERT_NE(base, nullptr);
  EXPECT_EQ(base->kind(), PreparedBootSource::Kind::kBase);
  EXPECT_TRUE(updater_->BeginBootSource(base->selection_id(), attempt_));
  updater_->ReportLaunchFailure(attempt_);
  EXPECT_EQ(updater_->launch_failure_count(), 0);
}
TEST_F(PreparedUpdaterTest, KeyRefusalCannotAbortAnotherSelectedPath) {
  EXPECT_FALSE(updater_->ReportLaunchDeferred("another-patch.so", attempt_));
  EXPECT_TRUE(updater_->patch);
  EXPECT_EQ(updater_->events, (std::vector<std::string>{"prepare"}));
  updater_->set_should_auto_update(true);
  updater_->ReportLaunchSuccess(attempt_);
  EXPECT_EQ(updater_->start_update_thread_count(), 0);
}
TEST_F(PreparedUpdaterTest, FailedKeyAbortSuppressesFurtherUpdates) {
  updater_->abort_result = false;
  EXPECT_FALSE(updater_->ReportLaunchDeferred("patch.so", attempt_));
  updater_->set_should_auto_update(true);
  updater_->ReportLaunchSuccess(attempt_);
  EXPECT_EQ(updater_->start_update_thread_count(), 0);
}

TEST_F(PreparedUpdaterTest, BeginsBeforeTheLoaderAndDoesNotStartLegacyBoot) {
  updater_->ReportLaunchStart(attempt_);
  EXPECT_EQ(updater_->launch_start_count(), 0);
  ASSERT_TRUE(Load(true));
  EXPECT_EQ(updater_->events,
            (std::vector<std::string>{"prepare", "begin:1", "load:patch"}));
}

TEST_F(PreparedUpdaterTest, LaterEngineFailureCannotSwitchRunningPatchToBase) {
  ASSERT_TRUE(Load(true));
  updater_->events.clear();
  EXPECT_FALSE(Load(false));
  EXPECT_EQ(updater_->events,
            (std::vector<std::string>{"prepare", "begin:1", "load:patch"}));
  EXPECT_EQ(updater_->launch_failure_count(), 0);
}

TEST_F(PreparedUpdaterTest, LaterBaseSelectionCannotReplaceRunningPatch) {
  ASSERT_TRUE(Load(true));
  updater_->events.clear();
  updater_->patch = false;
  EXPECT_FALSE(Load(true));
  EXPECT_EQ(updater_->events, std::vector<std::string>{"prepare"});
}

TEST_F(PreparedUpdaterTest, ExplicitBaseIsBegunWithoutLoadingTheCandidate) {
  updater_->patch = false;
  ASSERT_TRUE(Load(true));
  EXPECT_EQ(updater_->events,
            (std::vector<std::string>{"prepare", "begin:2", "load:base"}));
}

TEST_F(PreparedUpdaterTest,
       ReturnedLoaderFailureRetriesBaseWithoutRetiringPatch) {
  ASSERT_TRUE(Load(false));
  EXPECT_EQ(updater_->events, (std::vector<std::string>{
                                  "prepare", "begin:1", "load:patch", "abort:1",
                                  "prepare", "begin:2", "load:base"}));
  EXPECT_EQ(updater_->launch_failure_count(), 0);
  updater_->ReportLaunchSuccess(attempt_);
  EXPECT_EQ(updater_->launch_success_count(), 1);
}

TEST_F(PreparedUpdaterTest, StaleSelectionNeverReachesTheCandidateLoader) {
  updater_->begin_result = false;
  ASSERT_TRUE(Load(true));
  EXPECT_EQ(updater_->events,
            (std::vector<std::string>{"prepare", "begin:1", "prepare",
                                      "begin:2", "load:base"}));
}

TEST_F(PreparedUpdaterTest, RequiredConfigurationCannotStartImplicitly) {
  updater_->RequirePreparedBootSource(Updater::NewStartupAttempt());
  updater_->ReportLaunchStart(attempt_);
  EXPECT_FALSE(Load(true));
  EXPECT_EQ(updater_->launch_start_count(), 0);
  EXPECT_TRUE(updater_->events.empty());
}

TEST_F(PreparedUpdaterTest, FailedRequiredConfigurationNeedsSuccessfulRetry) {
  AppConfig config = {};
  config.max_native_image_bytes = 1024;
  ASSERT_EQ(
      updater_->InitForStartup(config,
                               [](const std::string&, uint8_t*) {
                                 return HostReadiness::kConfigurationRefused;
                               }),
      StartupResult::kConfigurationRefused);
  EXPECT_EQ(updater_->init_count(), 1);
  EXPECT_FALSE(updater_->AllowsStartupWork(attempt_));
  EXPECT_FALSE(Load(true));
  EXPECT_FALSE(updater_->BeginBootSource(1, attempt_));
  updater_->set_should_auto_update(true);
  updater_->ReportLaunchStart(attempt_);
  updater_->ReportLaunchSuccess(attempt_);
  updater_->ReportLaunchFailure(attempt_);
  EXPECT_EQ(updater_->launch_start_count(), 0);
  EXPECT_EQ(updater_->launch_success_count(), 0);
  EXPECT_EQ(updater_->launch_failure_count(), 0);
  EXPECT_EQ(updater_->start_update_thread_count(), 0);
  EXPECT_TRUE(updater_->events.empty());

  attempt_ = config.startup_attempt = Updater::NewStartupAttempt();
  ASSERT_EQ(updater_->InitForStartup(config,
                                     [](const std::string&, uint8_t*) {
                                       return HostReadiness::kReady;
                                     }),
            StartupResult::kAdmitted);
  EXPECT_EQ(updater_->init_count(), 2);
  ASSERT_TRUE(Load(true));
  EXPECT_EQ(updater_->events,
            (std::vector<std::string>{"prepare", "begin:1", "load:patch"}));
}

TEST_F(PreparedUpdaterTest,
       PreparationFailureCannotFallThroughToLegacySelection) {
  updater_->prepare_result = false;
  EXPECT_FALSE(Load(true));
  EXPECT_EQ(updater_->events, std::vector<std::string>{"prepare"});
  EXPECT_EQ(updater_->launch_start_count(), 0);
}

TEST_F(PreparedUpdaterTest,
       FailedAbortCannotReportCandidateSuccessOrStartUpdates) {
  updater_->abort_result = false;
  updater_->set_should_auto_update(true);
  ASSERT_TRUE(Load(false));
  updater_->ReportLaunchSuccess(attempt_);
  EXPECT_EQ(updater_->launch_success_count(), 0);
  EXPECT_EQ(updater_->start_update_thread_count(), 0);
  updater_->events.clear();
  // Even another engine cannot retry the source whose abort failed.
  ASSERT_TRUE(Load(true));
  EXPECT_EQ(updater_->events, std::vector<std::string>{"load:base"});
}

namespace {

class StartupCheckpoint {
 public:
  void Pause() {
    std::unique_lock<std::mutex> lock(mutex_);
    paused_ = true;
    changed_.notify_all();
    changed_.wait(lock, [&] { return released_; });
  }

  void WaitForPause() {
    std::unique_lock<std::mutex> lock(mutex_);
    changed_.wait(lock, [&] { return paused_; });
  }

  void Release() {
    std::lock_guard<std::mutex> lock(mutex_);
    released_ = true;
    changed_.notify_all();
  }

 private:
  std::mutex mutex_;
  std::condition_variable changed_;
  bool paused_ = false;
  bool released_ = false;
};

class CheckedUpdater : public MockUpdater {
 public:
  enum class RepreparedSource { kSamePatch, kBase, kDifferentPatch };

  bool EnforcesInstalledPolicy() const override { return true; }

  StartupResult AdmitInstalledYaml(const std::string& yaml) override {
    if (yaml == "changed installed bytes") {
      sticky_ = true;
    }
    return sticky_ ? StartupResult::kIntegrityRefused
                   : StartupResult::kAdmitted;
  }

  StartupResult AdmitInstalledMacOSYaml(
      const std::string& yaml,
      const MacOSPolicyResource& resource) override {
    if (resource.owner_bundle == "/different-valid.app") {
      return StartupResult::kIncompatible;
    }
    return AdmitInstalledYaml(yaml);
  }

  bool DynamicOperationAllowed() const override { return !sticky_; }

  bool DoInitWithHost(const AppConfig& config,
                      const EstablishShorebirdHost& after_init) override {
    const bool result = config.release_scope_json == "accepted scope";
    if (after_init) {
      uint8_t fingerprint[32] = {};
      after_init(config.release_scope_json, fingerprint);
    }
    return result;
  }

  std::unique_ptr<PreparedBootSource> PrepareBootSource() override {
    ++preparations;
    if (std::exchange(refuse_memory_lease_once, false)) {
      RefreshPreparedSelection();
      return nullptr;
    }
    if (selected_base_) {
      return std::make_unique<PreparedBootSource>(
          PreparedBootSource::Kind::kBase, selection_id, 0, 0, -1, "");
    }
    return std::make_unique<PreparedBootSource>(
        PreparedBootSource::Kind::kMemory, selection_id, 7, 1, -1, "",
        std::make_shared<const uint8_t>(0x62));
  }

  bool DoBeginBootSource(uint64_t id) override {
    ++begins;
    if (before_reservation) {
      before_reservation->Pause();
    }
    return id == selection_id;
  }

  bool CommitLoadSource(bool bundled_base,
                        const std::string& identity,
                        bool independently_proven_base) override {
    ++commits;
    if (during_commit) {
      during_commit->Pause();
    }
    const auto expected =
        bundled_base ? "Bbundled" : PreparedSourceIdentity(selection_id);
    if (sticky_ || bundled_base != selected_base_ || independently_proven_base ||
        identity != expected ||
        (!source_identity_.empty() && source_identity_ != identity)) {
      return false;
    }
    if (!bundled_base && !commit_result) {
      RefreshPreparedSelection();
      return false;
    }
    source_identity_ = identity;
    return true;
  }

  StartupCheckpoint* before_reservation = nullptr;
  StartupCheckpoint* during_commit = nullptr;
  bool commit_result = true;
  bool refuse_memory_lease_once = false;
  RepreparedSource reprepare = RepreparedSource::kSamePatch;
  uint64_t selection_id = 41;
  std::atomic<int> preparations = 0;
  std::atomic<int> begins = 0;
  std::atomic<int> commits = 0;

 private:
  void RefreshPreparedSelection() {
    if (reprepare != RepreparedSource::kSamePatch) {
      ++selection_id;
      selected_base_ = reprepare == RepreparedSource::kBase;
    }
  }

  std::atomic<bool> sticky_ = false;
  bool selected_base_ = false;
  std::string source_identity_;
};

class CheckedStartupAttemptTest : public ::testing::Test {
 protected:
  void SetUp() override {
    Updater::ResetLaunchStateForTesting();
    auto updater = std::make_unique<CheckedUpdater>();
    updater_ = updater.get();
    updater_->set_should_auto_update(true);
    Updater::SetInstanceForTesting(std::move(updater));
  }

  void TearDown() override {
    Updater::ResetInstanceForTesting();
    Updater::ResetLaunchStateForTesting();
  }

  static AppConfig Configuration(bool valid_scope = true) {
    AppConfig config;
    config.startup_attempt = Updater::NewStartupAttempt();
    config.yaml_config = "selection_protocol: 2\n";
    config.selection_protocol = 2;
    config.release_scope_json = valid_scope ? "accepted scope" : "bad scope";
    return config;
  }

  static AppConfig V3Configuration() {
    auto config = Configuration();
    config.yaml_config = "selection_protocol: 3\n";
    config.selection_protocol = 3;
    return config;
  }

  static Settings BindSettings(const AppConfig& config) {
    Settings settings;
    settings.shorebird_startup_attempt = config.startup_attempt;
    settings.shorebird_updater_configured = true;
    Updater::BindLaunchCallbacks(settings);
    return settings;
  }

  bool Load(const AppConfig& config, bool loader_result = true) {
    return updater_->LoadPreparedBootSource(
        config.startup_attempt,
        [&](PreparedBootSource& source) {
          // Exercise the native loader dispatch with the retained memory lease.
          EXPECT_EQ(source.kind(), PreparedBootSource::Kind::kMemory);
          EXPECT_EQ(source.image_size(), 1u);
          EXPECT_EQ(*source.memory(), 0x62);
          ++loads_;
          return loader_result;
        },
        [&] {
          ++base_loads_;
          return updater_->CommitStartupSource(config.startup_attempt, true,
                                               "Bbundled");
        });
  }

  CheckedUpdater* updater_;
  std::atomic<int> loads_ = 0;
  std::atomic<int> base_loads_ = 0;
};

}  // namespace

TEST_F(CheckedStartupAttemptTest, V3AotLinkRequiresCommittedLeaseAndRootMain) {
  auto config = V3Configuration();
  config.ios_aot_link = true;
  ASSERT_TRUE(updater_->Init(config));
  const auto attempt = config.startup_attempt;
  const auto lease = updater_->PrepareStartupSource(attempt);
  ASSERT_TRUE(lease);
  updater_->RecordAotLink(attempt, *lease, 17);
  EXPECT_FALSE(updater_->CurrentAotLinkActivation());
  ASSERT_TRUE(Load(config));
  EXPECT_FALSE(updater_->CurrentAotLinkActivation());
  updater_->RecordAotLink(attempt, *lease, 17);
  auto activation = updater_->CurrentAotLinkActivation();
  ASSERT_TRUE(activation);
  EXPECT_EQ(activation->selection_id, 41u);
  EXPECT_EQ(activation->patch_number, 7u);
  EXPECT_EQ(activation->linked_entries, 17u);
  EXPECT_FALSE(activation->main_succeeded);
  ASSERT_TRUE(
      BindSettings(config).shorebird_checked_main_result_callback(true));
  activation = updater_->CurrentAotLinkActivation();
  ASSERT_TRUE(activation);
  EXPECT_TRUE(activation->main_succeeded);
  EXPECT_FALSE(updater_->Init(Configuration(false)));
  EXPECT_FALSE(updater_->CurrentAotLinkActivation());
}

TEST_F(CheckedStartupAttemptTest, V3AotLinkRefusesBaseAfterFailedLink) {
  auto config = V3Configuration();
  config.ios_aot_link = true;
  ASSERT_TRUE(updater_->Init(config));
  EXPECT_FALSE(Load(config, false));
  EXPECT_EQ(loads_.load(), 1);
  EXPECT_EQ(base_loads_.load(), 0);
  EXPECT_EQ(updater_->launch_failure_count(), 1);
  EXPECT_FALSE(updater_->CurrentAotLinkActivation());
}

TEST_F(CheckedStartupAttemptTest, FailedMixedRootCannotConfirmAnotherLaunch) {
  auto config = V3Configuration();
  config.ios_aot_link = true;
  ASSERT_TRUE(updater_->Init(config));
  ASSERT_TRUE(Load(config));
  const auto source = updater_->PrepareStartupSource(config.startup_attempt);
  ASSERT_TRUE(source);
  updater_->RecordAotLink(config.startup_attempt, *source, 11);
  ASSERT_TRUE(updater_->CurrentAotLinkActivation());
  BindSettings(config).shorebird_launch_failure_callback();
  EXPECT_EQ(updater_->launch_failure_count(), 1);
  EXPECT_FALSE(updater_->CurrentAotLinkActivation());
  auto next = V3Configuration();
  next.ios_aot_link = true;
  ASSERT_TRUE(updater_->Init(next));
  EXPECT_FALSE(Load(next));
  EXPECT_FALSE(updater_->ReuseStartupSource(config.startup_attempt,
                                            next.startup_attempt));
  EXPECT_EQ(updater_->launch_success_count(), 0);
  EXPECT_EQ(base_loads_.load(), 0);
}

TEST_F(CheckedStartupAttemptTest, FailedMixedRootInvalidatesSharedActivation) {
  auto first = V3Configuration();
  first.ios_aot_link = true;
  ASSERT_TRUE(updater_->Init(first));
  ASSERT_TRUE(Load(first));
  const auto source = updater_->PrepareStartupSource(first.startup_attempt);
  ASSERT_TRUE(source);
  updater_->RecordAotLink(first.startup_attempt, *source, 11);
  auto second = V3Configuration();
  second.ios_aot_link = true;
  ASSERT_TRUE(updater_->Init(second));
  ASSERT_TRUE(updater_->ReuseStartupSource(first.startup_attempt,
                                           second.startup_attempt));
  ASSERT_TRUE(updater_->CurrentAotLinkActivation());
  BindSettings(first).shorebird_launch_failure_callback();
  EXPECT_FALSE(
      BindSettings(second).shorebird_checked_main_result_callback(true));
  EXPECT_FALSE(updater_->CurrentAotLinkActivation());
  EXPECT_EQ(updater_->launch_failure_count(), 1);
  EXPECT_EQ(updater_->launch_success_count(), 0);
}

TEST_F(CheckedStartupAttemptTest, StaleSuccessCannotReopenAnOrdinaryRefusal) {
  const auto earlier = Configuration();
  auto settings = BindSettings(earlier);
  StartupCheckpoint checkpoint;
  StartupResult earlier_result;
  std::thread init([&] {
    earlier_result =
        updater_->InitForStartup(earlier, [&](const std::string&, uint8_t*) {
          checkpoint.Pause();
          return HostReadiness::kReady;
        });
  });
  checkpoint.WaitForPause();
  const auto refused = Configuration(false);
  EXPECT_EQ(updater_->InitForStartup(refused),
            StartupResult::kConfigurationRefused);
  checkpoint.Release();
  init.join();

  EXPECT_EQ(earlier_result, StartupResult::kIncompatible);
  EXPECT_FALSE(Load(earlier));
  EXPECT_FALSE(Load(refused));
  EXPECT_FALSE(settings.shorebird_checked_main_result_callback(true));
  EXPECT_EQ(updater_->preparations.load(), 0);
  EXPECT_EQ(updater_->start_update_thread_count(), 0);

  const auto corrected = Configuration();
  ASSERT_TRUE(updater_->Init(corrected));
  EXPECT_FALSE(updater_->AllowsStartupWork({}));
  EXPECT_FALSE(Load(earlier));
  EXPECT_FALSE(Load(refused));
  EXPECT_TRUE(Load(corrected));
  EXPECT_EQ(loads_.load(), 1);
}

TEST_F(CheckedStartupAttemptTest, StaleFailureCannotCloseNewerAdmission) {
  const auto refused = Configuration(false);
  StartupCheckpoint checkpoint;
  StartupResult refused_result;
  std::thread init([&] {
    refused_result =
        updater_->InitForStartup(refused, [&](const std::string&, uint8_t*) {
          checkpoint.Pause();
          return HostReadiness::kConfigurationRefused;
        });
  });
  checkpoint.WaitForPause();
  const auto admitted = Configuration();
  EXPECT_TRUE(updater_->Init(admitted));
  checkpoint.Release();
  init.join();

  EXPECT_EQ(refused_result, StartupResult::kConfigurationRefused);
  EXPECT_FALSE(Load(refused));
  EXPECT_TRUE(Load(admitted));
  EXPECT_EQ(updater_->commits.load(), 1);
}

TEST_F(CheckedStartupAttemptTest, RefusalBeforeReservationSkipsCommitAndLoad) {
  const auto admitted = Configuration();
  ASSERT_TRUE(updater_->Init(admitted));
  StartupCheckpoint checkpoint;
  updater_->before_reservation = &checkpoint;
  bool loaded;
  std::thread loader([&] { loaded = Load(admitted); });
  checkpoint.WaitForPause();
  EXPECT_EQ(updater_->InitForStartup(Configuration(false)),
            StartupResult::kConfigurationRefused);
  checkpoint.Release();
  loader.join();

  EXPECT_FALSE(loaded);
  EXPECT_EQ(loads_.load(), 0);
  EXPECT_EQ(updater_->commits.load(), 0);
  EXPECT_FALSE(
      BindSettings(admitted).shorebird_checked_main_result_callback(true));
}

TEST_F(CheckedStartupAttemptTest, RefusedCommitCannotCreateLaunchReceipt) {
  const auto admitted = Configuration();
  ASSERT_TRUE(updater_->Init(admitted));
  StartupCheckpoint checkpoint;
  updater_->during_commit = &checkpoint;
  updater_->commit_result = false;
  bool loaded;
  std::thread loader([&] { loaded = Load(admitted); });
  checkpoint.WaitForPause();
  EXPECT_EQ(updater_->InitForStartup(Configuration(false)),
            StartupResult::kConfigurationRefused);
  checkpoint.Release();
  loader.join();

  EXPECT_FALSE(loaded);
  EXPECT_EQ(updater_->commits.load(), 1);
  EXPECT_EQ(loads_.load(), 0);
  EXPECT_FALSE(
      BindSettings(admitted).shorebird_checked_main_result_callback(false));
  EXPECT_EQ(updater_->launch_failure_count(), 0);
}

TEST_F(CheckedStartupAttemptTest, RefusedNativeCommitLoadsOnlyFreshBase) {
  const auto admitted = V3Configuration();
  ASSERT_TRUE(updater_->Init(admitted));
  updater_->commit_result = false;
  updater_->reprepare = CheckedUpdater::RepreparedSource::kBase;

  EXPECT_TRUE(Load(admitted));
  EXPECT_EQ(updater_->preparations.load(), 2);
  EXPECT_EQ(updater_->begins.load(), 2);
  EXPECT_EQ(updater_->commits.load(), 2);
  EXPECT_EQ(loads_.load(), 0);
  EXPECT_EQ(base_loads_.load(), 1);
  EXPECT_TRUE(
      BindSettings(admitted).shorebird_checked_main_result_callback(true));
  EXPECT_EQ(updater_->launch_success_count(), 1);
  EXPECT_EQ(updater_->launch_failure_count(), 0);
}

TEST_F(CheckedStartupAttemptTest, RefusedInitialMemoryLeaseLoadsOnlyFreshBase) {
  const auto admitted = V3Configuration();
  ASSERT_TRUE(updater_->Init(admitted));
  updater_->refuse_memory_lease_once = true;
  updater_->reprepare = CheckedUpdater::RepreparedSource::kBase;

  EXPECT_TRUE(Load(admitted));
  EXPECT_EQ(updater_->preparations.load(), 2);
  EXPECT_EQ(updater_->begins.load(), 1);
  EXPECT_EQ(updater_->commits.load(), 1);
  EXPECT_EQ(loads_.load(), 0);
  EXPECT_EQ(base_loads_.load(), 1);
}

TEST_F(CheckedStartupAttemptTest, RefusedNativeCommitNeverRetriesAnotherPatch) {
  const auto admitted = V3Configuration();
  ASSERT_TRUE(updater_->Init(admitted));
  updater_->commit_result = false;
  updater_->reprepare = CheckedUpdater::RepreparedSource::kDifferentPatch;

  EXPECT_FALSE(Load(admitted));
  EXPECT_EQ(updater_->preparations.load(), 2);
  EXPECT_EQ(updater_->begins.load(), 1);
  EXPECT_EQ(updater_->commits.load(), 1);
  EXPECT_EQ(loads_.load(), 0);
  EXPECT_EQ(base_loads_.load(), 0);
}

TEST_F(CheckedStartupAttemptTest, StickyRefusalDuringCommitStopsBaseRecovery) {
  const auto admitted = V3Configuration();
  ASSERT_TRUE(updater_->Init(admitted));
  StartupCheckpoint checkpoint;
  updater_->during_commit = &checkpoint;
  updater_->commit_result = false;
  updater_->reprepare = CheckedUpdater::RepreparedSource::kBase;
  bool loaded;
  std::thread loader([&] { loaded = Load(admitted); });
  checkpoint.WaitForPause();
  auto changed = V3Configuration();
  changed.yaml_config = "changed installed bytes";
  EXPECT_EQ(updater_->InitForStartup(changed),
            StartupResult::kIntegrityRefused);
  checkpoint.Release();
  loader.join();

  EXPECT_FALSE(loaded);
  EXPECT_EQ(updater_->preparations.load(), 1);
  EXPECT_EQ(updater_->begins.load(), 1);
  EXPECT_EQ(updater_->commits.load(), 1);
  EXPECT_EQ(loads_.load(), 0);
  EXPECT_EQ(base_loads_.load(), 0);
  EXPECT_EQ(updater_->launch_failure_count(), 0);
}

TEST_F(CheckedStartupAttemptTest, LostMemoryLeaseCannotReplaceLoadedImage) {
  const auto admitted = V3Configuration();
  ASSERT_TRUE(updater_->Init(admitted));
  ASSERT_TRUE(Load(admitted));
  updater_->refuse_memory_lease_once = true;
  updater_->reprepare = CheckedUpdater::RepreparedSource::kBase;

  EXPECT_FALSE(Load(admitted));
  EXPECT_EQ(updater_->preparations.load(), 2);
  EXPECT_EQ(updater_->begins.load(), 1);
  EXPECT_EQ(loads_.load(), 1);
  EXPECT_EQ(base_loads_.load(), 0);
}

TEST_F(CheckedStartupAttemptTest,
       ReservedCommitSurvivesOrdinaryRefusalAndReportsItsOwnMain) {
  const auto admitted = Configuration();
  ASSERT_TRUE(updater_->Init(admitted));
  auto running = BindSettings(admitted);
  EXPECT_FALSE(running.shorebird_checked_main_result_callback(true));

  StartupCheckpoint checkpoint;
  updater_->during_commit = &checkpoint;
  bool loaded;
  std::thread loader([&] { loaded = Load(admitted); });
  checkpoint.WaitForPause();
  const auto refused = Configuration(false);
  EXPECT_EQ(updater_->InitForStartup(refused),
            StartupResult::kConfigurationRefused);
  EXPECT_FALSE(running.shorebird_checked_main_result_callback(true));
  checkpoint.Release();
  loader.join();
  updater_->during_commit = nullptr;

  ASSERT_TRUE(loaded);
  EXPECT_EQ(loads_.load(), 1);
  EXPECT_FALSE(Load(admitted));
  BindSettings(refused).shorebird_launch_failure_callback();
  EXPECT_TRUE(running.shorebird_checked_main_result_callback(true));
  running.shorebird_launch_success_callback();
  running.shorebird_launch_failure_callback();
  EXPECT_EQ(updater_->launch_success_count(), 1);
  EXPECT_EQ(updater_->launch_failure_count(), 0);
  EXPECT_EQ(updater_->start_update_thread_count(), 0);

  const auto corrected = Configuration();
  ASSERT_TRUE(updater_->Init(corrected));
  auto repeat = BindSettings(corrected);
  EXPECT_FALSE(repeat.shorebird_checked_main_result_callback(true));
  EXPECT_TRUE(updater_->ReuseStartupSource(admitted.startup_attempt,
                                           corrected.startup_attempt));
  EXPECT_TRUE(Load(corrected));
  EXPECT_FALSE(updater_->CommitStartupSource(corrected.startup_attempt, false,
                                             PreparedSourceIdentity(42)));
  EXPECT_TRUE(repeat.shorebird_checked_main_result_callback(true));
  EXPECT_EQ(updater_->launch_success_count(), 1);
  EXPECT_EQ(updater_->start_update_thread_count(), 1);
}

TEST_F(CheckedStartupAttemptTest, ActualLoaderFailureReportsWithoutAShell) {
  const auto admitted = V3Configuration();
  ASSERT_TRUE(updater_->Init(admitted));
  EXPECT_FALSE(Load(admitted, false));
  EXPECT_EQ(updater_->preparations.load(), 1);
  EXPECT_EQ(loads_.load(), 1);
  EXPECT_EQ(base_loads_.load(), 0);
  EXPECT_EQ(updater_->launch_failure_count(), 1);
  BindSettings(admitted).shorebird_launch_failure_callback();
  EXPECT_EQ(updater_->launch_failure_count(), 1);
  EXPECT_EQ(updater_->launch_success_count(), 0);

  updater_->refuse_memory_lease_once = true;
  updater_->reprepare = CheckedUpdater::RepreparedSource::kBase;
  EXPECT_FALSE(Load(admitted));
  EXPECT_EQ(updater_->preparations.load(), 2);
  EXPECT_EQ(loads_.load(), 1);
  EXPECT_EQ(base_loads_.load(), 0);
}

TEST_F(CheckedStartupAttemptTest,
       DirectIncompatibleRawAdmissionClosesOnlyNewWork) {
  const auto admitted = Configuration();
  ASSERT_TRUE(updater_->Init(admitted));
  ASSERT_TRUE(Load(admitted));
  auto incompatible = Configuration();
  incompatible.macos_resource = MacOSPolicyResource{
      "/different-valid.app", "/different-valid.app/Contents/MacOS/App",
      "/different-valid.app/Contents/Resources/shorebird.yaml"};

  EXPECT_EQ(updater_->InitForStartup(incompatible),
            StartupResult::kIncompatible);
  EXPECT_TRUE(Updater::IsCheckedStartup(incompatible.startup_attempt));
  EXPECT_FALSE(Load(incompatible));
  EXPECT_FALSE(Load(admitted));
  EXPECT_TRUE(
      BindSettings(admitted).shorebird_checked_main_result_callback(true));
  EXPECT_EQ(updater_->preparations.load(), 1);
  EXPECT_EQ(updater_->launch_success_count(), 1);
  EXPECT_EQ(updater_->start_update_thread_count(), 0);
}

TEST_F(CheckedStartupAttemptTest, StickyRefusalSuppressesNewWorkAndMainReport) {
  const auto admitted = Configuration();
  ASSERT_TRUE(updater_->Init(admitted));
  ASSERT_TRUE(Load(admitted));
  auto changed = Configuration();
  changed.yaml_config = "changed installed bytes";
  EXPECT_EQ(updater_->InitForStartup(changed),
            StartupResult::kIntegrityRefused);
  EXPECT_FALSE(updater_->AllowsStartupWork(admitted.startup_attempt));
  EXPECT_FALSE(Load(admitted));
  auto settings = BindSettings(admitted);
  EXPECT_FALSE(settings.shorebird_checked_main_result_callback(true));
  settings.shorebird_launch_failure_callback();
  EXPECT_EQ(updater_->preparations.load(), 1);
  EXPECT_EQ(updater_->commits.load(), 1);
  EXPECT_EQ(updater_->launch_success_count(), 0);
  EXPECT_EQ(updater_->launch_failure_count(), 0);
  EXPECT_EQ(updater_->start_update_thread_count(), 0);
}

#if !FML_OS_WIN
TEST(PreparedBootSourceTest, ClosesOwnedFDAndTransfersDetachedFD) {
  int descriptors[2];
  ASSERT_EQ(pipe(descriptors), 0);
  {
    PreparedBootSource source(PreparedBootSource::Kind::kFD, 1, 7, 1,
                              descriptors[0], "");
  }
  EXPECT_EQ(fcntl(descriptors[0], F_GETFD), -1);
  {
    PreparedBootSource source(PreparedBootSource::Kind::kFD, 1, 7, 1,
                              descriptors[1], "");
    EXPECT_EQ(source.TakeFD(), descriptors[1]);
    EXPECT_EQ(source.fd(), -1);
  }
  EXPECT_NE(fcntl(descriptors[1], F_GETFD), -1);
  close(descriptors[1]);
}
#endif

TEST(PreparedBootSourceTest, MemoryLeaseOutlivesCallerAndEndsAfterLoader) {
  int released = 0;
  auto memory = std::shared_ptr<const uint8_t>(
      new uint8_t[3]{11, 22, 33}, [&released](const uint8_t* bytes) {
        ++released;
        delete[] bytes;
      });
  const uint8_t* address = memory.get();
  {
    PreparedBootSource source(PreparedBootSource::Kind::kMemory, 1, 7, 3, -1,
                              "", memory);
    memory.reset();
    EXPECT_EQ(released, 0);
    EXPECT_EQ(source.memory(), address);
    EXPECT_EQ(source.memory()[2], 33);
    EXPECT_EQ(source.image_size(), 3u);
    EXPECT_EQ(source.fd(), -1);
    EXPECT_TRUE(source.path().empty());
  }
  EXPECT_EQ(released, 1);
}

class UpdaterTest : public ::testing::Test {
 protected:
  void SetUp() override {
    // Install a mock for each test and reset the once-per-process guards
    // so each test starts with a clean slate.
    auto mock = std::make_unique<MockUpdater>();
    mock_ = mock.get();
    Updater::SetInstanceForTesting(std::move(mock));
    Updater::ResetLaunchStateForTesting();
  }

  void TearDown() override {
    mock_ = nullptr;
    Updater::ResetInstanceForTesting();
    Updater::ResetLaunchStateForTesting();
  }

  MockUpdater* mock_ = nullptr;
};

// ReportLaunchStart is guarded to run at most once per process.
// The second call should be silently ignored.
TEST_F(UpdaterTest, ReportLaunchStartOnlyCallsOnce) {
  EXPECT_EQ(mock_->launch_start_count(), 0);

  Updater::Instance().ReportLaunchStart();
  EXPECT_EQ(mock_->launch_start_count(), 1);

  // Second call is a no-op due to the once-per-process guard.
  Updater::Instance().ReportLaunchStart();
  EXPECT_EQ(mock_->launch_start_count(), 1);
}

TEST_F(UpdaterTest, ReportLaunchSuccessOnlyCallsOnce) {
  EXPECT_EQ(mock_->launch_success_count(), 0);

  Updater::Instance().ReportLaunchSuccess();
  EXPECT_EQ(mock_->launch_success_count(), 1);

  // Second call is a no-op.
  Updater::Instance().ReportLaunchSuccess();
  EXPECT_EQ(mock_->launch_success_count(), 1);
}

TEST_F(UpdaterTest, ReportLaunchFailureOnlyCallsOnce) {
  EXPECT_EQ(mock_->launch_failure_count(), 0);

  Updater::Instance().ReportLaunchFailure();
  EXPECT_EQ(mock_->launch_failure_count(), 1);

  // Second call is a no-op.
  Updater::Instance().ReportLaunchFailure();
  EXPECT_EQ(mock_->launch_failure_count(), 1);
}

TEST_F(UpdaterTest, KeyDeferralPreventsFallbackFailureAndPatchSuccessReports) {
  ASSERT_TRUE(mock_->Init(AppConfig{}));
  mock_->set_should_auto_update(true);
  mock_->ReportLaunchStart();
  EXPECT_TRUE(mock_->ReportLaunchDeferred("encrypted-patch"));
  // The runtime's fresh-group BASE retry also reports generic failure, and
  // its main later reports success. Neither outcome belongs to the patch.
  mock_->ReportLaunchFailure();
  mock_->ReportLaunchStart();
  mock_->ReportLaunchSuccess();
  EXPECT_TRUE(mock_->ReportLaunchDeferred("encrypted-patch"));
  EXPECT_EQ(mock_->launch_deferred_count(), 1);
  EXPECT_EQ(mock_->launch_start_count(), 1);
  EXPECT_EQ(mock_->launch_failure_count(), 0);
  EXPECT_EQ(mock_->launch_success_count(), 0);
  EXPECT_EQ(mock_->start_update_thread_count(), 1);
}

TEST_F(UpdaterTest,
       FailedKeyDeferralSuppressesPatchSuccessAndBackgroundUpdates) {
  ASSERT_TRUE(mock_->Init(AppConfig{}));
  mock_->set_should_auto_update(true);
  mock_->set_launch_deferred_result(false);
  mock_->ReportLaunchStart();
  EXPECT_FALSE(mock_->ReportLaunchDeferred("encrypted-patch"));
  mock_->ReportLaunchFailure();
  mock_->ReportLaunchSuccess();
  EXPECT_FALSE(mock_->ReportLaunchDeferred("encrypted-patch"));
  EXPECT_EQ(mock_->launch_deferred_count(), 1);
  EXPECT_EQ(mock_->launch_failure_count(), 0);
  EXPECT_EQ(mock_->launch_success_count(), 0);
  EXPECT_EQ(mock_->start_update_thread_count(), 0);
}

TEST_F(UpdaterTest, LaterKeyDeferralCannotChangeAcceptedPatch) {
  mock_->ReportLaunchStart();
  mock_->ReportLaunchSuccess();
  EXPECT_TRUE(mock_->ReportLaunchDeferred("encrypted-patch"));
  EXPECT_EQ(mock_->launch_success_count(), 1);
  EXPECT_EQ(mock_->launch_deferred_count(), 0);
}

TEST_F(UpdaterTest, MockUpdaterTracksShouldAutoUpdate) {
  mock_->set_should_auto_update(false);
  EXPECT_FALSE(Updater::Instance().ShouldAutoUpdate());

  mock_->set_should_auto_update(true);
  EXPECT_TRUE(Updater::Instance().ShouldAutoUpdate());
}

TEST_F(UpdaterTest, MockUpdaterTracksStartUpdateThreadCalls) {
  EXPECT_EQ(mock_->start_update_thread_count(), 0);

  Updater::Instance().StartUpdateThread();
  EXPECT_EQ(mock_->start_update_thread_count(), 1);
}

TEST_F(UpdaterTest, MockUpdaterCallLogRecordsSequence) {
  EXPECT_TRUE(mock_->call_log().empty());

  Updater::Instance().ReportLaunchStart();
  Updater::Instance().ShouldAutoUpdate();
  Updater::Instance().ReportLaunchSuccess();

  const auto& log = mock_->call_log();
  ASSERT_EQ(log.size(), 3u);
  EXPECT_EQ(log[0], "ReportLaunchStart");
  EXPECT_EQ(log[1], "ShouldAutoUpdate");
  EXPECT_EQ(log[2], "ReportLaunchSuccess");
}

TEST_F(UpdaterTest, MockUpdaterResetClearsState) {
  Updater::Instance().ReportLaunchStart();
  Updater::Instance().ReportLaunchSuccess();
  mock_->set_should_auto_update(true);

  EXPECT_EQ(mock_->launch_start_count(), 1);
  EXPECT_EQ(mock_->launch_success_count(), 1);
  EXPECT_TRUE(mock_->ShouldAutoUpdate());

  mock_->Reset();

  EXPECT_EQ(mock_->launch_start_count(), 0);
  EXPECT_EQ(mock_->launch_success_count(), 0);
  // Check call_log before ShouldAutoUpdate() since the method adds to call_log
  EXPECT_TRUE(mock_->call_log().empty());
  EXPECT_FALSE(mock_->ShouldAutoUpdate());
}

// ReportLaunchStart and ReportLaunchSuccess are paired once per process.
// The Rust updater no-ops both when no patch is booting.
TEST_F(UpdaterTest, LaunchStartAndSuccessArePairedOncePerProcess) {
  Updater::Instance().ReportLaunchStart();
  Updater::Instance().ReportLaunchSuccess();

  EXPECT_EQ(mock_->launch_start_count(), 1);
  EXPECT_EQ(mock_->launch_success_count(), 1);
  const auto& log = mock_->call_log();
  ASSERT_EQ(log.size(), 2u);
  EXPECT_EQ(log[0], "ReportLaunchStart");
  EXPECT_EQ(log[1], "ReportLaunchSuccess");
}

// ReportLaunchStart and ReportLaunchFailure are paired once per process.
TEST_F(UpdaterTest, LaunchStartAndFailureArePairedOncePerProcess) {
  Updater::Instance().ReportLaunchStart();
  Updater::Instance().ReportLaunchFailure();

  EXPECT_EQ(mock_->launch_start_count(), 1);
  EXPECT_EQ(mock_->launch_failure_count(), 1);
  const auto& log = mock_->call_log();
  ASSERT_EQ(log.size(), 2u);
  EXPECT_EQ(log[0], "ReportLaunchStart");
  EXPECT_EQ(log[1], "ReportLaunchFailure");
}

// Simulates the add-to-app scenario: multiple engines call ReportLaunchStart
// and ReportLaunchSuccess, but only the first should actually reach the
// updater. This prevents the Rust updater from promoting a newly-downloaded
// patch to "current_boot" when subsequent engines are still running the
// original snapshot.
TEST_F(UpdaterTest, MultipleEnginesOnlyReportOnce) {
  // First engine boots.
  Updater::Instance().ReportLaunchStart();
  Updater::Instance().ReportLaunchSuccess();

  // Second engine boots — these should be no-ops.
  Updater::Instance().ReportLaunchStart();
  Updater::Instance().ReportLaunchSuccess();

  EXPECT_EQ(mock_->launch_start_count(), 1);
  EXPECT_EQ(mock_->launch_success_count(), 1);

  const auto& log = mock_->call_log();
  ASSERT_EQ(log.size(), 2u);
  EXPECT_EQ(log[0], "ReportLaunchStart");
  EXPECT_EQ(log[1], "ReportLaunchSuccess");
}

// ResetLaunchStateForTesting re-enables the guards, allowing tests to
// verify launch calls on a fresh state.
TEST_F(UpdaterTest, ResetLaunchStateReenablesGuards) {
  Updater::Instance().ReportLaunchStart();
  Updater::Instance().ReportLaunchSuccess();
  EXPECT_EQ(mock_->launch_start_count(), 1);
  EXPECT_EQ(mock_->launch_success_count(), 1);

  Updater::ResetLaunchStateForTesting();

  Updater::Instance().ReportLaunchStart();
  Updater::Instance().ReportLaunchSuccess();
  EXPECT_EQ(mock_->launch_start_count(), 2);
  EXPECT_EQ(mock_->launch_success_count(), 2);
}

// The update thread starts from the launch-success report, once the boot is
// recorded, and only then. See the Updater class comment for why it must not
// start earlier.
TEST_F(UpdaterTest, LaunchSuccessStartsUpdateThreadAfterBootIsRecorded) {
  mock_->set_should_auto_update(true);
  EXPECT_TRUE(Updater::Instance().Init(AppConfig{}));
  Updater::Instance().ReportLaunchStart();
  EXPECT_EQ(mock_->start_update_thread_count(), 0);

  Updater::Instance().ReportLaunchSuccess();

  EXPECT_EQ(mock_->start_update_thread_count(), 1);
  const auto& log = mock_->call_log();
  ASSERT_EQ(log.size(), 5u);
  EXPECT_EQ(log[0], "Init");
  EXPECT_EQ(log[1], "ReportLaunchStart");
  EXPECT_EQ(log[2], "ReportLaunchSuccess");
  EXPECT_EQ(log[3], "ShouldAutoUpdate");
  EXPECT_EQ(log[4], "StartUpdateThread");
}

TEST_F(UpdaterTest, LaunchSuccessHonorsAutoUpdateDisabled) {
  mock_->set_should_auto_update(false);
  EXPECT_TRUE(Updater::Instance().Init(AppConfig{}));
  Updater::Instance().ReportLaunchStart();
  Updater::Instance().ReportLaunchSuccess();

  EXPECT_EQ(mock_->start_update_thread_count(), 0);
}

TEST_F(UpdaterTest, LaunchSuccessDoesNotStartUpdateThreadWhenInitFailed) {
  mock_->set_should_auto_update(true);
  mock_->set_init_result(false);
  EXPECT_FALSE(Updater::Instance().Init(AppConfig{}));
  Updater::Instance().ReportLaunchStart();
  Updater::Instance().ReportLaunchSuccess();

  EXPECT_EQ(mock_->start_update_thread_count(), 0);
  // An unconfigured updater is never even asked.
  const auto& log = mock_->call_log();
  ASSERT_EQ(log.size(), 3u);
  EXPECT_EQ(log[2], "ReportLaunchSuccess");
}

TEST_F(UpdaterTest, LaunchSuccessWithoutInitDoesNotStartUpdateThread) {
  mock_->set_should_auto_update(true);
  Updater::Instance().ReportLaunchStart();
  Updater::Instance().ReportLaunchSuccess();

  EXPECT_EQ(mock_->start_update_thread_count(), 0);
}

// An engine that never configured must not consume the update-thread guard on
// behalf of one that did. The `initialized_` check runs ahead of the guard, so
// a later configured engine in the same process still starts the thread.
TEST_F(UpdaterTest, UnconfiguredEngineDoesNotClaimUpdateThreadGuard) {
  mock_->set_should_auto_update(true);
  Updater::Instance().ReportLaunchSuccess();
  ASSERT_EQ(mock_->start_update_thread_count(), 0);

  EXPECT_TRUE(Updater::Instance().Init(AppConfig{}));
  Updater::Instance().ReportLaunchSuccess();

  EXPECT_EQ(mock_->start_update_thread_count(), 1);
}

TEST_F(UpdaterTest, LaunchFailureDoesNotStartUpdateThread) {
  mock_->set_should_auto_update(true);
  EXPECT_TRUE(Updater::Instance().Init(AppConfig{}));
  Updater::Instance().ReportLaunchStart();
  Updater::Instance().ReportLaunchFailure();

  EXPECT_EQ(mock_->start_update_thread_count(), 0);
}

// Add-to-app: every engine reports success, but the process gets one update
// thread, not one per engine.
TEST_F(UpdaterTest, MultipleEnginesStartOneUpdateThread) {
  mock_->set_should_auto_update(true);
  EXPECT_TRUE(Updater::Instance().Init(AppConfig{}));
  Updater::Instance().ReportLaunchStart();
  Updater::Instance().ReportLaunchSuccess();
  Updater::Instance().ReportLaunchStart();
  Updater::Instance().ReportLaunchSuccess();

  EXPECT_EQ(mock_->start_update_thread_count(), 1);
}

// Add-to-app calls Init once per engine. A later failure does not undo an
// earlier success: the process is still configured.
TEST_F(UpdaterTest, InitSuccessIsLatchedAcrossLaterFailure) {
  mock_->set_should_auto_update(true);
  EXPECT_TRUE(Updater::Instance().Init(AppConfig{}));
  mock_->set_init_result(false);
  EXPECT_FALSE(Updater::Instance().Init(AppConfig{}));
  Updater::Instance().ReportLaunchStart();
  Updater::Instance().ReportLaunchSuccess();

  EXPECT_EQ(mock_->start_update_thread_count(), 1);
}

// A patch that fails to load reports failure before any Shell exists, then
// the base-code boot that follows reports success. That launch is the one
// that needs a replacement patch, so it still starts the update thread.
TEST_F(UpdaterTest, LaunchFailureThenSuccessStartsUpdateThread) {
  mock_->set_should_auto_update(true);
  EXPECT_TRUE(Updater::Instance().Init(AppConfig{}));
  Updater::Instance().ReportLaunchStart();
  Updater::Instance().ReportLaunchFailure();
  Updater::Instance().ReportLaunchSuccess();

  EXPECT_EQ(mock_->start_update_thread_count(), 1);
  // The boot outcome is already recorded, so the success is not forwarded.
  EXPECT_EQ(mock_->launch_failure_count(), 1);
  EXPECT_EQ(mock_->launch_success_count(), 0);
}

// The thread start is guarded on its own, so a failure followed by several
// engines reporting success still yields one thread.
TEST_F(UpdaterTest, LaunchFailureThenMultipleEnginesStartOneUpdateThread) {
  mock_->set_should_auto_update(true);
  EXPECT_TRUE(Updater::Instance().Init(AppConfig{}));
  Updater::Instance().ReportLaunchStart();
  Updater::Instance().ReportLaunchFailure();
  Updater::Instance().ReportLaunchSuccess();
  Updater::Instance().ReportLaunchSuccess();

  EXPECT_EQ(mock_->start_update_thread_count(), 1);
}

// The guard sits ahead of ShouldAutoUpdate, so the virtual call stays one per
// process rather than one per engine reporting success.
TEST_F(UpdaterTest, UpdateThreadGuardPrecedesShouldAutoUpdate) {
  mock_->set_should_auto_update(true);
  EXPECT_TRUE(Updater::Instance().Init(AppConfig{}));
  Updater::Instance().ReportLaunchStart();
  Updater::Instance().ReportLaunchSuccess();
  Updater::Instance().ReportLaunchSuccess();

  EXPECT_EQ(mock_->start_update_thread_count(), 1);
  const auto& log = mock_->call_log();
  EXPECT_EQ(std::count(log.begin(), log.end(), "ShouldAutoUpdate"), 1);
}

// ResetLaunchStateForTesting also forgets that the thread already started.
TEST_F(UpdaterTest, ResetLaunchStateForgetsUpdateThreadGuard) {
  mock_->set_should_auto_update(true);
  EXPECT_TRUE(Updater::Instance().Init(AppConfig{}));
  Updater::Instance().ReportLaunchSuccess();
  ASSERT_EQ(mock_->start_update_thread_count(), 1);

  Updater::ResetLaunchStateForTesting();
  EXPECT_TRUE(Updater::Instance().Init(AppConfig{}));
  Updater::Instance().ReportLaunchSuccess();

  EXPECT_EQ(mock_->start_update_thread_count(), 2);
}

// ResetLaunchStateForTesting also forgets the Init outcome.
TEST_F(UpdaterTest, ResetLaunchStateForgetsInit) {
  mock_->set_should_auto_update(true);
  EXPECT_TRUE(Updater::Instance().Init(AppConfig{}));
  Updater::ResetLaunchStateForTesting();
  Updater::Instance().ReportLaunchSuccess();

  EXPECT_EQ(mock_->start_update_thread_count(), 0);
}

}  // namespace testing
}  // namespace shorebird
}  // namespace flutter
