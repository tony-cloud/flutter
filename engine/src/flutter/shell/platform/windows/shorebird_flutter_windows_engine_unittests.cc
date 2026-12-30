// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "flutter/shell/platform/windows/flutter_windows_engine.h"

#include <atomic>
#include <deque>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "flutter/fml/file.h"
#include "flutter/fml/mapping.h"
#include "flutter/fml/paths.h"
#include "flutter/fml/platform/win/wstring_conversion.h"
#include "flutter/fml/synchronization/waitable_event.h"
#include "flutter/shell/common/shorebird/updater.h"
#include "flutter/shell/platform/embedder/test_utils/proc_table_replacement.h"
#include "flutter/shell/platform/windows/testing/engine_modifier.h"
#include "flutter/shell/platform/windows/testing/windows_test.h"
#include "gtest/gtest.h"

namespace flutter::testing {
namespace {

using shorebird::PreparedBootSource;
using Kind = PreparedBootSource::Kind;

constexpr uint64_t kMemorySelection = 896542;
constexpr uint64_t kBaseSelection = 896543;
constexpr char kPreparedPolicy[] =
    "app_id: windows-engine-test\n"
    "auto_update: false\n"
    "native_patch_max_bytes: 67108864\n";
// Matches the translated ProductVersion in the test executable resource.
constexpr char kFixtureReleaseVersion[] = "1.2.3+4";

class PreparedMemoryUpdater : public shorebird::MockUpdater {
 public:
  bool SupportsPreparedBootSources() const override { return true; }

#if SHOREBIRD_SECURITY_HARDENED
  bool EnforcesInstalledPolicy() const override { return true; }
#endif

  bool DoInit(const shorebird::AppConfig& config) override {
    attempts.push_back(config.startup_attempt);
    return MockUpdater::DoInit(config);
  }

  bool CommitLoadSource(bool bundled_base,
                        const std::string& identity,
                        bool independently_proven_base) override {
    committed_base |= bundled_base;
    return MockUpdater::CommitLoadSource(bundled_base, identity,
                                         independently_proven_base);
  }

  std::unique_ptr<PreparedBootSource> PrepareBootSource() override {
    prepare_count++;
    if (sources.empty()) {
      return nullptr;
    }
    auto source = std::move(sources.front());
    sources.pop_front();
    return source;
  }

  bool DoBeginBootSource(uint64_t selection_id) override {
    begun.push_back(selection_id);
    return true;
  }

  bool DoAbortBootSource(uint64_t selection_id) override {
    aborted.push_back(selection_id);
    return true;
  }

  std::deque<std::unique_ptr<PreparedBootSource>> sources;
  std::vector<shorebird::CheckedStartupAttempt> attempts;
  std::vector<uint64_t> begun;
  std::vector<uint64_t> aborted;
  int prepare_count = 0;
  bool committed_base = false;
};

}  // namespace

class ShorebirdFlutterWindowsEngineTest : public WindowsTest {
 public:
  void SetUp() override {
    WindowsTest::SetUp();
    if (!FlutterEngineRunsAOTCompiledDartCode()) {
      GTEST_SKIP() << "Requires the Windows release AOT fixture.";
    }
    ASSERT_FALSE(temporary_.path().empty());
    assets_path_ =
        std::filesystem::path(fml::Utf8ToWideString(temporary_.path())) /
        u8"发布-данные";
    ASSERT_TRUE(std::filesystem::create_directory(assets_path_));
    ASSERT_TRUE(WritePolicy(kPreparedPolicy));

    shorebird::Updater::ResetLaunchStateForTesting();
    // The mock supplies updater decisions while the engine reads real files
    // and the test executable's version resource on each startup.
    auto updater = std::make_unique<PreparedMemoryUpdater>();
    updater_ = updater.get();
    shorebird::Updater::SetInstanceForTesting(std::move(updater));
    auto signal = CREATE_FFI_LAMBDA([this]() {
      ++dart_entry_count_;
      dart_entered_.Signal();
    });
    GetContext().AddFfiNativeFunction("Signal", signal);
  }

  void TearDown() override {
    shorebird::Updater::ResetInstanceForTesting();
    shorebird::Updater::ResetLaunchStateForTesting();
    WindowsTest::TearDown();
  }

 protected:
  bool WritePolicy(std::string_view policy) const {
    std::ofstream yaml(assets_path_ / "shorebird.yaml", std::ios::binary);
    yaml << policy;
    yaml.close();
    return yaml.good();
  }

  std::string AotPath() const {
    return fml::paths::JoinPaths(
        {GetFixturesDirectory(), "app_elf_snapshot.so"});
  }

  std::unique_ptr<FlutterWindowsEngine> BuildEngine() {
    const auto aot_path = fml::Utf8ToWideString(AotPath());
    FlutterDesktopEngineProperties properties = {};
    properties.assets_path = assets_path_.c_str();
    properties.icu_data_path = GetContext().GetIcuDataPath().c_str();
    properties.aot_library_path = aot_path.c_str();
    properties.dart_entrypoint = "verifyNativeFunction";
    properties.impeller_switch = DisabledImpeller;
    properties.ui_thread_policy =
        FlutterDesktopUIThreadPolicy::RunOnSeparateThread;
    auto engine = std::make_unique<FlutterWindowsEngine>(
        FlutterProjectBundle(properties));
    engine->SetRootIsolateCreateCallback(GetContext().GetRootIsolateCallback());
    EngineModifier modifier(engine.get());
    modifier.SetEGLManager(nullptr);
    const auto create_aot = modifier.embedder_api().CreateAOTData;
    modifier.embedder_api().CreateAOTData = MOCK_ENGINE_PROC(
        CreateAOTData,
        ([this, create_aot](const FlutterEngineAOTDataSource* source,
                            FlutterEngineAOTData* data) {
          path_loads_.push_back(source->elf_path);
          begin_at_path_load_.push_back(updater_->begun);
          return create_aot(source, data);
        }));
    return engine;
  }

  std::weak_ptr<const uint8_t> QueueMemory(std::vector<uint8_t> bytes,
                                           uint64_t selection_id) {
    auto storage = std::make_shared<std::vector<uint8_t>>(std::move(bytes));
    std::shared_ptr<const uint8_t> lease(storage, storage->data());
    std::weak_ptr<const uint8_t> weak_lease = lease;
    updater_->sources.push_back(std::make_unique<PreparedBootSource>(
        Kind::kMemory, selection_id, 17, storage->size(), -1, "",
        std::move(lease)));
    return weak_lease;
  }

  void QueueBase() {
    updater_->sources.push_back(std::make_unique<PreparedBootSource>(
        Kind::kBase, kBaseSelection, 0, 0, -1, ""));
  }

  void ExpectDartEntered() {
    EXPECT_FALSE(
        dart_entered_.WaitWithTimeout(fml::TimeDelta::FromSeconds(10)));
  }

  PreparedMemoryUpdater* updater_ = nullptr;
  fml::ScopedTemporaryDirectory temporary_;
  std::filesystem::path assets_path_;
  fml::AutoResetWaitableEvent dart_entered_;
  std::atomic<int> dart_entry_count_{0};
  std::vector<std::string> path_loads_;
  std::vector<std::vector<uint64_t>> begin_at_path_load_;
};

TEST_F(ShorebirdFlutterWindowsEngineTest,
       PreparedMemoryRunsAndLaterEnginesCannotMixBase) {
  auto image = fml::FileMapping::CreateReadOnly(AotPath());
  ASSERT_TRUE(image && image->IsValid());
  const auto length = image->GetSize();
  ASSERT_GT(length, 0u);
  const auto first_lease = QueueMemory(
      std::vector<uint8_t>(image->GetMapping(), image->GetMapping() + length),
      kMemorySelection);
  image.reset();

  auto engine = BuildEngine();
  ASSERT_TRUE(engine->Run());
  EXPECT_EQ(updater_->last_release_version(), kFixtureReleaseVersion);
  EXPECT_EQ(updater_->last_yaml_config(), kPreparedPolicy);
  EXPECT_TRUE(first_lease.expired());
  ExpectDartEntered();
  EXPECT_EQ(engine->view(kImplicitViewId), nullptr);
  engine.reset();
  EXPECT_EQ(dart_entry_count_.load(), 1);

  // A recreated engine must reuse the same loaded selection after both the
  // original input lease and engine have gone. These bytes cannot load an ELF.
  const auto second_lease =
      QueueMemory(std::vector<uint8_t>(length, 0), kMemorySelection);
  engine = BuildEngine();
  ASSERT_TRUE(engine->Run());
  ASSERT_EQ(updater_->attempts.size(), 2u);
  EXPECT_NE(updater_->attempts[0], updater_->attempts[1]);
  EXPECT_FALSE(updater_->AllowsStartupWork(updater_->attempts[0]));
  EXPECT_TRUE(second_lease.expired());
  ExpectDartEntered();
  engine.reset();
  EXPECT_EQ(dart_entry_count_.load(), 2);

  // A returned loader refusal for an already running selection must not
  // replace it with the bundled image in another engine.
  QueueMemory({0, 1, 2}, kMemorySelection);
  engine = BuildEngine();
  EXPECT_FALSE(engine->Run());
  engine.reset();
  QueueBase();
  engine = BuildEngine();
  EXPECT_FALSE(engine->Run());
  EXPECT_EQ(dart_entry_count_.load(), 2);
  EXPECT_TRUE(path_loads_.empty());
  EXPECT_FALSE(updater_->committed_base);
  EXPECT_TRUE(updater_->aborted.empty());
  EXPECT_EQ(updater_->begun,
            (std::vector<uint64_t>{kMemorySelection, kMemorySelection,
                                   kMemorySelection}));
  EXPECT_EQ(updater_->prepare_count, 4);
  EXPECT_EQ(updater_->init_count(), 4);
}

#if SHOREBIRD_SECURITY_HARDENED
TEST_F(ShorebirdFlutterWindowsEngineTest, RefusedMemoryNeverLoadsBase) {
  const auto lease = QueueMemory({0, 1, 2}, kMemorySelection);
  QueueBase();
  auto engine = BuildEngine();
  EXPECT_FALSE(engine->Run());
  EXPECT_TRUE(lease.expired());
  EXPECT_TRUE(path_loads_.empty());
  EXPECT_FALSE(updater_->committed_base);
  EXPECT_EQ(updater_->begun, (std::vector<uint64_t>{kMemorySelection}));
  EXPECT_TRUE(updater_->aborted.empty());
  EXPECT_EQ(updater_->prepare_count, 1);
  EXPECT_FALSE(dart_entered_.IsSignaledForTest());
}
#else
TEST_F(ShorebirdFlutterWindowsEngineTest,
       RefusedMemoryBeginsBaseBeforeLoadingIt) {
  const auto lease = QueueMemory({0, 1, 2}, kMemorySelection);
  QueueBase();
  auto engine = BuildEngine();
  ASSERT_TRUE(engine->Run());
  ExpectDartEntered();
  EXPECT_TRUE(lease.expired());
  EXPECT_EQ(path_loads_, (std::vector<std::string>{AotPath()}));
  EXPECT_EQ(
      begin_at_path_load_,
      (std::vector<std::vector<uint64_t>>{{kMemorySelection, kBaseSelection}}));
  EXPECT_TRUE(updater_->committed_base);
  EXPECT_EQ(updater_->aborted, (std::vector<uint64_t>{kMemorySelection}));
  EXPECT_EQ(updater_->prepare_count, 2);
}
#endif

TEST_F(ShorebirdFlutterWindowsEngineTest,
       FailedPreparationNeverLoadsBundledOrLegacyCode) {
  auto engine = BuildEngine();
  EXPECT_FALSE(engine->Run());
#if SHOREBIRD_SECURITY_HARDENED
  // Hardened LoadPreparedBootSource retries once for an explicit BASE fallback
  // when preparation returns nullptr, and still refuses to load bundled or
  // legacy code when the fallback also fails.
  EXPECT_EQ(updater_->prepare_count, 2);
#else
  EXPECT_EQ(updater_->prepare_count, 1);
#endif
  EXPECT_TRUE(updater_->begun.empty());
  EXPECT_TRUE(updater_->aborted.empty());
  EXPECT_TRUE(path_loads_.empty());
  EXPECT_FALSE(updater_->committed_base);
  EXPECT_FALSE(dart_entered_.IsSignaledForTest());
}

TEST_F(ShorebirdFlutterWindowsEngineTest,
       CompiledV2WithoutScopeCannotLoadUnpreparedBase) {
  ASSERT_TRUE(
      WritePolicy("selection_protocol: 2\napp_id: windows-engine-test\n"));
  auto engine = BuildEngine();
  EXPECT_FALSE(engine->Run());
  EXPECT_TRUE(updater_->RequiresPreparedSelection());
  EXPECT_EQ(updater_->init_count(), 0);
  EXPECT_EQ(updater_->prepare_count, 0);
  EXPECT_TRUE(updater_->begun.empty());
  EXPECT_TRUE(path_loads_.empty());
  EXPECT_FALSE(updater_->committed_base);
  EXPECT_FALSE(dart_entered_.IsSignaledForTest());
}

TEST_F(ShorebirdFlutterWindowsEngineTest,
       MalformedPreparedPolicyNeverPreparesOrLoadsCode) {
  ASSERT_TRUE(WritePolicy(
      "app_id: windows-engine-test\nnative_patch_max_bytes: invalid\n"));
  auto engine = BuildEngine();
  EXPECT_FALSE(engine->Run());
  EXPECT_EQ(updater_->init_count(), 0);
  EXPECT_EQ(updater_->prepare_count, 0);
  EXPECT_TRUE(updater_->begun.empty());
  EXPECT_TRUE(path_loads_.empty());
  EXPECT_FALSE(updater_->committed_base);
  EXPECT_FALSE(dart_entered_.IsSignaledForTest());
}

TEST_F(ShorebirdFlutterWindowsEngineTest,
       FailedPreparedConfigurationNeverPreparesOrLoadsCode) {
  updater_->set_init_result(false);
  QueueBase();
  auto engine = BuildEngine();
  EXPECT_FALSE(engine->Run());
  EXPECT_EQ(updater_->init_count(), 1);
  EXPECT_EQ(updater_->last_release_version(), kFixtureReleaseVersion);
  EXPECT_EQ(updater_->prepare_count, 0);
  EXPECT_TRUE(updater_->begun.empty());
  EXPECT_TRUE(path_loads_.empty());
  EXPECT_FALSE(updater_->committed_base);
  EXPECT_FALSE(dart_entered_.IsSignaledForTest());
}

}  // namespace flutter::testing
