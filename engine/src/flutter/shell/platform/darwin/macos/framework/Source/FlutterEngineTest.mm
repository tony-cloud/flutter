// Copyright 2013 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#import "flutter/shell/platform/darwin/macos/framework/Headers/FlutterEngine.h"
#import "flutter/shell/platform/darwin/macos/framework/Source/FlutterEngine_Internal.h"

#include <dlfcn.h>
#include <objc/objc.h>

#include <algorithm>
#include <functional>
#include <thread>
#include <vector>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include "flutter/fml/synchronization/waitable_event.h"
#include "flutter/lib/ui/window/platform_message.h"
#include "flutter/runtime/shorebird/interpreter_patch.h"

#include "flutter/fml/file.h"
#include "flutter/fml/paths.h"
#include "flutter/runtime/dart_vm.h"
#include "flutter/shell/common/shorebird/shorebird.h"
#include "flutter/shell/platform/common/accessibility_bridge.h"
#import "flutter/shell/platform/darwin/common/InternalFlutterSwiftCommon/InternalFlutterSwiftCommon.h"
#import "flutter/shell/platform/darwin/common/framework/Headers/FlutterChannels.h"
#import "flutter/shell/platform/darwin/common/framework/Source/FlutterBinaryMessengerRelay.h"
#import "flutter/shell/platform/darwin/common/test_utils_swift/test_utils_swift.h"
#import "flutter/shell/platform/darwin/macos/InternalFlutterSwift/InternalFlutterSwift.h"
#import "flutter/shell/platform/darwin/macos/framework/Headers/FlutterAppDelegate.h"
#import "flutter/shell/platform/darwin/macos/framework/Headers/FlutterAppLifecycleDelegate.h"
#import "flutter/shell/platform/darwin/macos/framework/Headers/FlutterPluginMacOS.h"
#import "flutter/shell/platform/darwin/macos/framework/Source/FlutterCompositor.h"
#import "flutter/shell/platform/darwin/macos/framework/Source/FlutterDartProject_Internal.h"
#import "flutter/shell/platform/darwin/macos/framework/Source/FlutterEngineTestUtils.h"
#import "flutter/shell/platform/darwin/macos/framework/Source/FlutterViewControllerTestUtils.h"
#include "flutter/shell/platform/embedder/embedder.h"
#include "flutter/shell/platform/embedder/embedder_engine.h"
#include "flutter/shell/platform/embedder/shorebird_aot_data.h"
#include "flutter/shell/platform/embedder/test_utils/proc_table_replacement.h"
#include "flutter/testing/stream_capture.h"
#include "flutter/testing/test_dart_native_resolver.h"
#include "gtest/gtest.h"
#include "third_party/dart/runtime/include/dart_native_api.h"

// CREATE_FFI_LAMBDA and MOCK_ENGINE_PROC are leaky by design
// NOLINTBEGIN(clang-analyzer-core.StackAddressEscape)

@interface FlutterEngine (Test)
- (std::string)readShorebirdYamlAtPath:(const std::string&)path;
- (flutter::shorebird::StartupResult)
    configureShorebird:(std::string*)patchPath
                  args:(const flutter::ShorebirdConfigArgs&)args
                policy:(const flutter::InstalledShorebirdPolicy&)policy
                 paths:(const FlutterShorebirdPackagedPaths&)paths
    signedHostIdentity:(std::string*)signedHostIdentity;
- (void)loadAOTData:(NSString*)elfPath;
- (FlutterEngineResult)initializeShorebirdInterpreter:(const flutter::ShorebirdConfigArgs*)args
                                       rendererConfig:(const FlutterRendererConfig*)rendererConfig
                                          projectArgs:(const FlutterProjectArgs*)projectArgs;

/**
 * The FlutterCompositor object currently in use by the FlutterEngine.
 *
 * May be nil if the compositor has not been initialized yet.
 */
@property(nonatomic, readonly, nullable) flutter::FlutterCompositor* macOSCompositor;

@end

@interface ShorebirdCustomProject : FlutterDartProject
@property(nonatomic, copy) NSString* nativeHostPath;
@property(nonatomic, copy) NSString* dartBundlePath;
@end
@implementation ShorebirdCustomProject
- (NSString*)shorebirdDartExecutablePath {
  return self.nativeHostPath ?: @"/signed/Custom.framework/Versions/A/Custom";
}
- (NSString*)shorebirdDartBundlePath {
  return self.dartBundlePath;
}
@end

@interface ShorebirdRoutingEngine : FlutterEngine
@property(nonatomic, copy) NSString* profile;
@property(nonatomic, copy) NSString* sourceOverride;
@property(nonatomic) BOOL readPolicy;
@property(nonatomic) BOOL usedPrivateInitializer;
@property(nonatomic) BOOL usedNativeConfiguration;
@property(nonatomic) BOOL usesRealNativeConfiguration;
@property(nonatomic) BOOL usedElfLoader;
@property(nonatomic, copy) NSString* selectedHost;
@end
@implementation ShorebirdRoutingEngine
- (std::vector<std::string>)switches {
  return self.sourceOverride ? std::vector<std::string>{self.sourceOverride.UTF8String}
                             : [super switches];
}
- (std::string)readShorebirdYamlAtPath:(const std::string&)path {
  self.readPolicy = YES;
  return self.profile ? self.profile.UTF8String : [super readShorebirdYamlAtPath:path];
}
- (flutter::shorebird::StartupResult)
    configureShorebird:(std::string*)patchPath
                  args:(const flutter::ShorebirdConfigArgs&)args
                policy:(const flutter::InstalledShorebirdPolicy&)policy
                 paths:(const FlutterShorebirdPackagedPaths&)paths
    signedHostIdentity:(std::string*)signedHostIdentity {
  self.usedNativeConfiguration = YES;
  EXPECT_EQ(args.code_cache_path, args.app_storage_path);
  if (self.usesRealNativeConfiguration) {
    return [super configureShorebird:patchPath
                                args:args
                              policy:policy
                               paths:paths
                  signedHostIdentity:signedHostIdentity];
  }
  return flutter::shorebird::StartupResult::kUnconfigured;
}
- (void)loadAOTData:(NSString*)elfPath {
  self.usedElfLoader = YES;
}
- (FlutterEngineResult)initializeShorebirdInterpreter:(const flutter::ShorebirdConfigArgs*)args
                                       rendererConfig:(const FlutterRendererConfig*)rendererConfig
                                          projectArgs:(const FlutterProjectArgs*)projectArgs {
  self.usedPrivateInitializer = YES;
  self.selectedHost = @(args->release_app_library_path.c_str());
  EXPECT_EQ(projectArgs->aot_data, nullptr);
  EXPECT_EQ(projectArgs->vm_snapshot_data, nullptr);
  EXPECT_EQ(projectArgs->vm_snapshot_instructions, nullptr);
  EXPECT_EQ(projectArgs->isolate_snapshot_data, nullptr);
  EXPECT_EQ(projectArgs->isolate_snapshot_instructions, nullptr);
  EXPECT_EQ(args->code_cache_path, args->app_storage_path);
  // Stop before VM creation; this test exercises the real Cocoa routing path.
  return kInvalidArguments;
}
@end

@interface TestPlatformViewFactory : NSObject <FlutterPlatformViewFactory>
@end

@implementation TestPlatformViewFactory
- (nonnull NSView*)createWithViewIdentifier:(FlutterViewIdentifier)viewIdentifier
                                  arguments:(nullable id)args {
  return viewIdentifier == 42 ? [[NSView alloc] init] : nil;
}

@end

@interface PlainAppDelegate : NSObject <NSApplicationDelegate>
@end

@implementation PlainAppDelegate
- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication* _Nonnull)sender {
  // Always cancel, so that the test doesn't exit.
  return NSTerminateCancel;
}
@end

#pragma mark -

@interface FakeLifecycleProvider : NSObject <FlutterAppLifecycleProvider, NSApplicationDelegate>

@property(nonatomic, strong, readonly) NSPointerArray* registeredDelegates;

// True if the given delegate is currently registered.
- (BOOL)hasDelegate:(nonnull NSObject<FlutterAppLifecycleDelegate>*)delegate;
@end

@implementation FakeLifecycleProvider {
  /**
   * All currently registered delegates.
   *
   * This does not use NSPointerArray or any other weak-pointer
   * system, because a weak pointer will be nil'd out at the start of dealloc, which will break
   * queries. E.g., if a delegate is dealloc'd without being unregistered, a weak pointer array
   * would no longer contain that pointer even though removeApplicationLifecycleDelegate: was never
   * called, causing tests to pass incorrectly.
   */
  std::vector<void*> _delegates;
}

- (void)addApplicationLifecycleDelegate:(nonnull NSObject<FlutterAppLifecycleDelegate>*)delegate {
  _delegates.push_back((__bridge void*)delegate);
}

- (void)removeApplicationLifecycleDelegate:
    (nonnull NSObject<FlutterAppLifecycleDelegate>*)delegate {
  auto delegateIndex = std::find(_delegates.begin(), _delegates.end(), (__bridge void*)delegate);
  NSAssert(delegateIndex != _delegates.end(),
           @"Attempting to unregister a delegate that was not registered.");
  _delegates.erase(delegateIndex);
}

- (BOOL)hasDelegate:(nonnull NSObject<FlutterAppLifecycleDelegate>*)delegate {
  return std::find(_delegates.begin(), _delegates.end(), (__bridge void*)delegate) !=
         _delegates.end();
}

@end

#pragma mark -

@interface FakeAppDelegatePlugin : NSObject <FlutterPlugin>
@end

@implementation FakeAppDelegatePlugin
+ (void)registerWithRegistrar:(id<FlutterPluginRegistrar>)registrar {
}
@end

#pragma mark -

@interface MockableFlutterEngine : FlutterEngine
@end

@implementation MockableFlutterEngine
- (NSArray<NSScreen*>*)screens {
  id mockScreen = OCMClassMock([NSScreen class]);
  OCMStub([mockScreen backingScaleFactor]).andReturn(2.0);
  OCMStub([mockScreen deviceDescription]).andReturn(@{
    @"NSScreenNumber" : [NSNumber numberWithInt:10]
  });
  OCMStub([mockScreen frame]).andReturn(NSMakeRect(10, 20, 30, 40));
  return [NSArray arrayWithObject:mockScreen];
}
@end

#pragma mark -

namespace flutter::testing {

TEST_F(FlutterEngineTest, CanLaunch) {
  FlutterEngine* engine = GetFlutterEngine();
  EXPECT_TRUE([engine runWithEntrypoint:@"main"]);
  ASSERT_TRUE(engine.running);
}

TEST_F(FlutterEngineTest, InvalidStorageModeStopsBeforeShorebirdPolicy) {
  ShorebirdRoutingEngine* engine =
      [[ShorebirdRoutingEngine alloc] initWithName:@"invalid-storage-mode"
                                           project:GetFlutterEngine().project
                            allowHeadlessExecution:YES];
  id bundle = OCMPartialMock(NSBundle.mainBundle);
  OCMStub([bundle infoDictionary]).andReturn(@{@"ShorebirdMacOSStorageMode" : @"unsupported"});
  EXPECT_FALSE([engine runWithEntrypoint:@"main"]);
  [bundle stopMocking];
  EXPECT_FALSE(engine.readPolicy);
  EXPECT_FALSE(engine.usedNativeConfiguration);
  EXPECT_FALSE(engine.usedPrivateInitializer);
}

#if !SHOREBIRD_SECURITY_HARDENED
TEST_F(FlutterEngineTest, FullInterpreterNeverUsesNativeOrElfRoute) {
  for (NSString* profile in @[
         @"app_id: fixture\naot_patch_full_replacement: true\n",
         @"app_id: fixture\naot_patch_full_replacement: invalid\n",
         @"app_id: fixture\nselection_protocol: 2\naot_patch_full_replacement: true\n"
       ]) {
    flutter::shorebird::Updater::ResetLaunchStateForTesting();
    ShorebirdCustomProject* project =
        [[ShorebirdCustomProject alloc] initWithAssetsPath:@"/signed/custom/flutter_assets"
                                               ICUDataPath:@"/signed/icudtl.dat"];
    ShorebirdRoutingEngine* engine =
        [[ShorebirdRoutingEngine alloc] initWithName:@"full-interpreter-test"
                                             project:project
                              allowHeadlessExecution:YES];
    engine.profile = profile;
    bool usedPublicInitializer = false;
    bool createdAotData = false;
    engine.embedderAPI.Initialize =
        MOCK_ENGINE_PROC(Initialize, ([&usedPublicInitializer](auto, auto, auto, auto, auto) {
                           usedPublicInitializer = true;
                           return kInvalidArguments;
                         }));
    engine.embedderAPI.CreateAOTData =
        MOCK_ENGINE_PROC(CreateAOTData, ([&createdAotData](auto, auto) {
                           createdAotData = true;
                           return kInvalidArguments;
                         }));
    EXPECT_FALSE([engine runWithEntrypoint:@"main"]);
    EXPECT_TRUE(engine.usedPrivateInitializer);
    EXPECT_TRUE(
        [engine.selectedHost isEqualToString:@"/signed/Custom.framework/Versions/A/Custom"]);
    EXPECT_FALSE(engine.usedNativeConfiguration);
    EXPECT_FALSE(engine.usedElfLoader);
    EXPECT_FALSE(usedPublicInitializer);
    EXPECT_FALSE(createdAotData);
  }
  flutter::shorebird::Updater::ResetLaunchStateForTesting();
}

TEST_F(FlutterEngineTest, LegacyProfileKeepsPublicInitializerAndElfRoute) {
  flutter::shorebird::Updater::ResetLaunchStateForTesting();
  ShorebirdRoutingEngine* engine =
      [[ShorebirdRoutingEngine alloc] initWithName:@"native-test"
                                           project:GetFlutterEngine().project
                            allowHeadlessExecution:YES];
  engine.profile = @"app_id: fixture\naot_patch_full_replacement: false\n";
  bool usedPublicInitializer = false;
  engine.embedderAPI.RunsAOTCompiledDartCode =
      MOCK_ENGINE_PROC(RunsAOTCompiledDartCode, ([] { return true; }));
  engine.embedderAPI.Initialize =
      MOCK_ENGINE_PROC(Initialize, ([&usedPublicInitializer](auto, auto, auto, auto, auto) {
                         usedPublicInitializer = true;
                         return kInvalidArguments;
                       }));
  EXPECT_FALSE([engine runWithEntrypoint:@"main"]);
  EXPECT_TRUE(usedPublicInitializer);
  EXPECT_TRUE(engine.usedNativeConfiguration);
  EXPECT_TRUE(engine.usedElfLoader);
  EXPECT_FALSE(engine.usedPrivateInitializer);
  flutter::shorebird::Updater::ResetLaunchStateForTesting();
}

#endif

#if SHOREBIRD_SECURITY_HARDENED
namespace {
constexpr char kAcceptedMacTestPolicy[] =
    "app_id: fixture\nselection_protocol: 1\ndeployment_trust: development-fixture\n";

class RecordingNativeHostUpdater : public flutter::shorebird::MockUpdater {
 public:
  bool SupportsPreparedBootSources() const override { return true; }
  bool EnforcesInstalledPolicy() const override { return true; }
  flutter::shorebird::StartupResult AdmitInstalledYaml(const std::string& yaml) override {
    if (yaml == admitted_yaml && refuse_configuration) {
      return flutter::shorebird::StartupResult::kConfigurationRefused;
    }
    return yaml == admitted_yaml && !refused ? flutter::shorebird::StartupResult::kAdmitted
                                             : flutter::shorebird::StartupResult::kIntegrityRefused;
  }
  bool DynamicOperationAllowed() const override {
    if (observe_work_grant) {
      observe_work_grant();
    }
    return !refused;
  }
  std::unique_ptr<flutter::shorebird::PreparedBootSource> PrepareBootSource() override {
    ++preparations;
    using Kind = flutter::shorebird::PreparedBootSource::Kind;
    return std::make_unique<flutter::shorebird::PreparedBootSource>(
        patch.empty() ? Kind::kBase : Kind::kPath, 23, patch.empty() ? 0 : 7, 0, -1, patch);
  }
  bool DoBeginBootSource(uint64_t id) override { return id == 23; }
  bool CommitLoadSource(bool base, const std::string& identity, bool independent) override {
    if (refused || base != patch.empty() || independent || identity.empty()) {
      return false;
    }
    if (source.empty()) {
      source = identity;
    }
    if (source != identity) {
      return false;
    }
    ++commitments;
    return true;
  }
  int preparations = 0;
  int commitments = 0;
  bool refused = false;
  bool refuse_configuration = false;
  std::function<void()> observe_work_grant;
  std::string admitted_yaml = kAcceptedMacTestPolicy;
  std::string source;
  std::string patch;
};

class ScopedNativeHostUpdater {
 public:
  ScopedNativeHostUpdater() {
    flutter::shorebird::Updater::ResetLaunchStateForTesting();
    auto owned = std::make_unique<RecordingNativeHostUpdater>();
    updater = owned.get();
    flutter::shorebird::Updater::SetInstanceForTesting(std::move(owned));
  }
  ~ScopedNativeHostUpdater() {
    flutter::shorebird::Updater::ResetInstanceForTesting();
    flutter::shorebird::Updater::ResetLaunchStateForTesting();
  }
  RecordingNativeHostUpdater* updater;
};

class ScopedMacOSShorebirdBundle {
 public:
  explicit ScopedMacOSShorebirdBundle(const std::string& directory)
      : app_path(fml::paths::JoinPaths({directory, "Runner.app"})),
        framework_path(
            fml::paths::JoinPaths({app_path, "Contents", "Frameworks", "App.framework"})),
        executable_path(fml::paths::JoinPaths({framework_path, "App"})),
        assets_path(fml::paths::JoinPaths({framework_path, "Resources", "flutter_assets"})),
        yaml_path(fml::paths::JoinPaths({assets_path, "shorebird.yaml"})) {
    std::filesystem::create_directories(assets_path);
    std::ofstream yaml(yaml_path);
    yaml << kAcceptedMacTestPolicy;
    bundle_mock_ = OCMPartialMock(NSBundle.mainBundle);
    OCMStub([bundle_mock_ bundlePath]).andReturn(@(app_path.c_str()));
  }
  ~ScopedMacOSShorebirdBundle() { [bundle_mock_ stopMocking]; }

  ShorebirdCustomProject* Project(NSString* icuPath) const {
    ShorebirdCustomProject* project =
        [[ShorebirdCustomProject alloc] initWithAssetsPath:@(assets_path.c_str())
                                               ICUDataPath:icuPath];
    project.nativeHostPath = @(executable_path.c_str());
    project.dartBundlePath = @(framework_path.c_str());
    return project;
  }

  const std::string app_path;
  const std::string framework_path;
  const std::string executable_path;
  const std::string assets_path;
  const std::string yaml_path;

 private:
  id bundle_mock_;
};
}  // namespace

TEST_F(FlutterEngineTest, HardenedRefusalStopsCocoaBeforeAnyLoader) {
  ScopedNativeHostUpdater scope;
  for (NSString* yaml in
       @[ @"", @"selection_protocol: 2\n", @"aot_patch_full_replacement: false\n" ]) {
    ShorebirdRoutingEngine* engine =
        [[ShorebirdRoutingEngine alloc] initWithName:@"hardened-refusal"
                                             project:GetFlutterEngine().project
                              allowHeadlessExecution:YES];
    engine.profile = yaml;
    int initializers = 0;
    engine.embedderAPI.Initialize =
        MOCK_ENGINE_PROC(Initialize, ([&initializers](auto, auto, auto, auto, auto) {
                           ++initializers;
                           return kInvalidArguments;
                         }));
    engine.embedderAPI.RunsAOTCompiledDartCode =
        MOCK_ENGINE_PROC(RunsAOTCompiledDartCode, ([] { return true; }));
    EXPECT_FALSE([engine runWithEntrypoint:@"main"]);
    EXPECT_EQ(initializers, 0);
    EXPECT_FALSE(engine.usedNativeConfiguration);
    EXPECT_FALSE(engine.usedElfLoader);
    EXPECT_FALSE(engine.usedPrivateInitializer);
  }
  EXPECT_EQ(scope.updater->preparations, 0);
}

TEST_F(FlutterEngineTest, HardenedNativeRepeatRetainsActualLoadedSnapshot) {
  // Supply a test build's native App.framework executable. This must be a
  // Mach-O snapshot from gen_snapshot, as used by the macOS packaged loader.
  const char* fixture = std::getenv("SHOREBIRD_TEST_MACOS_APP_EXECUTABLE");
  if (!fixture || !flutter::DartVM::IsRunningPrecompiledCode()) {
    GTEST_SKIP() << "Requires an AOT test engine and a native App.framework executable";
  }
  ScopedNativeHostUpdater scope;
  fml::ScopedTemporaryDirectory directory;
  ASSERT_TRUE(directory.fd().is_valid());
  ScopedMacOSShorebirdBundle bundle(directory.path());
  const auto alternate = fml::paths::JoinPaths({directory.path(), "Alternate"});
  std::error_code error;
  ASSERT_TRUE(std::filesystem::copy_file(fixture, alternate, error)) << error.message();

  ShorebirdCustomProject* project = bundle.Project(GetFlutterEngine().project.ICUDataPath);
  int initializers = 0;
  const uint8_t* selected_address = nullptr;
  std::string mapped_identity;
  std::string changed_data_identity;
  std::string changed_instr_identity;
  flutter::shorebird::CheckedStartupAttempt selected_attempt;
  auto run = [&]() {
    ShorebirdRoutingEngine* engine = [[ShorebirdRoutingEngine alloc] initWithName:@"hardened-native"
                                                                          project:project
                                                           allowHeadlessExecution:YES];
    engine.usesRealNativeConfiguration = YES;
    engine.embedderAPI.Initialize =
        MOCK_ENGINE_PROC(Initialize, ([&](auto, auto, auto, auto, auto) {
                           ++initializers;
                           flutter::Settings settings;
                           flutter::ScopedShorebirdLaunch::Apply(settings);
                           if (settings.vm_snapshot_data && settings.vm_snapshot_instr) {
                             auto mapping = settings.vm_snapshot_data();
                             auto instructions = settings.vm_snapshot_instr();
                             const auto* address = mapping->GetMapping();
                             if (selected_address) {
                               EXPECT_EQ(address, selected_address);
                             }
                             selected_address = address;
                             selected_attempt = settings.shorebird_startup_attempt;
                             const auto* text = instructions->GetMapping();
                             const auto data_size = Dart_SnapshotDataSize(address);
                             const auto instr_size = Dart_SnapshotInstrSize(text);
                             if (data_size > 1 && instr_size > 1) {
                               const auto data_identity = flutter::shorebird::ImageSourceIdentity(
                                   'B', fml::NonOwnedMapping(address, data_size));
                               const auto instr_identity = flutter::shorebird::ImageSourceIdentity(
                                   'I', fml::NonOwnedMapping(text, instr_size));
                               mapped_identity = data_identity + instr_identity;
                               changed_data_identity =
                                   flutter::shorebird::ImageSourceIdentity(
                                       'B', fml::NonOwnedMapping(address, data_size - 1)) +
                                   instr_identity;
                               changed_instr_identity =
                                   data_identity +
                                   flutter::shorebird::ImageSourceIdentity(
                                       'I', fml::NonOwnedMapping(text, instr_size - 1));
                             }
                           }
                           // Inspect the loaded source without launching Dart.
                           return kInvalidArguments;
                         }));
    EXPECT_FALSE([engine runWithEntrypoint:@"main"]);
    EXPECT_FALSE(engine.usedElfLoader);
    EXPECT_FALSE(engine.usedPrivateInitializer);
  };
  std::ofstream(bundle.executable_path) << "invalid native snapshot fixture";
  run();
  EXPECT_EQ(initializers, 0);
  EXPECT_EQ(scope.updater->commitments, 0);
  EXPECT_EQ(scope.updater->launch_failure_count(), 0);

  ASSERT_TRUE(std::filesystem::copy_file(fixture, bundle.executable_path,
                                         std::filesystem::copy_options::overwrite_existing, error))
      << error.message();
  bool refused_after_staging = false;
  scope.updater->observe_work_grant = [&] {
    if (refused_after_staging) {
      return;
    }
    void* staged = dlopen(bundle.executable_path.c_str(), RTLD_LAZY | RTLD_NOLOAD);
    if (!staged) {
      return;
    }
    dlclose(staged);
    refused_after_staging = true;
    scope.updater->refuse_configuration = true;
    const flutter::InstalledShorebirdPolicy refused(kAcceptedMacTestPolicy);
    EXPECT_EQ(refused.result(), flutter::shorebird::StartupResult::kConfigurationRefused);
    scope.updater->refuse_configuration = false;
  };
  run();
  scope.updater->observe_work_grant = {};
  EXPECT_TRUE(refused_after_staging);
  EXPECT_EQ(initializers, 0);
  EXPECT_EQ(scope.updater->commitments, 0);
  EXPECT_EQ(scope.updater->launch_failure_count(), 0);

  run();
  ASSERT_NE(selected_address, nullptr);
  ASSERT_EQ(initializers, 1);
  ASSERT_EQ(scope.updater->preparations, 3);
  const auto image = fml::FileMapping::CreateReadOnly(bundle.executable_path);
  ASSERT_TRUE(image);
  const auto signed_identity = flutter::shorebird::ImageSourceIdentity('M', *image);
  ASSERT_EQ(mapped_identity.size(), 66u);
  EXPECT_EQ(scope.updater->source, mapped_identity + signed_identity);
  EXPECT_NE(scope.updater->source, changed_data_identity + signed_identity);
  EXPECT_NE(scope.updater->source, changed_instr_identity + signed_identity);
  scope.updater->set_next_boot_patch_path(alternate);

  run();
  EXPECT_EQ(initializers, 2);
  EXPECT_EQ(scope.updater->preparations, 4);
  EXPECT_EQ(scope.updater->validate_count(), 0);
  flutter::Settings different;
  different.shorebird_startup_attempt = selected_attempt;
  EXPECT_FALSE(flutter::shorebird::ConfigureSignedNativeHost(bundle.executable_path,
                                                             "Mchanged identity", different));
  EXPECT_FALSE(
      flutter::shorebird::ConfigureSignedNativeHost(alternate, signed_identity, different));
  EXPECT_EQ(scope.updater->commitments, 2);

  scope.updater->refused = true;
  run();
  EXPECT_EQ(initializers, 2);
  EXPECT_EQ(scope.updater->preparations, 4);
}

TEST_F(FlutterEngineTest, HardenedPatchRepeatUsesOwnedAotDataAfterRollback) {
  if (!flutter::DartVM::IsRunningPrecompiledCode()) {
    GTEST_SKIP() << "Requires an AOT test engine";
  }
  const auto fixture = fml::paths::JoinPaths(
      {GetFlutterEngine().project.assetsPath.UTF8String, "app_elf_snapshot.so"});
  ScopedNativeHostUpdater scope;
  fml::ScopedTemporaryDirectory directory;
  ASSERT_TRUE(directory.fd().is_valid());
  ScopedMacOSShorebirdBundle bundle(directory.path());
  // This boot selects the ELF patch. The packaged executable should never
  // reach dyld, even when a later candidate is refused.
  std::ofstream(bundle.executable_path) << "unused packaged executable";
  const auto patch = fml::paths::JoinPaths({directory.path(), "patch-a.elf"});
  const auto other = fml::paths::JoinPaths({directory.path(), "patch-b.elf"});
  std::error_code error;
  ASSERT_TRUE(std::filesystem::copy_file(fixture, patch, error)) << error.message();
  ASSERT_TRUE(std::filesystem::copy_file(fixture, other, error)) << error.message();
  scope.updater->patch = patch;
  ShorebirdCustomProject* project = bundle.Project(GetFlutterEngine().project.ICUDataPath);
  int initializers = 0;
  FlutterEngineAOTData original = nullptr;
  auto startEngine = [&] {
    ShorebirdRoutingEngine* engine = [[ShorebirdRoutingEngine alloc] initWithName:@"owned-patch"
                                                                          project:project
                                                           allowHeadlessExecution:YES];
    engine.usesRealNativeConfiguration = YES;
    engine.embedderAPI.Initialize =
        MOCK_ENGINE_PROC(Initialize, ([&](auto, auto, const FlutterProjectArgs* args, auto, auto) {
                           ++initializers;
                           EXPECT_NE(args->aot_data, nullptr);
                           if (original) {
                             EXPECT_EQ(args->aot_data, original);
                           } else {
                             original = args->aot_data;
                           }
                           return kInvalidArguments;
                         }));
    EXPECT_FALSE([engine runWithEntrypoint:@"main"]);
    EXPECT_FALSE(engine.usedElfLoader);
    EXPECT_FALSE(engine.usedPrivateInitializer);
  };
  startEngine();
  ASSERT_NE(original, nullptr);
  ASSERT_EQ(scope.updater->commitments, 1);
  ASSERT_TRUE(std::filesystem::remove(patch, error)) << error.message();
  scope.updater->set_next_boot_patch_path(other);

  startEngine();
  EXPECT_EQ(initializers, 2);
  EXPECT_EQ(scope.updater->commitments, 2);
  EXPECT_EQ(scope.updater->validate_count(), 0);

  scope.updater->patch = other;
  startEngine();
  EXPECT_EQ(initializers, 2);
  EXPECT_EQ(scope.updater->commitments, 2);
}

TEST_F(FlutterEngineTest, HardenedPackagedPathsRejectExternalFrameworkAndYaml) {
  fml::ScopedTemporaryDirectory directory;
  ASSERT_TRUE(directory.fd().is_valid());
  ScopedMacOSShorebirdBundle bundle(directory.path());
  std::ofstream(bundle.executable_path) << "packaged executable";
  ShorebirdCustomProject* project = bundle.Project(GetFlutterEngine().project.ICUDataPath);
  auto paths = [&] {
    return FLTResolveShorebirdPackagedPaths(
        @(bundle.app_path.c_str()), project.shorebirdDartBundlePath,
        project.shorebirdDartExecutablePath, project.assetsPath);
  };
  ASSERT_FALSE(paths().yaml.empty());
  ASSERT_FALSE(paths().executable.empty());

  ScopedNativeHostUpdater scope;
  ShorebirdRoutingEngine* engine = [[ShorebirdRoutingEngine alloc] initWithName:@"foreign-host"
                                                                        project:project
                                                         allowHeadlessExecution:YES];
  for (NSString* option in @[
         @"--aot-shared-library-name=/tmp/alternate",
         @"--snapshot-asset-path=/tmp",
         @"--flutter-assets-dir=/tmp",
       ]) {
    engine.sourceOverride = option;
    EXPECT_FALSE([engine runWithEntrypoint:@"main"]);
    EXPECT_FALSE(engine.usedNativeConfiguration);
    EXPECT_FALSE(engine.usedPrivateInitializer);
  }
  engine.sourceOverride = nil;

  // A sibling whose name shares the app's prefix is still outside the bundle.
  const auto outside =
      fml::paths::JoinPaths({directory.path(), "Runner.app-side", "App.framework"});
  std::filesystem::create_directories(outside);
  const auto executable = fml::paths::JoinPaths({outside, "App"});
  const auto yaml = fml::paths::JoinPaths({outside, "shorebird.yaml"});
  std::ofstream(executable) << "external executable";
  std::ofstream(yaml) << "app_id: fixture\nselection_protocol: 1\n";
  project.dartBundlePath = @(outside.c_str());
  EXPECT_TRUE(paths().yaml.empty());
  EXPECT_TRUE(paths().executable.empty());
  project.dartBundlePath = @(bundle.framework_path.c_str());

  std::error_code error;
  ASSERT_TRUE(std::filesystem::remove(bundle.executable_path, error)) << error.message();
  std::filesystem::create_symlink(executable, bundle.executable_path, error);
  ASSERT_FALSE(error) << error.message();
  EXPECT_TRUE(paths().executable.empty());
  ASSERT_TRUE(std::filesystem::remove(bundle.yaml_path, error)) << error.message();
  std::filesystem::create_symlink(yaml, bundle.yaml_path, error);
  ASSERT_FALSE(error) << error.message();
  EXPECT_TRUE(paths().yaml.empty());

  EXPECT_FALSE([engine runWithEntrypoint:@"main"]);
  EXPECT_FALSE(engine.usedNativeConfiguration);
  EXPECT_FALSE(engine.usedPrivateInitializer);
  EXPECT_EQ(scope.updater->preparations, 0);
}

TEST_F(FlutterEngineTest, HardenedDirectInterpreterRefusesForeignHost) {
  if (!flutter::DartVM::IsRunningPrecompiledCode()) {
    GTEST_SKIP() << "Requires an AOT test engine";
  }
  ScopedNativeHostUpdater scope;
  fml::ScopedTemporaryDirectory directory;
  ASSERT_TRUE(directory.fd().is_valid());
  const auto host = fml::paths::JoinPaths({directory.path(), "App"});
  std::ofstream(host) << "an external host must never reach the loader";
  scope.updater->admitted_yaml += "aot_patch_full_replacement: true\n";
  std::ofstream(fml::paths::JoinPaths({directory.path(), "shorebird.yaml"}))
      << scope.updater->admitted_yaml;
  flutter::ShorebirdConfigArgs args(directory.path(), directory.path(), host,
                                    scope.updater->admitted_yaml, {"1.0", "1"});
  flutter::Settings settings;
  settings.assets_path = directory.path();
  EXPECT_FALSE(flutter::shorebird::ConfigureSignedInterpreterHost(args, settings));
  EXPECT_FALSE(settings.vm_snapshot_data);
  EXPECT_EQ(scope.updater->init_count(), 0);
  EXPECT_EQ(scope.updater->preparations, 0);
}

TEST_F(FlutterEngineTest, HardenedMacOSHostVerifiesOwnedSealedResources) {
  const char* fixture = std::getenv("SHOREBIRD_TEST_MACOS_SIGNED_FRAMEWORK");
  if (!fixture) {
    GTEST_SKIP() << "Requires a signed App.framework with sealed YAML and native scope fixtures";
  }
  NSBundle* framework = [NSBundle bundleWithPath:@(fixture)];
  ASSERT_NE(framework, nil);
  const auto app = std::filesystem::path(fixture).parent_path().parent_path().parent_path();
  NSString* assets = [framework pathForResource:@"flutter_assets" ofType:nil];
  const auto paths = FLTResolveShorebirdPackagedPaths(@(app.c_str()), framework.bundlePath,
                                                      framework.executablePath, assets);
  ASSERT_FALSE(paths.yaml.empty());
  const auto scopePath = fml::paths::JoinPaths(
      {paths.assets, flutter::ReleaseScopeAssetName("macos", flutter::ShorebirdHostArch())});
  const auto scopeBytes = flutter::ReadInstalledShorebirdYaml(scopePath);
  ASSERT_FALSE(scopeBytes.empty());

  using flutter::shorebird::HostReadiness;
  ScopedNativeHostUpdater fixtureUpdater;
  fixtureUpdater.updater->admitted_yaml = flutter::ReadInstalledShorebirdYaml(paths.yaml);
  const flutter::InstalledShorebirdPolicy installed(fixtureUpdater.updater->admitted_yaml);
  std::string identity;
  EXPECT_EQ(
      flutter::shorebird::VerifyMacOSShorebirdPackagedHost(paths, installed, scopeBytes, identity),
      HostReadiness::kReady);
  EXPECT_FALSE(identity.empty());
  EXPECT_EQ(flutter::shorebird::VerifyMacOSShorebirdPackagedHost(paths, installed,
                                                                 scopeBytes + "\n", identity),
            HostReadiness::kConfigurationRefused);

  fixtureUpdater.updater->admitted_yaml += "\n";
  const flutter::InstalledShorebirdPolicy changedPolicy(fixtureUpdater.updater->admitted_yaml);
  EXPECT_EQ(flutter::shorebird::VerifyMacOSShorebirdPackagedHost(paths, changedPolicy, scopeBytes,
                                                                 identity),
            HostReadiness::kIdentityMismatch);
  auto alternate = paths;
  alternate.executable = paths.yaml;
  EXPECT_EQ(flutter::shorebird::VerifyMacOSShorebirdPackagedHost(alternate, installed, scopeBytes,
                                                                 identity),
            HostReadiness::kIdentityMismatch);
}

#endif

TEST(FlutterDartProjectShorebirdTest, ActualLoadedCustomBundleProvidesHostPath) {
  flutter::shorebird::ResetInterpreterKeyProviderForTesting();
  id bundle = OCMClassMock([NSBundle class]);
  OCMStub([bundle isLoaded]).andReturn(YES);
  OCMStub([bundle executablePath]).andReturn(@"/signed/Custom.framework/Versions/A/Custom");
  FlutterDartProject* project = [[FlutterDartProject alloc] initWithPrecompiledDartBundle:bundle];
  EXPECT_TRUE([project.shorebirdDartExecutablePath
      isEqualToString:@"/signed/Custom.framework/Versions/A/Custom"]);
  EXPECT_FALSE([FlutterDartProject setShorebirdAotPatchKeyProvider:^NSData*(NSString* keyId) {
    return nil;
  }]);
  [bundle stopMocking];
  flutter::shorebird::ResetInterpreterKeyProviderForTesting();
}

TEST(FlutterDartProjectShorebirdTest, ProviderIsRetainedAndCustomAssetsSealRegistration) {
  flutter::shorebird::ResetInterpreterKeyProviderForTesting();
  __weak NSObject* capturedObject;
  @autoreleasepool {
    NSObject* token = [[NSObject alloc] init];
    capturedObject = token;
    EXPECT_TRUE([FlutterDartProject setShorebirdAotPatchKeyProvider:^NSData*(NSString* keyId) {
      [token description];
      return [NSMutableData dataWithLength:32];
    }]);
  }
  EXPECT_NE(capturedObject, nil);
  EXPECT_FALSE([FlutterDartProject setShorebirdAotPatchKeyProvider:^NSData*(NSString* keyId) {
    return nil;
  }]);
  flutter::shorebird::ResetInterpreterKeyProviderForTesting();
  EXPECT_EQ(capturedObject, nil);
  FlutterDartProject* project = [[FlutterDartProject alloc] initWithAssetsPath:@"/custom/assets"
                                                                   ICUDataPath:@"/custom/icu"];
  EXPECT_EQ(project.shorebirdDartExecutablePath, nil);
  EXPECT_FALSE([FlutterDartProject setShorebirdAotPatchKeyProvider:^NSData*(NSString* keyId) {
    return nil;
  }]);
  flutter::shorebird::ResetInterpreterKeyProviderForTesting();
}

TEST(FlutterDartProjectShorebirdTest, V2ProviderRetainsContextBlockAndSealsAtStartup) {
  flutter::shorebird::ResetInterpreterKeyProviderForTesting();
  __weak NSObject* capturedObject;
  @autoreleasepool {
    NSObject* token = [[NSObject alloc] init];
    capturedObject = token;
    EXPECT_TRUE([FlutterDartProject
        setShorebirdAotPatchKeyProviderV2:^NSData*(NSString* keyId, NSData* selection) {
          [token description];
          return selection.length ? [NSMutableData dataWithLength:32] : nil;
        }]);
  }
  EXPECT_NE(capturedObject, nil);
  EXPECT_FALSE([FlutterDartProject
      setShorebirdAotPatchKeyProviderV2:^NSData*(NSString* keyId, NSData* selection) {
        return nil;
      }]);
  flutter::shorebird::ResetInterpreterKeyProviderForTesting();
  EXPECT_EQ(capturedObject, nil);
  __unused FlutterDartProject* project =
      [[FlutterDartProject alloc] initWithAssetsPath:@"/custom/assets" ICUDataPath:@"/custom/icu"];
  EXPECT_FALSE([FlutterDartProject
      setShorebirdAotPatchKeyProviderV2:^NSData*(NSString* keyId, NSData* selection) {
        return nil;
      }]);
  flutter::shorebird::ResetInterpreterKeyProviderForTesting();
}

TEST_F(FlutterEngineTest, HasNonNullExecutableName) {
  FlutterEngine* engine = GetFlutterEngine();
  std::string executable_name = [[engine executableName] UTF8String];
  ASSERT_FALSE(executable_name.empty());

  // Block until notified by the Dart test of the value of Platform.executable.
  BOOL signaled = NO;
  AddFfiNativeCallback("NotifyStringValue", CREATE_FFI_LAMBDA([&](Dart_Handle value) {
                         const auto dart_string =
                             tonic::DartConverter<std::string>::FromDart(value);
                         EXPECT_EQ(executable_name, dart_string);
                         signaled = YES;
                       }));

  // Launch the test entrypoint.
  EXPECT_TRUE([engine runWithEntrypoint:@"executableNameNotNull"]);

  while (!signaled) {
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 1, YES);
  }
}

#ifndef FLUTTER_RELEASE
TEST_F(FlutterEngineTest, Switches) {
  setenv("FLUTTER_ENGINE_SWITCHES", "2", 1);
  setenv("FLUTTER_ENGINE_SWITCH_1", "abc", 1);
  setenv("FLUTTER_ENGINE_SWITCH_2", "foo=\"bar, baz\"", 1);

  FlutterEngine* engine = GetFlutterEngine();
  std::vector<std::string> switches = engine.switches;
  ASSERT_EQ(switches.size(), 2UL);
  EXPECT_EQ(switches[0], "--abc");
  EXPECT_EQ(switches[1], "--foo=\"bar, baz\"");

  unsetenv("FLUTTER_ENGINE_SWITCHES");
  unsetenv("FLUTTER_ENGINE_SWITCH_1");
  unsetenv("FLUTTER_ENGINE_SWITCH_2");
}
#endif  // !FLUTTER_RELEASE

TEST_F(FlutterEngineTest, EnableSDFsAlwaysReturnsYes) {
  NSString* fixtures = @(flutter::testing::GetFixturesPath());
  FlutterDartProject* project = [[FlutterDartProject alloc]
      initWithAssetsPath:fixtures
             ICUDataPath:[fixtures stringByAppendingString:@"/icudtl.dat"]];
  EXPECT_TRUE([project enableSDFs]);
}

TEST_F(FlutterEngineTest, MessengerSend) {
  FlutterEngine* engine = GetFlutterEngine();
  EXPECT_TRUE([engine runWithEntrypoint:@"main"]);

  NSData* test_message = [@"a message" dataUsingEncoding:NSUTF8StringEncoding];
  bool called = false;

  engine.embedderAPI.SendPlatformMessage = MOCK_ENGINE_PROC(
      SendPlatformMessage, ([&called, test_message](auto engine, auto message) {
        called = true;
        EXPECT_STREQ(message->channel, "test");
        EXPECT_EQ(memcmp(message->message, test_message.bytes, message->message_size), 0);
        return kSuccess;
      }));

  [engine.binaryMessenger sendOnChannel:@"test" message:test_message];
  EXPECT_TRUE(called);
}

TEST_F(FlutterEngineTest, CanLogToStdout) {
  // Block until completion of print statement.
  BOOL signaled = NO;
  AddFfiNativeCallback("SignalNativeTest", CREATE_FFI_LAMBDA([&]() { signaled = YES; }));

  // Replace stdout stream buffer with our own.
  FlutterStringOutputWriter* writer = [[FlutterStringOutputWriter alloc] init];
  writer.expectedOutput = @"Hello logging";
  FlutterLogger.outputWriter = writer;

  // Launch the test entrypoint.
  FlutterEngine* engine = GetFlutterEngine();
  EXPECT_TRUE([engine runWithEntrypoint:@"canLogToStdout"]);
  ASSERT_TRUE(engine.running);

  while (!signaled) {
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 1, YES);
  }

  // Verify hello world was written to stdout.
  EXPECT_TRUE(writer.gotExpectedOutput);
}

TEST_F(FlutterEngineTest, DISABLED_BackgroundIsBlack) {
  FlutterEngine* engine = GetFlutterEngine();

  // Latch to ensure the entire layer tree has been generated and presented.
  BOOL signaled = NO;
  AddFfiNativeCallback("SignalNativeTest", CREATE_FFI_LAMBDA([&]() {
                         CALayer* rootLayer = engine.viewController.flutterView.layer;
                         EXPECT_TRUE(rootLayer.backgroundColor != nil);
                         if (rootLayer.backgroundColor != nil) {
                           NSColor* actualBackgroundColor =
                               [NSColor colorWithCGColor:rootLayer.backgroundColor];
                           EXPECT_EQ(actualBackgroundColor, [NSColor blackColor]);
                         }
                         signaled = YES;
                       }));

  // Launch the test entrypoint.
  EXPECT_TRUE([engine runWithEntrypoint:@"backgroundTest"]);
  ASSERT_TRUE(engine.running);

  FlutterViewController* viewController = [[FlutterViewController alloc] initWithEngine:engine
                                                                                nibName:nil
                                                                                 bundle:nil];
  [viewController loadView];
  viewController.flutterView.frame = CGRectMake(0, 0, 800, 600);

  while (!signaled) {
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 1, YES);
  }
}

TEST_F(FlutterEngineTest, DISABLED_CanOverrideBackgroundColor) {
  FlutterEngine* engine = GetFlutterEngine();

  // Latch to ensure the entire layer tree has been generated and presented.
  BOOL signaled = NO;
  AddFfiNativeCallback("SignalNativeTest", CREATE_FFI_LAMBDA([&]() {
                         CALayer* rootLayer = engine.viewController.flutterView.layer;
                         EXPECT_TRUE(rootLayer.backgroundColor != nil);
                         if (rootLayer.backgroundColor != nil) {
                           NSColor* actualBackgroundColor =
                               [NSColor colorWithCGColor:rootLayer.backgroundColor];
                           EXPECT_EQ(actualBackgroundColor, [NSColor whiteColor]);
                         }
                         signaled = YES;
                       }));

  // Launch the test entrypoint.
  EXPECT_TRUE([engine runWithEntrypoint:@"backgroundTest"]);
  ASSERT_TRUE(engine.running);

  FlutterViewController* viewController = [[FlutterViewController alloc] initWithEngine:engine
                                                                                nibName:nil
                                                                                 bundle:nil];
  [viewController loadView];
  viewController.flutterView.frame = CGRectMake(0, 0, 800, 600);
  viewController.flutterView.backgroundColor = [NSColor whiteColor];

  while (!signaled) {
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 1, YES);
  }
}

TEST_F(FlutterEngineTest, CanToggleAccessibility) {
  FlutterEngine* engine = GetFlutterEngine();
  // Capture the update callbacks before the embedder API initializes.
  auto original_init = engine.embedderAPI.Initialize;
  std::function<void(const FlutterSemanticsUpdate2*, void*)> update_semantics_callback;
  engine.embedderAPI.Initialize = MOCK_ENGINE_PROC(
      Initialize, ([&update_semantics_callback, &original_init](
                       size_t version, const FlutterRendererConfig* config,
                       const FlutterProjectArgs* args, void* user_data, auto engine_out) {
        update_semantics_callback = args->update_semantics_callback2;
        return original_init(version, config, args, user_data, engine_out);
      }));
  EXPECT_TRUE([engine runWithEntrypoint:@"main"]);
  // Set up view controller.
  FlutterViewController* viewController = [[FlutterViewController alloc] initWithEngine:engine
                                                                                nibName:nil
                                                                                 bundle:nil];
  [viewController loadView];
  // Enable the semantics.
  bool enabled_called = false;
  engine.embedderAPI.UpdateSemanticsEnabled =
      MOCK_ENGINE_PROC(UpdateSemanticsEnabled, ([&enabled_called](auto engine, bool enabled) {
                         enabled_called = enabled;
                         return kSuccess;
                       }));
  engine.semanticsEnabled = YES;
  EXPECT_TRUE(enabled_called);
  // Send flutter semantics updates.
  FlutterSemanticsNode2 root;
  FlutterSemanticsFlags flags = FlutterSemanticsFlags{0};
  FlutterSemanticsFlags child_flags = FlutterSemanticsFlags{0};
  root.id = 0;
  root.flags2 = &flags;
  // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
  root.actions = static_cast<FlutterSemanticsAction>(0);
  root.text_selection_base = -1;
  root.text_selection_extent = -1;
  root.label = "root";
  root.hint = "";
  root.value = "";
  root.increased_value = "";
  root.decreased_value = "";
  root.tooltip = "";
  root.child_count = 1;
  int32_t children[] = {1};
  root.children_in_traversal_order = children;
  root.custom_accessibility_actions_count = 0;
  root.identifier = "";

  FlutterSemanticsNode2 child1;
  child1.id = 1;
  child1.flags2 = &child_flags;
  // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
  child1.actions = static_cast<FlutterSemanticsAction>(0);
  child1.text_selection_base = -1;
  child1.text_selection_extent = -1;
  child1.label = "child 1";
  child1.hint = "";
  child1.value = "";
  child1.increased_value = "";
  child1.decreased_value = "";
  child1.tooltip = "";
  child1.child_count = 0;
  child1.custom_accessibility_actions_count = 0;
  child1.identifier = "";

  FlutterSemanticsUpdate2 update;
  update.node_count = 2;
  FlutterSemanticsNode2* nodes[] = {&root, &child1};
  update.nodes = nodes;
  update.custom_action_count = 0;
  update_semantics_callback(&update, (__bridge void*)engine);

  // Verify the accessibility tree is attached to the flutter view.
  EXPECT_EQ([engine.viewController.flutterView.accessibilityChildren count], 1u);
  NSAccessibilityElement* native_root = engine.viewController.flutterView.accessibilityChildren[0];
  EXPECT_TRUE([native_root.accessibilityLabel isEqualToString:@"root"]);
  EXPECT_EQ(native_root.accessibilityRole, NSAccessibilityGroupRole);
  EXPECT_EQ([native_root.accessibilityChildren count], 1u);
  NSAccessibilityElement* native_child1 = native_root.accessibilityChildren[0];
  EXPECT_TRUE([native_child1.accessibilityValue isEqualToString:@"child 1"]);
  EXPECT_EQ(native_child1.accessibilityRole, NSAccessibilityStaticTextRole);
  EXPECT_EQ([native_child1.accessibilityChildren count], 0u);
  // Disable the semantics.
  bool semanticsEnabled = true;
  engine.embedderAPI.UpdateSemanticsEnabled =
      MOCK_ENGINE_PROC(UpdateSemanticsEnabled, ([&semanticsEnabled](auto engine, bool enabled) {
                         semanticsEnabled = enabled;
                         return kSuccess;
                       }));
  engine.semanticsEnabled = NO;
  EXPECT_FALSE(semanticsEnabled);
  // Verify the accessibility tree is removed from the view.
  EXPECT_EQ([engine.viewController.flutterView.accessibilityChildren count], 0u);

  [engine setViewController:nil];
}

TEST_F(FlutterEngineTest, CanToggleAccessibilityWhenHeadless) {
  FlutterEngine* engine = GetFlutterEngine();
  // Capture the update callbacks before the embedder API initializes.
  auto original_init = engine.embedderAPI.Initialize;
  std::function<void(const FlutterSemanticsUpdate2*, void*)> update_semantics_callback;
  engine.embedderAPI.Initialize = MOCK_ENGINE_PROC(
      Initialize, ([&update_semantics_callback, &original_init](
                       size_t version, const FlutterRendererConfig* config,
                       const FlutterProjectArgs* args, void* user_data, auto engine_out) {
        update_semantics_callback = args->update_semantics_callback2;
        return original_init(version, config, args, user_data, engine_out);
      }));
  EXPECT_TRUE([engine runWithEntrypoint:@"main"]);

  // Enable the semantics without attaching a view controller.
  bool enabled_called = false;
  engine.embedderAPI.UpdateSemanticsEnabled =
      MOCK_ENGINE_PROC(UpdateSemanticsEnabled, ([&enabled_called](auto engine, bool enabled) {
                         enabled_called = enabled;
                         return kSuccess;
                       }));
  engine.semanticsEnabled = YES;
  EXPECT_TRUE(enabled_called);
  // Send flutter semantics updates.
  FlutterSemanticsNode2 root;
  FlutterSemanticsFlags flags = FlutterSemanticsFlags{0};
  FlutterSemanticsFlags child_flags = FlutterSemanticsFlags{0};
  root.id = 0;
  root.flags2 = &flags;
  // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
  root.actions = static_cast<FlutterSemanticsAction>(0);
  root.text_selection_base = -1;
  root.text_selection_extent = -1;
  root.label = "root";
  root.hint = "";
  root.value = "";
  root.increased_value = "";
  root.decreased_value = "";
  root.tooltip = "";
  root.child_count = 1;
  int32_t children[] = {1};
  root.children_in_traversal_order = children;
  root.custom_accessibility_actions_count = 0;

  FlutterSemanticsNode2 child1;
  child1.id = 1;
  child1.flags2 = &child_flags;
  // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
  child1.actions = static_cast<FlutterSemanticsAction>(0);
  child1.text_selection_base = -1;
  child1.text_selection_extent = -1;
  child1.label = "child 1";
  child1.hint = "";
  child1.value = "";
  child1.increased_value = "";
  child1.decreased_value = "";
  child1.tooltip = "";
  child1.child_count = 0;
  child1.custom_accessibility_actions_count = 0;

  FlutterSemanticsUpdate2 update;
  update.node_count = 2;
  FlutterSemanticsNode2* nodes[] = {&root, &child1};
  update.nodes = nodes;
  update.custom_action_count = 0;
  // This call updates semantics for the implicit view, which does not exist,
  // and therefore this call is invalid. But the engine should not crash.
  update_semantics_callback(&update, (__bridge void*)engine);

  // No crashes.
  EXPECT_EQ(engine.viewController, nil);

  // Disable the semantics.
  bool semanticsEnabled = true;
  engine.embedderAPI.UpdateSemanticsEnabled =
      MOCK_ENGINE_PROC(UpdateSemanticsEnabled, ([&semanticsEnabled](auto engine, bool enabled) {
                         semanticsEnabled = enabled;
                         return kSuccess;
                       }));
  engine.semanticsEnabled = NO;
  EXPECT_FALSE(semanticsEnabled);
  // Still no crashes
  EXPECT_EQ(engine.viewController, nil);
}

TEST_F(FlutterEngineTest, ProducesAccessibilityTreeWhenAddingViews) {
  FlutterEngine* engine = GetFlutterEngine();
  EXPECT_TRUE([engine runWithEntrypoint:@"main"]);

  // Enable the semantics without attaching a view controller.
  bool enabled_called = false;
  engine.embedderAPI.UpdateSemanticsEnabled =
      MOCK_ENGINE_PROC(UpdateSemanticsEnabled, ([&enabled_called](auto engine, bool enabled) {
                         enabled_called = enabled;
                         return kSuccess;
                       }));
  engine.semanticsEnabled = YES;
  EXPECT_TRUE(enabled_called);

  EXPECT_EQ(engine.viewController, nil);

  // Assign the view controller after enabling semantics
  FlutterViewController* viewController = [[FlutterViewController alloc] initWithEngine:engine
                                                                                nibName:nil
                                                                                 bundle:nil];
  engine.viewController = viewController;

  EXPECT_NE(viewController.accessibilityBridge.lock(), nullptr);
}

TEST_F(FlutterEngineTest, NativeCallbacks) {
  BOOL latch_called = NO;
  AddFfiNativeCallback("SignalNativeTest", CREATE_FFI_LAMBDA([&]() { latch_called = YES; }));

  FlutterEngine* engine = GetFlutterEngine();
  EXPECT_TRUE([engine runWithEntrypoint:@"nativeCallback"]);
  ASSERT_TRUE(engine.running);

  while (!latch_called) {
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 1, YES);
  }
  ASSERT_TRUE(latch_called);
}

TEST_F(FlutterEngineTest, Compositor) {
  NSString* fixtures = @(flutter::testing::GetFixturesPath());
  FlutterDartProject* project = [[FlutterDartProject alloc]
      initWithAssetsPath:fixtures
             ICUDataPath:[fixtures stringByAppendingString:@"/icudtl.dat"]];
  FlutterEngine* engine = [[FlutterEngine alloc] initWithName:@"test" project:project];

  FlutterViewController* viewController = [[FlutterViewController alloc] initWithEngine:engine
                                                                                nibName:nil
                                                                                 bundle:nil];
  [viewController loadView];
  [viewController viewDidLoad];
  viewController.flutterView.frame = CGRectMake(0, 0, 800, 600);

  EXPECT_TRUE([engine runWithEntrypoint:@"canCompositePlatformViews"]);

  [engine.platformViewController registerViewFactory:[[TestPlatformViewFactory alloc] init]
                                              withId:@"factory_id"];
  [engine.platformViewController
      handleMethodCall:[FlutterMethodCall methodCallWithMethodName:@"create"
                                                         arguments:@{
                                                           @"id" : @(42),
                                                           @"viewType" : @"factory_id",
                                                         }]
                result:^(id result){
                }];

  // Wait up to 1 second for Flutter to emit a frame.
  CFAbsoluteTime start = CFAbsoluteTimeGetCurrent();
  CALayer* rootLayer = viewController.flutterView.layer;
  while (rootLayer.sublayers.count == 0) {
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 1, YES);
    if (CFAbsoluteTimeGetCurrent() - start > 1) {
      break;
    }
  }

  // There are two layers with Flutter contents and one view
  EXPECT_EQ(rootLayer.sublayers.count, 2u);
  EXPECT_EQ(viewController.flutterView.subviews.count, 1u);

  // TODO(gw280): add support for screenshot tests in this test harness

  [engine shutDownEngine];
}

TEST_F(FlutterEngineTest, CompositorIgnoresUnknownView) {
  FlutterEngine* engine = GetFlutterEngine();
  auto original_init = engine.embedderAPI.Initialize;
  ::FlutterCompositor compositor;
  engine.embedderAPI.Initialize = MOCK_ENGINE_PROC(
      Initialize, ([&compositor, &original_init](
                       size_t version, const FlutterRendererConfig* config,
                       const FlutterProjectArgs* args, void* user_data, auto engine_out) {
        compositor = *args->compositor;
        return original_init(version, config, args, user_data, engine_out);
      }));

  FlutterViewController* viewController = [[FlutterViewController alloc] initWithEngine:engine
                                                                                nibName:nil
                                                                                 bundle:nil];
  [viewController loadView];

  EXPECT_TRUE([engine runWithEntrypoint:@"empty"]);

  FlutterBackingStoreConfig config = {
      .struct_size = sizeof(FlutterBackingStoreConfig),
      .size = FlutterSize{10, 10},
  };
  FlutterBackingStore backing_store = {};
  EXPECT_NE(compositor.create_backing_store_callback, nullptr);
  EXPECT_TRUE(
      compositor.create_backing_store_callback(&config, &backing_store, compositor.user_data));

  FlutterLayer layer{
      .type = kFlutterLayerContentTypeBackingStore,
      .backing_store = &backing_store,
  };
  std::vector<FlutterLayer*> layers = {&layer};

  FlutterPresentViewInfo info = {
      .struct_size = sizeof(FlutterPresentViewInfo),
      .view_id = 123,
      .layers = const_cast<const FlutterLayer**>(layers.data()),
      .layers_count = 1,
      .user_data = compositor.user_data,
  };
  EXPECT_NE(compositor.present_view_callback, nullptr);
  EXPECT_FALSE(compositor.present_view_callback(&info));
  EXPECT_TRUE(compositor.collect_backing_store_callback(&backing_store, compositor.user_data));

  (void)viewController;
  [engine shutDownEngine];
}

TEST_F(FlutterEngineTest, DartEntrypointArguments) {
  NSString* fixtures = @(flutter::testing::GetFixturesPath());
  FlutterDartProject* project = [[FlutterDartProject alloc]
      initWithAssetsPath:fixtures
             ICUDataPath:[fixtures stringByAppendingString:@"/icudtl.dat"]];

  project.dartEntrypointArguments = @[ @"arg1", @"arg2" ];
  FlutterEngine* engine = [[FlutterEngine alloc] initWithName:@"test" project:project];

  bool called = false;
  auto original_init = engine.embedderAPI.Initialize;
  engine.embedderAPI.Initialize = MOCK_ENGINE_PROC(
      Initialize, ([&called, &original_init](size_t version, const FlutterRendererConfig* config,
                                             const FlutterProjectArgs* args, void* user_data,
                                             FLUTTER_API_SYMBOL(FlutterEngine)* engine_out) {
        called = true;
        EXPECT_EQ(args->dart_entrypoint_argc, 2);
        NSString* arg1 = [[NSString alloc] initWithCString:args->dart_entrypoint_argv[0]
                                                  encoding:NSUTF8StringEncoding];
        NSString* arg2 = [[NSString alloc] initWithCString:args->dart_entrypoint_argv[1]
                                                  encoding:NSUTF8StringEncoding];

        EXPECT_TRUE([arg1 isEqualToString:@"arg1"]);
        EXPECT_TRUE([arg2 isEqualToString:@"arg2"]);

        return original_init(version, config, args, user_data, engine_out);
      }));

  EXPECT_TRUE([engine runWithEntrypoint:@"main"]);
  EXPECT_TRUE(called);
  [engine shutDownEngine];
}

// Verify that the engine is not retained indirectly via the binary messenger held by channels and
// plugins. Previously, FlutterEngine.binaryMessenger returned the engine itself, and thus plugins
// could cause a retain cycle, preventing the engine from being deallocated.
// FlutterEngine.binaryMessenger now returns a FlutterBinaryMessengerRelay whose weak pointer back
// to the engine is cleared when the engine is deallocated.
// Issue: https://github.com/flutter/flutter/issues/116445
TEST_F(FlutterEngineTest, FlutterBinaryMessengerDoesNotRetainEngine) {
  __weak FlutterEngine* weakEngine;
  id<FlutterBinaryMessenger> binaryMessenger = nil;
  @autoreleasepool {
    // Create a test engine.
    NSString* fixtures = @(flutter::testing::GetFixturesPath());
    FlutterDartProject* project = [[FlutterDartProject alloc]
        initWithAssetsPath:fixtures
               ICUDataPath:[fixtures stringByAppendingString:@"/icudtl.dat"]];
    FlutterEngine* engine = [[FlutterEngine alloc] initWithName:@"test"
                                                        project:project
                                         allowHeadlessExecution:YES];
    weakEngine = engine;
    binaryMessenger = engine.binaryMessenger;
  }

  // Once the engine has been deallocated, verify the weak engine pointer is nil, and thus not
  // retained by the relay.
  EXPECT_NE(binaryMessenger, nil);
  EXPECT_EQ(weakEngine, nil);
}

// Verify that the engine is not retained indirectly via the texture registry held by plugins.
// Issue: https://github.com/flutter/flutter/issues/116445
TEST_F(FlutterEngineTest, FlutterTextureRegistryDoesNotReturnEngine) {
  __weak FlutterEngine* weakEngine;
  id<FlutterTextureRegistry> textureRegistry;
  @autoreleasepool {
    // Create a test engine.
    NSString* fixtures = @(flutter::testing::GetFixturesPath());
    FlutterDartProject* project = [[FlutterDartProject alloc]
        initWithAssetsPath:fixtures
               ICUDataPath:[fixtures stringByAppendingString:@"/icudtl.dat"]];
    FlutterEngine* engine = [[FlutterEngine alloc] initWithName:@"test"
                                                        project:project
                                         allowHeadlessExecution:YES];
    id<FlutterPluginRegistrar> registrar = [engine registrarForPlugin:@"MyPlugin"];
    textureRegistry = registrar.textures;
  }

  // Once the engine has been deallocated, verify the weak engine pointer is nil, and thus not
  // retained via the texture registry.
  EXPECT_NE(textureRegistry, nil);
  EXPECT_EQ(weakEngine, nil);
}

TEST_F(FlutterEngineTest, PublishedValueNilForUnknownPlugin) {
  NSString* fixtures = @(flutter::testing::GetFixturesPath());
  FlutterDartProject* project = [[FlutterDartProject alloc]
      initWithAssetsPath:fixtures
             ICUDataPath:[fixtures stringByAppendingString:@"/icudtl.dat"]];
  FlutterEngine* engine = [[FlutterEngine alloc] initWithName:@"test"
                                                      project:project
                                       allowHeadlessExecution:YES];

  EXPECT_EQ([engine valuePublishedByPlugin:@"NoSuchPlugin"], nil);
}

TEST_F(FlutterEngineTest, PublishedValueNSNullIfNoPublishedValue) {
  NSString* fixtures = @(flutter::testing::GetFixturesPath());
  FlutterDartProject* project = [[FlutterDartProject alloc]
      initWithAssetsPath:fixtures
             ICUDataPath:[fixtures stringByAppendingString:@"/icudtl.dat"]];
  FlutterEngine* engine = [[FlutterEngine alloc] initWithName:@"test"
                                                      project:project
                                       allowHeadlessExecution:YES];
  NSString* pluginName = @"MyPlugin";
  // Request the registarar to register the plugin as existing.
  [engine registrarForPlugin:pluginName];

  // The documented behavior is that a plugin that exists but hasn't published
  // anything returns NSNull, rather than nil, as on iOS.
  EXPECT_EQ([engine valuePublishedByPlugin:pluginName], [NSNull null]);
}

TEST_F(FlutterEngineTest, PublishedValueReturnsLastPublished) {
  NSString* fixtures = @(flutter::testing::GetFixturesPath());
  FlutterDartProject* project = [[FlutterDartProject alloc]
      initWithAssetsPath:fixtures
             ICUDataPath:[fixtures stringByAppendingString:@"/icudtl.dat"]];
  FlutterEngine* engine = [[FlutterEngine alloc] initWithName:@"test"
                                                      project:project
                                       allowHeadlessExecution:YES];
  NSString* pluginName = @"MyPlugin";
  id<FlutterPluginRegistrar> registrar = [engine registrarForPlugin:pluginName];

  NSString* firstValue = @"A published value";
  NSArray* secondValue = @[ @"A different published value" ];

  [registrar publish:firstValue];
  EXPECT_EQ([engine valuePublishedByPlugin:pluginName], firstValue);

  [registrar publish:secondValue];
  EXPECT_EQ([engine valuePublishedByPlugin:pluginName], secondValue);
}

TEST_F(FlutterEngineTest, RegistrarCanReadValuePublishedByAnotherPlugin) {
  NSString* fixtures = @(flutter::testing::GetFixturesPath());
  FlutterDartProject* project = [[FlutterDartProject alloc]
      initWithAssetsPath:fixtures
             ICUDataPath:[fixtures stringByAppendingPathComponent:@"icudtl.dat"]];
  FlutterEngine* engine = [[FlutterEngine alloc] initWithName:@"test"
                                                      project:project
                                       allowHeadlessExecution:YES];
  NSString* publisherPluginName = @"PublisherPlugin";
  NSString* readerPluginName = @"ReaderPlugin";
  id<FlutterPluginRegistrar> publisher = [engine registrarForPlugin:publisherPluginName];
  id<FlutterPluginRegistrar> reader = [engine registrarForPlugin:readerPluginName];

  NSString* publishedValue = @"A published value";
  [publisher publish:publishedValue];

  EXPECT_EQ([reader valuePublishedByPlugin:publisherPluginName], publishedValue);
  EXPECT_EQ([reader valuePublishedByPlugin:@"NoSuchPlugin"], nil);
  EXPECT_EQ([reader valuePublishedByPlugin:readerPluginName], [NSNull null]);
}

TEST_F(FlutterEngineTest, RegistrarForwardViewControllerLookUpToEngine) {
  NSString* fixtures = @(flutter::testing::GetFixturesPath());
  FlutterDartProject* project = [[FlutterDartProject alloc]
      initWithAssetsPath:fixtures
             ICUDataPath:[fixtures stringByAppendingString:@"/icudtl.dat"]];
  FlutterEngine* engine = [[FlutterEngine alloc] initWithName:@"test" project:project];

  FlutterViewController* viewController = [[FlutterViewController alloc] initWithEngine:engine
                                                                                nibName:nil
                                                                                 bundle:nil];
  id<FlutterPluginRegistrar> registrar = [engine registrarForPlugin:@"MyPlugin"];

  EXPECT_EQ([registrar viewController], viewController);
}

// If a channel overrides a previous channel with the same name, cleaning
// the previous channel should not affect the new channel.
//
// This is important when recreating classes that uses a channel, because the
// new instance would create the channel before the first class is deallocated
// and clears the channel.
TEST_F(FlutterEngineTest, MessengerCleanupConnectionWorks) {
  FlutterEngine* engine = GetFlutterEngine();
  EXPECT_TRUE([engine runWithEntrypoint:@"main"]);

  NSString* channel = @"_test_";
  NSData* channel_data = [channel dataUsingEncoding:NSUTF8StringEncoding];

  // Mock SendPlatformMessage so that if a message is sent to
  // "test/send_message", act as if the framework has sent an empty message to
  // the channel marked by the `sendOnChannel:message:` call's message.
  engine.embedderAPI.SendPlatformMessage = MOCK_ENGINE_PROC(
      SendPlatformMessage, ([](auto engine_, auto message_) {
        if (strcmp(message_->channel, "test/send_message") == 0) {
          // The simplest message that is acceptable to a method channel.
          std::string message = R"|({"method": "a"})|";
          std::string channel(reinterpret_cast<const char*>(message_->message),
                              message_->message_size);
          reinterpret_cast<EmbedderEngine*>(engine_)
              ->GetShell()
              .GetPlatformView()
              ->HandlePlatformMessage(std::make_unique<PlatformMessage>(
                  channel.c_str(), fml::MallocMapping::Copy(message.c_str(), message.length()),
                  fml::RefPtr<PlatformMessageResponse>()));
        }
        return kSuccess;
      }));

  __block int record = 0;

  FlutterMethodChannel* channel1 =
      [FlutterMethodChannel methodChannelWithName:channel
                                  binaryMessenger:engine.binaryMessenger
                                            codec:[FlutterJSONMethodCodec sharedInstance]];
  [channel1 setMethodCallHandler:^(FlutterMethodCall* call, FlutterResult result) {
    record += 1;
  }];

  [engine.binaryMessenger sendOnChannel:@"test/send_message" message:channel_data];
  EXPECT_EQ(record, 1);

  FlutterMethodChannel* channel2 =
      [FlutterMethodChannel methodChannelWithName:channel
                                  binaryMessenger:engine.binaryMessenger
                                            codec:[FlutterJSONMethodCodec sharedInstance]];
  [channel2 setMethodCallHandler:^(FlutterMethodCall* call, FlutterResult result) {
    record += 10;
  }];

  [engine.binaryMessenger sendOnChannel:@"test/send_message" message:channel_data];
  EXPECT_EQ(record, 11);

  [channel1 setMethodCallHandler:nil];

  [engine.binaryMessenger sendOnChannel:@"test/send_message" message:channel_data];
  EXPECT_EQ(record, 21);
}

TEST_F(FlutterEngineTest, HasStringsWhenPasteboardEmpty) {
  id engineMock = CreateMockFlutterEngine(nil);

  // Call hasStrings and expect it to be false.
  __block bool calledAfterClear = false;
  __block bool valueAfterClear;
  FlutterResult resultAfterClear = ^(id result) {
    calledAfterClear = true;
    NSNumber* valueNumber = [result valueForKey:@"value"];
    valueAfterClear = [valueNumber boolValue];
  };
  FlutterMethodCall* methodCallAfterClear =
      [FlutterMethodCall methodCallWithMethodName:@"Clipboard.hasStrings" arguments:nil];
  [engineMock handleMethodCall:methodCallAfterClear result:resultAfterClear];
  EXPECT_TRUE(calledAfterClear);
  EXPECT_FALSE(valueAfterClear);
}

TEST_F(FlutterEngineTest, HasStringsWhenPasteboardFull) {
  id engineMock = CreateMockFlutterEngine(@"some string");

  // Call hasStrings and expect it to be true.
  __block bool called = false;
  __block bool value;
  FlutterResult result = ^(id result) {
    called = true;
    NSNumber* valueNumber = [result valueForKey:@"value"];
    value = [valueNumber boolValue];
  };
  FlutterMethodCall* methodCall =
      [FlutterMethodCall methodCallWithMethodName:@"Clipboard.hasStrings" arguments:nil];
  [engineMock handleMethodCall:methodCall result:result];
  EXPECT_TRUE(called);
  EXPECT_TRUE(value);
}

TEST_F(FlutterEngineTest, ResponseAfterEngineDied) {
  FlutterEngine* engine = GetFlutterEngine();
  FlutterBasicMessageChannel* channel = [[FlutterBasicMessageChannel alloc]
         initWithName:@"foo"
      binaryMessenger:engine.binaryMessenger
                codec:[FlutterStandardMessageCodec sharedInstance]];
  __block BOOL didCallCallback = NO;
  [channel setMessageHandler:^(id message, FlutterReply callback) {
    ShutDownEngine();
    callback(nil);
    didCallCallback = YES;
  }];
  EXPECT_TRUE([engine runWithEntrypoint:@"sendFooMessage"]);
  engine = nil;

  while (!didCallCallback) {
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.1]];
  }
}

TEST_F(FlutterEngineTest, ResponseFromBackgroundThread) {
  FlutterEngine* engine = GetFlutterEngine();
  FlutterBasicMessageChannel* channel = [[FlutterBasicMessageChannel alloc]
         initWithName:@"foo"
      binaryMessenger:engine.binaryMessenger
                codec:[FlutterStandardMessageCodec sharedInstance]];
  __block BOOL didCallCallback = NO;
  [channel setMessageHandler:^(id message, FlutterReply callback) {
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
      callback(nil);
      dispatch_async(dispatch_get_main_queue(), ^{
        didCallCallback = YES;
      });
    });
  }];
  EXPECT_TRUE([engine runWithEntrypoint:@"sendFooMessage"]);

  while (!didCallCallback) {
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.1]];
  }
}

TEST_F(FlutterEngineTest, CanGetEngineForId) {
  FlutterEngine* engine = GetFlutterEngine();

  BOOL signaled = NO;
  std::optional<int64_t> engineId;
  AddFfiNativeCallback("NotifyEngineId", CREATE_FFI_LAMBDA([&](Dart_Handle argument) {
                         if (!Dart_IsNull(argument)) {
                           const auto id = tonic::DartConverter<int64_t>::FromDart(argument);
                           engineId = id;
                         }
                         signaled = YES;
                       }));

  EXPECT_TRUE([engine runWithEntrypoint:@"testEngineId"]);
  while (!signaled) {
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 1, YES);
  }

  EXPECT_TRUE(engineId.has_value());
  if (!engineId.has_value()) {
    return;
  }
  id<FlutterPluginRegistrar> registrar = [engine registrarForPlugin:@"MyPlugin"];
  EXPECT_EQ(engine.engineIdentifier, *engineId);
  EXPECT_EQ(registrar.engineIdentifier, *engineId);
  EXPECT_EQ(engine, [FlutterEngine engineForIdentifier:*engineId]);
  ShutDownEngine();
}

TEST_F(FlutterEngineTest, ResizeSynchronizerNotBlockingRasterThreadAfterShutdown) {
  FlutterResizeSynchronizer* threadSynchronizer = [[FlutterResizeSynchronizer alloc] init];
  [threadSynchronizer shutDown];

  std::thread rasterThread([&threadSynchronizer] {
    [threadSynchronizer performCommitForSize:CGSizeMake(100, 100)
                                  afterDelay:0
                                      notify:^{
                                      }];
  });

  rasterThread.join();
}

TEST_F(FlutterEngineTest, ManageControllersIfInitiatedByController) {
  NSString* fixtures = @(flutter::testing::GetFixturesPath());
  FlutterDartProject* project = [[FlutterDartProject alloc]
      initWithAssetsPath:fixtures
             ICUDataPath:[fixtures stringByAppendingString:@"/icudtl.dat"]];

  FlutterEngine* engine;
  FlutterViewController* viewController1;

  @autoreleasepool {
    // Create FVC1.
    viewController1 = [[FlutterViewController alloc] initWithProject:project];
    EXPECT_EQ(viewController1.viewIdentifier, 0ll);

    engine = viewController1.engine;
    engine.viewController = nil;

    // Create FVC2 based on the same engine.
    FlutterViewController* viewController2 = [[FlutterViewController alloc] initWithEngine:engine
                                                                                   nibName:nil
                                                                                    bundle:nil];
    EXPECT_EQ(engine.viewController, viewController2);
  }
  // FVC2 is deallocated but FVC1 is retained.

  EXPECT_EQ(engine.viewController, nil);

  engine.viewController = viewController1;
  EXPECT_EQ(engine.viewController, viewController1);
  EXPECT_EQ(viewController1.viewIdentifier, 0ll);
}

TEST_F(FlutterEngineTest, ManageControllersIfInitiatedByEngine) {
  // Don't create the engine with `CreateMockFlutterEngine`, because it adds
  // additional references to FlutterViewControllers, which is crucial to this
  // test case.
  FlutterEngine* engine = [[FlutterEngine alloc] initWithName:@"io.flutter"
                                                      project:nil
                                       allowHeadlessExecution:NO];
  FlutterViewController* viewController1;

  @autoreleasepool {
    viewController1 = [[FlutterViewController alloc] initWithEngine:engine nibName:nil bundle:nil];
    EXPECT_EQ(viewController1.viewIdentifier, 0ll);
    EXPECT_EQ(engine.viewController, viewController1);

    engine.viewController = nil;

    FlutterViewController* viewController2 = [[FlutterViewController alloc] initWithEngine:engine
                                                                                   nibName:nil
                                                                                    bundle:nil];
    EXPECT_EQ(viewController2.viewIdentifier, 0ll);
    EXPECT_EQ(engine.viewController, viewController2);
  }
  // FVC2 is deallocated but FVC1 is retained.

  EXPECT_EQ(engine.viewController, nil);

  engine.viewController = viewController1;
  EXPECT_EQ(engine.viewController, viewController1);
  EXPECT_EQ(viewController1.viewIdentifier, 0ll);
}

TEST_F(FlutterEngineTest, RemovingViewDisposesCompositorResources) {
  NSString* fixtures = @(flutter::testing::GetFixturesPath());
  FlutterDartProject* project = [[FlutterDartProject alloc]
      initWithAssetsPath:fixtures
             ICUDataPath:[fixtures stringByAppendingString:@"/icudtl.dat"]];
  FlutterEngine* engine = [[FlutterEngine alloc] initWithName:@"test" project:project];

  FlutterViewController* viewController = [[FlutterViewController alloc] initWithEngine:engine
                                                                                nibName:nil
                                                                                 bundle:nil];
  [viewController loadView];
  [viewController viewDidLoad];
  viewController.flutterView.frame = CGRectMake(0, 0, 800, 600);

  EXPECT_TRUE([engine runWithEntrypoint:@"drawIntoAllViews"]);
  // Wait up to 1 second for Flutter to emit a frame.
  CFTimeInterval start = CACurrentMediaTime();
  while (engine.macOSCompositor->DebugNumViews() == 0) {
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 1, YES);
    if (CACurrentMediaTime() - start > 1) {
      break;
    }
  }

  EXPECT_EQ(engine.macOSCompositor->DebugNumViews(), 1u);

  engine.viewController = nil;
  EXPECT_EQ(engine.macOSCompositor->DebugNumViews(), 0u);

  [engine shutDownEngine];
  engine = nil;
}

TEST_F(FlutterEngineTest, HandlesTerminationRequest) {
  id engineMock = CreateMockFlutterEngine(nil);
  __block NSString* nextResponse = @"exit";
  __block BOOL triedToTerminate = NO;
  FlutterEngineTerminationHandler* terminationHandler =
      [[FlutterEngineTerminationHandler alloc] initWithEngine:engineMock
                                                   terminator:^(id sender) {
                                                     triedToTerminate = TRUE;
                                                     // Don't actually terminate, of course.
                                                   }];
  OCMStub([engineMock terminationHandler]).andReturn(terminationHandler);
  id binaryMessengerMock = OCMProtocolMock(@protocol(FlutterBinaryMessenger));
  OCMStub(  // NOLINT(google-objc-avoid-throwing-exception)
      [engineMock binaryMessenger])
      .andReturn(binaryMessengerMock);
  OCMStub([engineMock sendOnChannel:@"flutter/platform"
                            message:[OCMArg any]
                        binaryReply:[OCMArg any]])
      .andDo((^(NSInvocation* invocation) {
        [invocation retainArguments];
        FlutterBinaryReply callback;
        NSData* returnedMessage;
        [invocation getArgument:&callback atIndex:4];
        if ([nextResponse isEqualToString:@"error"]) {
          FlutterError* errorResponse = [FlutterError errorWithCode:@"Error"
                                                            message:@"Failed"
                                                            details:@"Details"];
          returnedMessage =
              [[FlutterJSONMethodCodec sharedInstance] encodeErrorEnvelope:errorResponse];
        } else {
          NSDictionary* responseDict = @{@"response" : nextResponse};
          returnedMessage =
              [[FlutterJSONMethodCodec sharedInstance] encodeSuccessEnvelope:responseDict];
        }
        callback(returnedMessage);
      }));
  __block NSString* calledAfterTerminate = @"";
  FlutterResult appExitResult = ^(id result) {
    NSDictionary* resultDict = result;
    calledAfterTerminate = resultDict[@"response"];
  };
  FlutterMethodCall* methodExitApplication =
      [FlutterMethodCall methodCallWithMethodName:@"System.exitApplication"
                                        arguments:@{@"type" : @"cancelable"}];

  // Always terminate when the binding isn't ready (which is the default).
  triedToTerminate = NO;
  calledAfterTerminate = @"";
  nextResponse = @"cancel";
  [engineMock handleMethodCall:methodExitApplication result:appExitResult];
  EXPECT_STREQ([calledAfterTerminate UTF8String], "");
  EXPECT_TRUE(triedToTerminate);

  // Once the binding is ready, handle the request.
  terminationHandler.acceptingRequests = YES;
  triedToTerminate = NO;
  calledAfterTerminate = @"";
  nextResponse = @"exit";
  [engineMock handleMethodCall:methodExitApplication result:appExitResult];
  EXPECT_STREQ([calledAfterTerminate UTF8String], "exit");
  EXPECT_TRUE(triedToTerminate);

  triedToTerminate = NO;
  calledAfterTerminate = @"";
  nextResponse = @"cancel";
  [engineMock handleMethodCall:methodExitApplication result:appExitResult];
  EXPECT_STREQ([calledAfterTerminate UTF8String], "cancel");
  EXPECT_FALSE(triedToTerminate);

  // Check that it doesn't crash on error.
  triedToTerminate = NO;
  calledAfterTerminate = @"";
  nextResponse = @"error";
  [engineMock handleMethodCall:methodExitApplication result:appExitResult];
  EXPECT_STREQ([calledAfterTerminate UTF8String], "");
  EXPECT_TRUE(triedToTerminate);
}

TEST_F(FlutterEngineTest, IgnoresTerminationRequestIfNotFlutterAppDelegate) {
  id<NSApplicationDelegate> previousDelegate = [[NSApplication sharedApplication] delegate];
  id<NSApplicationDelegate> plainDelegate = [[PlainAppDelegate alloc] init];
  [NSApplication sharedApplication].delegate = plainDelegate;

  // Creating the engine shouldn't fail here, even though the delegate isn't a
  // FlutterAppDelegate.
  CreateMockFlutterEngine(nil);

  // Asking to terminate the app should cancel.
  EXPECT_EQ([[[NSApplication sharedApplication] delegate] applicationShouldTerminate:NSApp],
            NSTerminateCancel);

  [NSApplication sharedApplication].delegate = previousDelegate;
}

TEST_F(FlutterEngineTest, HandleAccessibilityEvent) {
  __block BOOL announced = NO;
  id engineMock = CreateMockFlutterEngine(nil);

  OCMStub([engineMock announceAccessibilityMessage:[OCMArg any]
                                      withPriority:NSAccessibilityPriorityMedium])
      .andDo((^(NSInvocation* invocation) {
        announced = TRUE;
        [invocation retainArguments];
        NSString* message;
        [invocation getArgument:&message atIndex:2];
        EXPECT_EQ(message, @"error message");
      }));

  NSDictionary<NSString*, id>* annotatedEvent =
      @{@"type" : @"announce",
        @"data" : @{@"message" : @"error message"}};

  [engineMock handleAccessibilityEvent:annotatedEvent];

  EXPECT_TRUE(announced);
}

TEST_F(FlutterEngineTest, HandleLifecycleStates) API_AVAILABLE(macos(10.9)) {
  __block flutter::AppLifecycleState sentState;
  id engineMock = CreateMockFlutterEngine(nil);

  // Have to enumerate all the values because OCMStub can't capture
  // non-Objective-C object arguments.
  OCMStub([engineMock setApplicationState:flutter::AppLifecycleState::kDetached])
      .andDo((^(NSInvocation* invocation) {
        sentState = flutter::AppLifecycleState::kDetached;
      }));
  OCMStub([engineMock setApplicationState:flutter::AppLifecycleState::kResumed])
      .andDo((^(NSInvocation* invocation) {
        sentState = flutter::AppLifecycleState::kResumed;
      }));
  OCMStub([engineMock setApplicationState:flutter::AppLifecycleState::kInactive])
      .andDo((^(NSInvocation* invocation) {
        sentState = flutter::AppLifecycleState::kInactive;
      }));
  OCMStub([engineMock setApplicationState:flutter::AppLifecycleState::kHidden])
      .andDo((^(NSInvocation* invocation) {
        sentState = flutter::AppLifecycleState::kHidden;
      }));
  OCMStub([engineMock setApplicationState:flutter::AppLifecycleState::kPaused])
      .andDo((^(NSInvocation* invocation) {
        sentState = flutter::AppLifecycleState::kPaused;
      }));

  __block NSApplicationOcclusionState visibility = NSApplicationOcclusionStateVisible;
  id mockApplication = OCMPartialMock([NSApplication sharedApplication]);
  OCMStub((NSApplicationOcclusionState)[mockApplication occlusionState])
      .andDo(^(NSInvocation* invocation) {
        [invocation setReturnValue:&visibility];
      });

  // handleWillBecomeActive derives visibility from the windows (not from the
  // occlusion state, which can latch stale), so provide a window whose visibility
  // we can toggle independently.
  __block BOOL windowVisible = YES;
  id mockWindow = OCMClassMock([NSWindow class]);
  OCMStub([mockWindow isVisible]).andDo(^(NSInvocation* invocation) {
    [invocation setReturnValue:&windowVisible];
  });
  OCMStub([mockApplication windows]).andReturn(@[ mockWindow ]);

  NSNotification* willBecomeActive =
      [[NSNotification alloc] initWithName:NSApplicationWillBecomeActiveNotification
                                    object:nil
                                  userInfo:nil];
  NSNotification* willResignActive =
      [[NSNotification alloc] initWithName:NSApplicationWillResignActiveNotification
                                    object:nil
                                  userInfo:nil];

  NSNotification* didChangeOcclusionState;
  didChangeOcclusionState =
      [[NSNotification alloc] initWithName:NSApplicationDidChangeOcclusionStateNotification
                                    object:nil
                                  userInfo:nil];

  [engineMock handleDidChangeOcclusionState:didChangeOcclusionState];
  EXPECT_EQ(sentState, flutter::AppLifecycleState::kInactive);

  [engineMock handleWillBecomeActive:willBecomeActive];
  EXPECT_EQ(sentState, flutter::AppLifecycleState::kResumed);

  [engineMock handleWillResignActive:willResignActive];
  EXPECT_EQ(sentState, flutter::AppLifecycleState::kInactive);

  visibility = 0;
  [engineMock handleDidChangeOcclusionState:didChangeOcclusionState];
  EXPECT_EQ(sentState, flutter::AppLifecycleState::kHidden);

  // Becoming active with an on-screen window resumes even though occlusionState still
  // reads not-visible (the stale-latch case). Regression test for #155977.
  [engineMock handleWillBecomeActive:willBecomeActive];
  EXPECT_EQ(sentState, flutter::AppLifecycleState::kResumed);

  // The app is now active and considered visible, so resigning active makes it
  // inactive (not hidden) until a real occlusion notification hides it.
  [engineMock handleWillResignActive:willResignActive];
  EXPECT_EQ(sentState, flutter::AppLifecycleState::kInactive);

  // Occlusion stays authoritative after a becomeActive resume: a genuine
  // not-visible occlusion notification still hides the app.
  visibility = 0;
  [engineMock handleDidChangeOcclusionState:didChangeOcclusionState];
  EXPECT_EQ(sentState, flutter::AppLifecycleState::kHidden);

  // Becoming active while no window is visible (e.g. activated with all windows
  // minimized, which does not deminiaturize) must not resume: visibility is
  // derived from the windows, not from the activation itself.
  windowVisible = NO;
  [engineMock handleWillBecomeActive:willBecomeActive];
  EXPECT_EQ(sentState, flutter::AppLifecycleState::kHidden);

  [mockWindow stopMocking];
  [mockApplication stopMocking];
}

TEST_F(FlutterEngineTest, ForwardsPluginDelegateRegistration) {
  id<NSApplicationDelegate> previousDelegate = [[NSApplication sharedApplication] delegate];
  FakeLifecycleProvider* fakeAppDelegate = [[FakeLifecycleProvider alloc] init];
  [NSApplication sharedApplication].delegate = fakeAppDelegate;

  FakeAppDelegatePlugin* plugin = [[FakeAppDelegatePlugin alloc] init];
  FlutterEngine* engine = CreateMockFlutterEngine(nil);

  [[engine registrarForPlugin:@"TestPlugin"] addApplicationDelegate:plugin];

  EXPECT_TRUE([fakeAppDelegate hasDelegate:plugin]);

  [NSApplication sharedApplication].delegate = previousDelegate;
}

TEST_F(FlutterEngineTest, UnregistersPluginsOnEngineDestruction) {
  id<NSApplicationDelegate> previousDelegate = [[NSApplication sharedApplication] delegate];
  FakeLifecycleProvider* fakeAppDelegate = [[FakeLifecycleProvider alloc] init];
  [NSApplication sharedApplication].delegate = fakeAppDelegate;

  FakeAppDelegatePlugin* plugin = [[FakeAppDelegatePlugin alloc] init];

  @autoreleasepool {
    FlutterEngine* engine = [[FlutterEngine alloc] initWithName:@"test" project:nil];

    [[engine registrarForPlugin:@"TestPlugin"] addApplicationDelegate:plugin];
    EXPECT_TRUE([fakeAppDelegate hasDelegate:plugin]);
  }

  // When the engine is released, it should unregister any plugins it had
  // registered on its behalf.
  EXPECT_FALSE([fakeAppDelegate hasDelegate:plugin]);

  [NSApplication sharedApplication].delegate = previousDelegate;
}

TEST_F(FlutterEngineTest, RunWithEntrypointUpdatesDisplayConfig) {
  BOOL updated = NO;
  FlutterEngine* engine = GetFlutterEngine();
  auto original_update_displays = engine.embedderAPI.NotifyDisplayUpdate;
  engine.embedderAPI.NotifyDisplayUpdate = MOCK_ENGINE_PROC(
      NotifyDisplayUpdate, ([&updated, &original_update_displays](
                                auto engine, auto update_type, auto* displays, auto display_count) {
        updated = YES;
        return original_update_displays(engine, update_type, displays, display_count);
      }));

  EXPECT_TRUE([engine runWithEntrypoint:@"main"]);
  EXPECT_TRUE(updated);

  updated = NO;
  [[NSNotificationCenter defaultCenter]
      postNotificationName:NSApplicationDidChangeScreenParametersNotification
                    object:nil];
  EXPECT_TRUE(updated);
}

TEST_F(FlutterEngineTest, NotificationsUpdateDisplays) {
  BOOL updated = NO;
  FlutterEngine* engine = GetFlutterEngine();
  auto original_set_viewport_metrics = engine.embedderAPI.SendWindowMetricsEvent;
  engine.embedderAPI.SendWindowMetricsEvent = MOCK_ENGINE_PROC(
      SendWindowMetricsEvent,
      ([&updated, &original_set_viewport_metrics](auto engine, auto* window_metrics) {
        updated = YES;
        return original_set_viewport_metrics(engine, window_metrics);
      }));

  EXPECT_TRUE([engine runWithEntrypoint:@"main"]);

  updated = NO;
  [[NSNotificationCenter defaultCenter] postNotificationName:NSWindowDidChangeScreenNotification
                                                      object:nil];
  // No VC.
  EXPECT_FALSE(updated);

  FlutterViewController* viewController = [[FlutterViewController alloc] initWithEngine:engine
                                                                                nibName:nil
                                                                                 bundle:nil];
  [viewController loadView];
  viewController.flutterView.frame = CGRectMake(0, 0, 800, 600);

  [[NSNotificationCenter defaultCenter] postNotificationName:NSWindowDidChangeScreenNotification
                                                      object:nil];
  EXPECT_TRUE(updated);
}

TEST_F(FlutterEngineTest, DisplaySizeIsInPhysicalPixel) {
  NSString* fixtures = @(testing::GetFixturesPath());
  FlutterDartProject* project = [[FlutterDartProject alloc]
      initWithAssetsPath:fixtures
             ICUDataPath:[fixtures stringByAppendingString:@"/icudtl.dat"]];
  project.rootIsolateCreateCallback = FlutterEngineTest::IsolateCreateCallback;
  MockableFlutterEngine* engine = [[MockableFlutterEngine alloc] initWithName:@"foobar"
                                                                      project:project
                                                       allowHeadlessExecution:true];
  BOOL updated = NO;
  auto original_update_displays = engine.embedderAPI.NotifyDisplayUpdate;
  engine.embedderAPI.NotifyDisplayUpdate = MOCK_ENGINE_PROC(
      NotifyDisplayUpdate, ([&updated, &original_update_displays](
                                auto engine, auto update_type, auto* displays, auto display_count) {
        EXPECT_EQ(display_count, 1UL);
        EXPECT_EQ(displays->display_id, 10UL);
        EXPECT_EQ(displays->width, 60UL);
        EXPECT_EQ(displays->height, 80UL);
        EXPECT_EQ(displays->device_pixel_ratio, 2UL);
        updated = YES;
        return original_update_displays(engine, update_type, displays, display_count);
      }));
  EXPECT_TRUE([engine runWithEntrypoint:@"main"]);
  EXPECT_TRUE(updated);
  [engine shutDownEngine];
  engine = nil;
}

TEST_F(FlutterEngineTest, ReportsHourFormat) {
  __block BOOL expectedValue;

  // Set up mocks.
  id channelMock = OCMClassMock([FlutterBasicMessageChannel class]);
  OCMStub([channelMock messageChannelWithName:@"flutter/settings"
                              binaryMessenger:[OCMArg any]
                                        codec:[OCMArg any]])
      .andReturn(channelMock);
  OCMStub([channelMock sendMessage:[OCMArg any]]).andDo((^(NSInvocation* invocation) {
    __weak id message;
    [invocation getArgument:&message atIndex:2];
    EXPECT_EQ(message[@"alwaysUse24HourFormat"], @(expectedValue));
  }));

  id mockHourFormat = OCMClassMock([FlutterHourFormat class]);
  OCMStub([mockHourFormat isAlwaysUse24HourFormat]).andDo((^(NSInvocation* invocation) {
    [invocation setReturnValue:&expectedValue];
  }));

  id engineMock = CreateMockFlutterEngine(nil);

  // Verify the YES case.
  expectedValue = YES;
  EXPECT_TRUE([engineMock runWithEntrypoint:@"main"]);
  [engineMock shutDownEngine];

  // Verify the NO case.
  expectedValue = NO;
  EXPECT_TRUE([engineMock runWithEntrypoint:@"main"]);
  [engineMock shutDownEngine];

  // Clean up mocks.
  [mockHourFormat stopMocking];
  [engineMock stopMocking];
  [channelMock stopMocking];
}

}  // namespace flutter::testing

// NOLINTEND(clang-analyzer-core.StackAddressEscape)
