
#include "flutter/shell/common/shorebird/shorebird.h"

#include <algorithm>
#include <cstddef>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

#include "flutter/fml/command_line.h"
#include "flutter/fml/file.h"
#include "flutter/fml/macros.h"
#include "flutter/fml/mapping.h"
#include "flutter/fml/message_loop.h"
#include "flutter/fml/native_library.h"
#include "flutter/fml/paths.h"
#include "flutter/lib/ui/plugins/callback_cache.h"
#include "flutter/runtime/dart_snapshot.h"
#include "flutter/runtime/dart_vm.h"
#include "flutter/runtime/shorebird/interpreter_patch.h"
#include "flutter/shell/common/shell.h"
#include "flutter/shell/common/shorebird/snapshots_data_handle.h"
#include "flutter/shell/common/shorebird/updater.h"
#include "flutter/shell/common/switches.h"
#include "fml/logging.h"
#include "openssl/crypto.h"
#include "shell/platform/embedder/embedder.h"
#include "third_party/dart/runtime/include/dart_native_api.h"

// Namespaced to avoid Google style warnings.
namespace flutter {

namespace {
#if SHOREBIRD_SECURITY_HARDENED
constexpr bool kHardenedEngine = true;
#else
constexpr bool kHardenedEngine = false;
#endif
thread_local bool updater_configured_for_embedder = false;
thread_local shorebird::CheckedStartupAttempt startup_for_embedder;
thread_local const Settings* first_party_native_snapshot = nullptr;

bool WriteHostFingerprint(const Settings& settings, uint8_t* fingerprint) {
  const fml::DataMapping identity(settings.shorebird_interpreter_base_identity);
  const auto digest = shorebird::ImageSourceIdentity('B', identity);
  if (digest.size() != 33) {
    return false;
  }
  std::copy_n(digest.data() + 1, 32, fingerprint);
  return true;
}
}  // namespace

InstalledShorebirdPolicy::InstalledShorebirdPolicy(
    std::string bytes,
    std::optional<shorebird::MacOSPolicyResource> macos_resource)
    : bytes_(std::move(bytes)),
      macos_resource_(std::move(macos_resource)),
      result_(macos_resource_
                  ? shorebird::Updater::Instance().AdmitInstalledMacOSYaml(
                        bytes_,
                        *macos_resource_)
                  : shorebird::Updater::Instance().AdmitInstalledYaml(bytes_)),
      attempt_(shorebird::Updater::NewStartupAttempt()) {
  auto& updater = shorebird::Updater::Instance();
  updater.TrackRawAdmission(attempt_, result_);
  if (!admitted()) {
    return;
  }
  const auto protocol = shorebird::CompiledSelectionProtocol(bytes_);
  requires_prepared_selection_ = protocol != 1;
  if (requires_prepared_selection_) {
    updater.RequireSelectionProtocol(attempt_, protocol);
  }
#if FML_OS_LINUX || FML_OS_WIN ||                     \
    (FML_OS_ANDROID && !SHOREBIRD_USE_INTERPRETER) || \
    (FML_OS_MACOSX && !FML_OS_IOS && SHOREBIRD_SECURITY_HARDENED)
  if (!bytes_.empty() && updater.SupportsPreparedBootSources() &&
      DartVM::IsRunningPrecompiledCode() &&
      GetValueFromYaml(bytes_, "aot_patch_runtime_mode") !=
          "dart-bytecode-interpreter") {
    updater.RequirePreparedBootSource(attempt_);
  }
#endif
}

std::string ReadInstalledShorebirdYaml(const std::string& path) {
  if (path.empty()) {
    return {};
  }
  auto mapping = fml::FileMapping::CreateReadOnly(path);
  if (!mapping || !mapping->GetMapping() ||
      mapping->GetSize() > kMaxInstalledShorebirdYamlBytes) {
    return {};
  }
  return {reinterpret_cast<const char*>(mapping->GetMapping()),
          mapping->GetSize()};
}

shorebird::StartupResult RefuseShorebirdConfiguration(
    const shorebird::CheckedStartupAttempt& attempt) {
  auto& updater = shorebird::Updater::Instance();
  updater.RefuseStartup(attempt);
  updater.RecordConfigurationRefusal();
  return shorebird::StartupResult::kConfigurationRefused;
}

ScopedShorebirdLaunch::ScopedShorebirdLaunch(
    bool configured,
    shorebird::CheckedStartupAttempt attempt,
    const Settings* native_snapshot)
    : previous_(updater_configured_for_embedder),
      previous_attempt_(std::move(startup_for_embedder)),
      previous_native_snapshot_(first_party_native_snapshot) {
  updater_configured_for_embedder = configured;
  startup_for_embedder = std::move(attempt);
  first_party_native_snapshot = native_snapshot;
}

ScopedShorebirdLaunch::~ScopedShorebirdLaunch() {
  updater_configured_for_embedder = previous_;
  startup_for_embedder = previous_attempt_;
  first_party_native_snapshot = previous_native_snapshot_;
}

void ScopedShorebirdLaunch::Apply(Settings& settings) {
  settings.shorebird_updater_configured = updater_configured_for_embedder;
  settings.shorebird_startup_attempt = std::move(startup_for_embedder);
  updater_configured_for_embedder = false;
  if (first_party_native_snapshot) {
    const auto& snapshot = *first_party_native_snapshot;
    first_party_native_snapshot = nullptr;
    settings.vm_snapshot_data = snapshot.vm_snapshot_data;
    settings.vm_snapshot_instr = snapshot.vm_snapshot_instr;
    settings.isolate_snapshot_data = snapshot.isolate_snapshot_data;
    settings.isolate_snapshot_instr = snapshot.isolate_snapshot_instr;
    settings.shorebird_strict_snapshot_callbacks = true;
  }
}

// Old Android versions (e.g. the v16 ndk Flutter uses) don't always include a
// getauxval symbol, but the Rust ring crate assumes it exists:
// https://github.com/briansmith/ring/blob/fa25bf3a7403c9fe6458cb87bd8427be41225ca2/src/cpu/arm.rs#L22
// It uses it to determine if the CPU supports AES instructions.
// Making this a weak symbol allows the linker to use a real version instead
// if it can find one.
// BoringSSL just reads from procfs instead, which is what we would do if
// we needed to implement this ourselves.  Implementation looks straightforward:
// https://lwn.net/Articles/519085/
// https://github.com/google/boringssl/blob/6ab4f0ae7f2db96d240eb61a5a8b4724e5a09b2f/crypto/cpu_arm_linux.c
#if defined(__ANDROID__) && defined(__arm__)
extern "C" __attribute__((weak)) unsigned long getauxval(unsigned long type) {
  return 0;
}
#endif

// Global reference to the base (unpatched) snapshot from the App.framework,
// set on iOS and macOS. Patches there are diffed against just the Dart
// snapshot regions of the app binary, which FileCallbacksImpl serves to the
// updater from this snapshot. It is process-global because:
// 1. The Shorebird updater library is a process-global singleton with its own
//    internal state.
// 2. The base snapshot is immutable (baked into the app) so sharing it across
//    isolate groups is safe.
//
// Note: This design doesn't support multiple engines with different base
// snapshots, but I'm not aware of any use cases for that.
static fml::RefPtr<const DartSnapshot> vm_snapshot;
static std::mutex vm_snapshot_mutex;
#if SHOREBIRD_MIXED_MODE && SHOREBIRD_SECURITY_HARDENED
// The synchronous Rust host probe pins this attempt's image before hashing.
// A new attempt must never read the previous engine's baseline during init.
static thread_local const fml::RefPtr<const DartSnapshot>* pending_snapshot;
#endif

#if SHOREBIRD_USE_INTERPRETER
fml::RefPtr<const DartSnapshot> PinBaseSnapshot(Settings& settings) {
  // The VM resolve path is patch-blind and does not report a launch before a
  // Shell exists. VM and isolate symbols now refer to the same data/text pair.
  Settings snapshot_settings = settings;
  // This private init stage grants only resolution of the packaged host.
  // The dynamic-patch guard remains in the launch settings.
  snapshot_settings.shorebird_boot_refused = false;
  snapshot_settings.shorebird_allow_interpreter_operations = {};
  const auto snapshot = DartSnapshot::VMSnapshotFromSettings(snapshot_settings);
  if (!snapshot) {
    FML_LOG(ERROR) << "Shorebird updater: failed to resolve base snapshot";
    return nullptr;
  }

  const intptr_t data_size = Dart_SnapshotDataSize(snapshot->GetDataMapping());
  const intptr_t instructions_size =
      Dart_SnapshotInstrSize(snapshot->GetInstructionsMapping());
  if (data_size <= 0 || instructions_size <= 0) {
    return nullptr;
  }
#if SHOREBIRD_SECURITY_HARDENED
  const auto native_identity =
      shorebird::ImageSourceIdentity(
          'B', fml::NonOwnedMapping(snapshot->GetDataMapping(), data_size)) +
      shorebird::ImageSourceIdentity(
          'I', fml::NonOwnedMapping(snapshot->GetInstructionsMapping(),
                                    instructions_size));
  settings.shorebird_interpreter_base_identity += native_identity;
  auto make_mapping = [snapshot](const uint8_t* bytes) {
    return [snapshot, bytes]() {
      return std::make_unique<fml::NonOwnedMapping>(
          bytes, 0, [snapshot](const uint8_t*, size_t) {});
    };
  };
  settings.vm_snapshot_data = make_mapping(snapshot->GetDataMapping());
  settings.vm_snapshot_instr = make_mapping(snapshot->GetInstructionsMapping());
  settings.isolate_snapshot_data = settings.vm_snapshot_data;
  settings.isolate_snapshot_instr = settings.vm_snapshot_instr;
  settings.shorebird_strict_snapshot_callbacks = true;
#endif
  return snapshot;
}
#endif  // SHOREBIRD_USE_INTERPRETER

class FileCallbacksImpl {
 public:
  static void* Open();
  static uintptr_t Read(void* file, uint8_t* buffer, uintptr_t length);
  static int64_t Seek(void* file, int64_t offset, int32_t whence);
  static void Close(void* file);
};

shorebird::FileCallbacks ShorebirdFileCallbacks() {
  return {
      .open = FileCallbacksImpl::Open,
      .read = FileCallbacksImpl::Read,
      .seek = FileCallbacksImpl::Seek,
      .close = FileCallbacksImpl::Close,
  };
}

namespace {
std::string HostPlatform() {
#if FML_OS_IOS
  return "ios";
#elif FML_OS_MACOSX
  return "macos";
#elif FML_OS_ANDROID
  return "android";
#elif FML_OS_WIN
  return "windows";
#else
  return "linux";
#endif
}
std::optional<shorebird::InterpreterPatchTarget> MacInterpreterTarget() {
#if FML_ARCH_CPU_ARM64
  return shorebird::InterpreterPatchTarget::kMacOSArm64;
#elif FML_ARCH_CPU_X86_64
  return shorebird::InterpreterPatchTarget::kMacOSX64;
#else
  return std::nullopt;
#endif
}

bool AllowShorebirdOperation(const shorebird::CheckedStartupAttempt& attempt) {
  return shorebird::Updater::Instance().AllowsStartupWork(attempt);
}

std::string FindLegacyPatch(const shorebird::CheckedStartupAttempt& attempt) {
  auto& updater = shorebird::Updater::Instance();
  if (!updater.AllowsStartupWork(attempt)) {
    return {};
  }
  updater.ValidateNextBootPatch();
  return updater.AllowsStartupWork(attempt) ? updater.NextBootPatchPath() : "";
}

bool PinInterpreterBase(Settings& settings) {
#if SHOREBIRD_SECURITY_HARDENED
  if (!shorebird::Updater::Instance().EnforcesInstalledPolicy()) {
    return true;
  }
  const auto attempt = settings.shorebird_startup_attempt;
  settings.shorebird_allow_interpreter_operations = [attempt] {
    return AllowShorebirdOperation(attempt);
  };
  settings.shorebird_commit_interpreter_source =
      [attempt](const shorebird::InterpreterPatchConfig* patch,
                const std::string& base_identity) {
        auto& updater = shorebird::Updater::Instance();
        if (!patch) {
          return updater.CommitStartupSource(attempt, true, base_identity);
        }
        if (patch->UsesPreparedSelection()) {
          if (!patch->owned_artifact) {
            return false;
          }
          return updater.CommitStartupSource(
              attempt, false,
              shorebird::PreparedSourceIdentity(patch->selection_id) +
                  shorebird::ImageSourceIdentity('P', *patch->owned_artifact)
                      .substr(1));
        }
        return patch->owned_artifact &&
               updater.CommitStartupSource(
                   attempt, false,
                   shorebird::ImageSourceIdentity('P', *patch->owned_artifact));
      };
  if (!settings.shorebird_interpreter_replacement_base) {
    return true;
  }
  auto base = std::make_shared<shorebird::InterpreterReplacementBaseConfig>(
      *settings.shorebird_interpreter_replacement_base);
  base->owned_artifact = shorebird::LoadOwnedInterpreterArtifact(base->path);
  std::string error;
  if (!base->owned_artifact || !shorebird::ValidateInterpreterReplacementBase(
                                   *base, *base->owned_artifact, &error)) {
    return false;
  }
  settings.shorebird_interpreter_base_identity =
      shorebird::ImageSourceIdentity('B', *base->owned_artifact);
  settings.shorebird_interpreter_replacement_base = std::move(base);
#endif
  return true;
}

std::shared_ptr<const shorebird::InterpreterPatchConfig> PinInterpreterPatch(
    std::shared_ptr<const shorebird::InterpreterPatchConfig> config,
    [[maybe_unused]] const shorebird::CheckedStartupAttempt& attempt) {
#if SHOREBIRD_SECURITY_HARDENED
  if (!shorebird::Updater::Instance().EnforcesInstalledPolicy()) {
    return config;
  }
  if (config && AllowShorebirdOperation(attempt)) {
    auto patch = std::make_shared<shorebird::InterpreterPatchConfig>(*config);
    if (!patch->UsesPreparedSelection()) {
      patch->owned_artifact =
          shorebird::LoadOwnedInterpreterArtifact(patch->path);
      patch->owned_artifact_read_failed = !patch->owned_artifact;
    }
    return patch;
  }
  return nullptr;
#else
  return config;
#endif
}

void BindInterpreterOperations(Settings& settings) {
  auto& updater = shorebird::Updater::Instance();
  const auto attempt = settings.shorebird_startup_attempt;
  const bool hardened = updater.EnforcesInstalledPolicy();
  settings.shorebird_bind_interpreter_operations =
      [attempt, hardened](shorebird::InterpreterPatchConfig& patch) {
        if (patch.UsesPreparedSelection()) {
          patch.begin_boot_source = [attempt, id = patch.selection_id] {
            return shorebird::Updater::Instance().BeginBootSource(id, attempt);
          };
          if (hardened) {
            patch.abort_boot_source = [id = patch.selection_id](bool invalid) {
              auto& updater = shorebird::Updater::Instance();
              return invalid ? updater.AbortInvalidBootSource(id)
                             : updater.AbortBootSource(id);
            };
          }
        }
        if (patch.selection_protocol == 3) {
          patch.resolve_installation_key =
              [attempt, id = patch.selection_id](
                  const shorebird::InterpreterArtifactDigest& digest,
                  std::string_view key_id, uint8_t* out) {
                if (!out) {
                  return false;
                }
                auto& updater = shorebird::Updater::Instance();
                if (!updater.AllowsStartupWork(attempt) ||
                    !updater.ResolveInterpreterKeyV3(id, digest.data(),
                                                     key_id, out)) {
                  return false;
                }
                if (!updater.AllowsStartupWork(attempt)) {
                  OPENSSL_cleanse(out, 32);
                  return false;
                }
                return true;
              };
        }
        patch.allow_operation = [attempt] {
          return AllowShorebirdOperation(attempt);
        };
        if (hardened && !patch.UsesPreparedSelection() && patch.owned_artifact) {
          const auto identity =
              shorebird::ImageSourceIdentity('P', *patch.owned_artifact);
          patch.allow_operation = [attempt, identity] {
            auto& updater = shorebird::Updater::Instance();
            return updater.AllowsStartupWork(attempt) &&
                   updater.ValidatePatchSource(identity) &&
                   updater.AllowsStartupWork(attempt);
          };
          patch.abort_boot_source = [attempt, identity,
                                     path = patch.path](bool invalid) {
            auto& updater = shorebird::Updater::Instance();
            return invalid ? updater.RejectStagedPatch(identity)
                           : updater.ReportLaunchDeferred(path, attempt);
          };
        }
      };
}

bool SelectPreparedInterpreterPatch(const std::string& yaml,
                                    const std::string& version,
                                    Settings& settings,
                                    shorebird::InterpreterPatchTarget target) {
  auto& updater = shorebird::Updater::Instance();
  const auto attempt = settings.shorebird_startup_attempt;
  auto source = updater.PrepareStartupSource(attempt);
  if (!source) {
    return false;
  }
  using Kind = shorebird::PreparedBootSource::Kind;
  std::shared_ptr<const shorebird::InterpreterPatchConfig> candidate;
  if (source->kind() == Kind::kPath) {
    auto parsed = CreateInterpreterPatchConfig(
        yaml, version, source->path(),
        settings.shorebird_interpreter_replacement_base.get(), target);
    if (parsed) {
      auto patch = std::make_shared<shorebird::InterpreterPatchConfig>(*parsed);
      patch->release_version = version;
      patch->runtime_profile =
          patch->full_replacement ? "interpreter-full"
          : GetValueFromYaml(yaml, "aot_patch_structural_updates") == "true"
              ? "interpreter-structural"
              : "interpreter-body";
      patch->verified_selection_json = source->verified_selection_json();
      patch->selection_id = source->selection_id();
      patch->patch_number = source->patch_number();
      if (AllowShorebirdOperation(attempt)) {
        patch->owned_artifact =
            shorebird::LoadOwnedInterpreterArtifact(
                source->path(), patch->selection_protocol == 3
                                    ? shorebird::kMaxV3InterpreterArtifactBytes
                                    : shorebird::kMaxInterpreterArtifactBytes);
      }
      patch->owned_artifact_read_failed = !patch->owned_artifact;
      candidate = std::move(patch);
    }
    if (!candidate) {
      return false;
    }
  } else if (source->kind() != Kind::kBase) {
    return false;
  }
  if (!AllowShorebirdOperation(attempt)) {
    return false;
  }
  settings.shorebird_interpreter_begin_base = [attempt] {
    auto& updater = shorebird::Updater::Instance();
    auto source = updater.PrepareStartupSource(attempt);
    return source && source->kind() == Kind::kBase &&
           updater.BeginBootSource(source->selection_id(), attempt);
  };
  settings.shorebird_allow_interpreter_operations = [attempt] {
    return AllowShorebirdOperation(attempt);
  };
  BindInterpreterOperations(settings);
  settings.shorebird_interpreter_patch =
      shorebird::SelectInterpreterPatchForProcess(std::move(candidate));
  return true;
}
}  // namespace

/// Newer api, used by Desktop implementations.
/// Does not directly manipulate Settings.
// TODO(eseidel): Consolidate this with the other ConfigureShorebird() API.
bool ConfigureShorebird(const ShorebirdConfigArgs& args,
                        std::string& patch_path) {
  const InstalledShorebirdPolicy policy(args.shorebird_yaml);
  return ConfigureShorebird(args, policy, patch_path) ==
         shorebird::StartupResult::kAdmitted;
}

shorebird::StartupResult ConfigureShorebird(
    const ShorebirdConfigArgs& args,
    const InstalledShorebirdPolicy& policy,
    std::string& patch_path,
    bool select_legacy_patch,
    const shorebird::EstablishShorebirdHost& establish_host) {
  patch_path.clear();
  if (!policy.admitted()) {
    return policy.result();
  }
  const auto& yaml = policy.bytes();
#if !SHOREBIRD_SECURITY_HARDENED
  if (yaml.empty()) {
    return shorebird::StartupResult::kUnconfigured;
  }
#endif
  auto shorebird_updater_dir_name = "shorebird_updater";

  // Parse app id from shorebird.yaml
  std::string app_id = GetValueFromYaml(yaml, "app_id");
  if (app_id.empty()) {
    FML_LOG(ERROR) << "Shorebird updater: appid not found in shorebird.yaml";
    return RefuseShorebirdConfiguration(policy.attempt());
  }

  auto code_cache_dir = fml::paths::JoinPaths(
      {std::move(args.code_cache_path), shorebird_updater_dir_name, app_id});
  auto app_storage_dir = fml::paths::JoinPaths(
      {std::move(args.app_storage_path), shorebird_updater_dir_name, app_id});

  // Combine version and version_code into a single string.
  // We could also pass these separately through to the updater if needed.
  auto release_version = args.release_version.version;
  if (!args.release_version.build_number.empty()) {
    release_version += "+" + args.release_version.build_number;
  }

  shorebird::AppConfig config;
  config.release_version = release_version;
  config.original_libapp_paths = {args.release_app_library_path};
  config.app_storage_dir = app_storage_dir;
  config.code_cache_dir = code_cache_dir;
  config.file_callbacks = ShorebirdFileCallbacks();
  config.startup_attempt = policy.attempt();
  config.yaml_config = yaml;
  config.macos_resource = policy.macos_resource();
  config.max_native_image_bytes = args.max_native_image_bytes;
  if (!ConfigurePreparedSelection(config, args.assets_path, HostPlatform(),
                            ShorebirdHostArch())) {
    return RefuseShorebirdConfiguration(policy.attempt());
  }
#if FML_OS_LINUX || FML_OS_WIN || \
    (FML_OS_MACOSX && !FML_OS_IOS && SHOREBIRD_SECURITY_HARDENED)
  const bool native_mode = GetValueFromYaml(yaml, "aot_patch_runtime_mode") !=
                           "dart-bytecode-interpreter";
  if (native_mode &&
      shorebird::Updater::Instance().SupportsPreparedBootSources() &&
      DartVM::IsRunningPrecompiledCode()) {
    shorebird::Updater::Instance().RequirePreparedBootSource(policy.attempt());
    if (!ResolveNativePatchMaxBytes(yaml, args.max_native_image_bytes,
                                    config.max_native_image_bytes)) {
      FML_LOG(ERROR) << "Invalid native_patch_max_bytes release configuration";
      return RefuseShorebirdConfiguration(policy.attempt());
    }
  }
#endif

  // The open CLI diffs desktop patches against the complete release library.
  // Leave the snapshot callback unopened so the updater reads that same file.
  // Snapshot-region macOS diffs require a matching public CLI extractor before
  // both ends of this contract can change together.

  const auto init_result =
      InitializeWithReleaseBaseline(config, establish_host);
  if (init_result != shorebird::StartupResult::kAdmitted) {
    return init_result;
  }

  if (config.max_native_image_bytes != 0 || config.UsesPreparedSelection() ||
      !select_legacy_patch) {
    // Selection occurs at the actual loader. In particular, do not ask the
    // legacy path validator to interpret encrypted persistent state.
    return init_result;
  }

  patch_path = FindLegacyPatch(policy.attempt());

  // Launch reporting does not happen here. ResolveIsolateData in
  // runtime/dart_snapshot.cc reports the start, so a FlutterEngineGroup or
  // add-to-app host that calls ConfigureShorebird() without ever creating a
  // Shell does not record a boot that never happened. The update thread
  // starts from the Shell's launch-success report, after the boot is
  // recorded; see the Updater class comment.
  return init_result;
}

bool ConfigureShorebirdInterpreter(
    const ShorebirdConfigArgs& args,
    Settings& settings,
    const InstalledShorebirdPolicy* policy,
    const std::function<shorebird::HostReadiness(const std::string&)>&
        establish_host) {
  if (!policy) {
    const InstalledShorebirdPolicy owned_policy(args.shorebird_yaml);
    return ConfigureShorebirdInterpreter(args, settings, &owned_policy,
                                         establish_host);
  }
  settings.shorebird_interpreter_patch.reset();
  settings.shorebird_interpreter_replacement_base.reset();
  settings.shorebird_interpreter_begin_base = {};
  settings.shorebird_interpreter_base_identity.clear();
  settings.shorebird_startup_attempt = policy->attempt();
  settings.shorebird_allow_interpreter_operations = {};
  settings.shorebird_bind_interpreter_operations = {};
  settings.shorebird_commit_interpreter_source = {};
  settings.shorebird_updater_configured = false;
  if (!policy->admitted()) {
    return false;
  }
  const auto& yaml = policy->bytes();
  shorebird::SealInterpreterKeyProvider();
  const auto target = MacInterpreterTarget();
  if (!target) {
    FML_LOG(ERROR) << "Unsupported signed interpreter host architecture";
    RefuseShorebirdConfiguration(policy->attempt());
    return false;
  }
  settings.shorebird_interpreter_replacement_base =
      LoadInterpreterReplacementBaseConfig(yaml, settings.assets_path);
  const auto& base = settings.shorebird_interpreter_replacement_base;
  if (!base || !base->validation_error.empty() ||
      !PinInterpreterBase(settings)) {
    // Retain an invalid profile in Settings as well as rejecting this startup.
    // An inactive native app must never be used as an implicit fallback.
    RefuseShorebirdConfiguration(policy->attempt());
    return false;
  }
  std::string active_path;
  auto interpreter_args = args;
  interpreter_args.assets_path = settings.assets_path;
  bool host_ready = !establish_host;
  shorebird::EstablishShorebirdHost verify_host;
  if (establish_host) {
    verify_host = [&](const std::string& scope, uint8_t* fingerprint) {
      const auto readiness = establish_host(scope);
      if (readiness != shorebird::HostReadiness::kReady) {
        return readiness;
      }
      host_ready = WriteHostFingerprint(settings, fingerprint);
      return host_ready ? shorebird::HostReadiness::kReady
                        : shorebird::HostReadiness::kConfigurationRefused;
    };
  }
  const auto result =
      ConfigureShorebird(interpreter_args, *policy, active_path,
                         /*select_legacy_patch=*/false, verify_host);
  const bool initialized = result == shorebird::StartupResult::kAdmitted;
  if (!initialized) {
    if (shorebird::Updater::Instance().EnforcesInstalledPolicy() ||
        result == shorebird::StartupResult::kIntegrityRefused ||
        result == shorebird::StartupResult::kIncompatible ||
        shorebird::Updater::Instance().RequiresPreparedSelection()) {
      FML_LOG(ERROR) << "Invalid compiled release scope or checked updater "
                        "initialization failed";
      return false;
    }
  }
  if (!host_ready || !AllowShorebirdOperation(policy->attempt())) {
    return false;
  }
  settings.shorebird_updater_configured = initialized;
  auto version = args.release_version.version;
  if (!args.release_version.build_number.empty()) {
    version += "+" + args.release_version.build_number;
  }
  if (policy->requires_prepared_selection()) {
    if (!initialized ||
        !SelectPreparedInterpreterPatch(yaml, version, settings, *target)) {
      settings.shorebird_updater_configured = false;
      RefuseShorebirdConfiguration(policy->attempt());
      return false;
    }
    return true;
  }
  if (initialized) {
    active_path = FindLegacyPatch(policy->attempt());
  }
  if (!AllowShorebirdOperation(policy->attempt())) {
    settings.shorebird_updater_configured = false;
    return false;
  }
  BindInterpreterOperations(settings);
  settings.shorebird_interpreter_patch =
      shorebird::SelectInterpreterPatchForProcess(PinInterpreterPatch(
          CreateInterpreterPatchConfig(yaml, version, active_path, base.get(),
                                       *target),
          policy->attempt()));
  return true;
}

bool LoadPatchOrBase(const std::string& patch_path,
                     const std::string& base_path,
                     const std::function<bool(const std::string&)>& load) {
  if (patch_path.empty()) {
    return load(base_path);
  }
  if (load(patch_path)) {
    return true;
  }
  FML_LOG(ERROR) << "Shorebird: patch load failed, running base code from "
                 << base_path << " instead of " << patch_path;
  // The failure report marks the booting patch bad, and a patch is only
  // booting once the start is reported. Both are guarded once per process,
  // so the Shell's own start report (ResolveIsolateData) is a no-op, and its
  // success report does not record the base-code boot as the patch's. This
  // is the same sequence TryLoadFromPatch runs on iOS.
  shorebird::Updater::Instance().ReportLaunchStart();
  shorebird::Updater::Instance().ReportLaunchFailure();
  return load(base_path);
}

/// Older api used by iOS and Android, directly manipulates Settings.
// TODO(eseidel): Consolidate this with the other ConfigureShorebird() API.
shorebird::StartupResult ConfigureShorebird(
    std::string code_cache_path,
    std::string app_storage_path,
    Settings& settings,
    const std::string& shorebird_yaml,
    const std::string& version,
    const std::string& version_code,
    uint64_t max_native_image_bytes,
    const std::string* compiled_scope_json) {
  const InstalledShorebirdPolicy policy(shorebird_yaml);
  return ConfigureShorebird(
      std::move(code_cache_path), std::move(app_storage_path), settings, policy,
      version, version_code, max_native_image_bytes, compiled_scope_json);
}

shorebird::StartupResult ConfigureShorebird(
    std::string code_cache_path,
    std::string app_storage_path,
    Settings& settings,
    const InstalledShorebirdPolicy& policy,
    const std::string& version,
    const std::string& version_code,
    uint64_t max_native_image_bytes,
    const std::string* compiled_scope_json) {
  using shorebird::StartupResult;
  settings.shorebird_boot_refused = kHardenedEngine;
  settings.shorebird_updater_configured = false;
  settings.shorebird_use_prepared_native_source = false;
  settings.shorebird_interpreter_patch.reset();
  settings.shorebird_interpreter_replacement_base.reset();
  settings.shorebird_interpreter_begin_base = {};
  settings.shorebird_interpreter_base_identity.clear();
  settings.shorebird_startup_attempt = policy.attempt();
  settings.shorebird_allow_interpreter_operations = {};
  settings.shorebird_bind_interpreter_operations = {};
  settings.shorebird_commit_interpreter_source = {};
  settings.shorebird_mixed_patch_path.clear();
  if (!policy.admitted()) {
    return policy.result();
  }
  const auto& shorebird_yaml = policy.bytes();
#if !SHOREBIRD_SECURITY_HARDENED
  if (shorebird_yaml.empty()) {
    return StartupResult::kUnconfigured;
  }
#endif
  [[maybe_unused]] const bool requires_selection = policy.requires_prepared_selection();
#if FML_OS_ANDROID
  if (requires_selection && !ValidateAndroidNativeReleaseLibraryPaths(
                         settings.application_library_paths)) {
    FML_LOG(ERROR) << "Prepared selection requires the packaged original libapp.so";
    settings.shorebird_boot_refused = true;
    return RefuseShorebirdConfiguration(policy.attempt());
  }
#endif
  auto shorebird_updater_dir_name = "shorebird_updater";

  auto code_cache_dir = fml::paths::JoinPaths(
      {std::move(code_cache_path), shorebird_updater_dir_name});
  auto app_storage_dir = fml::paths::JoinPaths(
      {std::move(app_storage_path), shorebird_updater_dir_name});

  // Combine version and version_code into a single string.
  // We could also pass these separately through to the updater if needed.
  shorebird::AppConfig config;
  config.release_version = version + "+" + version_code;
  config.original_libapp_paths = settings.application_library_paths;
  config.app_storage_dir = app_storage_dir;
  config.code_cache_dir = code_cache_dir;
  config.file_callbacks = ShorebirdFileCallbacks();
  config.startup_attempt = policy.attempt();
  config.yaml_config = shorebird_yaml;
  config.max_native_image_bytes = max_native_image_bytes;
  if (!ConfigurePreparedSelection(config, settings.assets_path, HostPlatform(),
                            ShorebirdHostArch(), compiled_scope_json)) {
    settings.shorebird_boot_refused = true;
    return RefuseShorebirdConfiguration(policy.attempt());
  }
#if FML_OS_ANDROID && !SHOREBIRD_USE_INTERPRETER
  if (shorebird::Updater::Instance().SupportsPreparedBootSources() &&
      DartVM::IsRunningPrecompiledCode()) {
    shorebird::Updater::Instance().RequirePreparedBootSource(policy.attempt());
    if (!ResolveNativePatchMaxBytes(shorebird_yaml, max_native_image_bytes,
                                    config.max_native_image_bytes)) {
      FML_LOG(ERROR) << "Invalid native_patch_max_bytes release configuration";
      settings.shorebird_boot_refused = true;
      return RefuseShorebirdConfiguration(policy.attempt());
    }
  }
#endif

  if (config.ios_aot_link) {
#if SHOREBIRD_MIXED_MODE && SHOREBIRD_SECURITY_HARDENED
    if (!settings.shorebird_strict_snapshot_callbacks ||
        !settings.vm_snapshot_data || !settings.vm_snapshot_instr ||
        !DartVM::IsRunningPrecompiledCode() ||
        !ResolveNativePatchMaxBytes(shorebird_yaml, max_native_image_bytes,
                                    config.max_native_image_bytes)) {
      return RefuseShorebirdConfiguration(policy.attempt());
    }
    config.release_baseline_callbacks = config.file_callbacks;
    settings.shorebird_allow_interpreter_operations = [attempt =
                                                           policy.attempt()] {
      return AllowShorebirdOperation(attempt);
    };
#else
    settings.shorebird_boot_refused = true;
    return RefuseShorebirdConfiguration(policy.attempt());
#endif
  }
#if FML_OS_IOS
  shorebird::SealInterpreterKeyProvider();
  if (!config.ios_aot_link) {
    settings.shorebird_interpreter_replacement_base =
        LoadInterpreterReplacementBaseConfig(shorebird_yaml,
                                             settings.assets_path);
    const auto& base = settings.shorebird_interpreter_replacement_base;
    if ((base && !base->validation_error.empty()) ||
        !PinInterpreterBase(settings)) {
      settings.shorebird_boot_refused = true;
      return RefuseShorebirdConfiguration(policy.attempt());
    }
  }
#endif

  auto& updater = shorebird::Updater::Instance();
  shorebird::EstablishShorebirdHost establish_host;
#if SHOREBIRD_USE_INTERPRETER
  fml::RefPtr<const DartSnapshot> bundled_snapshot;
  establish_host = [&](const std::string&, uint8_t* fingerprint) {
    if (!updater.AllowsStartupHost(policy.attempt())) {
      return shorebird::HostReadiness::kConfigurationRefused;
    }
    bundled_snapshot = PinBaseSnapshot(settings);
    if (!bundled_snapshot) {
      return shorebird::HostReadiness::kConfigurationRefused;
    }
#if SHOREBIRD_SECURITY_HARDENED
    return WriteHostFingerprint(settings, fingerprint)
               ? shorebird::HostReadiness::kReady
               : shorebird::HostReadiness::kConfigurationRefused;
#else
    return shorebird::HostReadiness::kReady;
#endif
  };
#endif
#if SHOREBIRD_MIXED_MODE && SHOREBIRD_SECURITY_HARDENED
  const auto* previous_snapshot = std::exchange(
      pending_snapshot, config.ios_aot_link ? &bundled_snapshot : nullptr);
#endif
  const auto result = InitializeWithReleaseBaseline(config, establish_host);
#if SHOREBIRD_MIXED_MODE && SHOREBIRD_SECURITY_HARDENED
  pending_snapshot = previous_snapshot;
#endif
  if (result != StartupResult::kAdmitted) {
    settings.shorebird_boot_refused |= updater.RequiresPreparedSelection();
    return result;
  }
  settings.shorebird_boot_refused = false;
  settings.shorebird_updater_configured = true;

  // We only set the base snapshot on iOS for now.
#if SHOREBIRD_USE_INTERPRETER
  if (!bundled_snapshot) {
    settings.shorebird_boot_refused = true;
    settings.shorebird_updater_configured = false;
    return RefuseShorebirdConfiguration(policy.attempt());
  }
  {
    std::lock_guard<std::mutex> lock(vm_snapshot_mutex);
    if (!vm_snapshot) {
      vm_snapshot = std::move(bundled_snapshot);
    }
  }
#endif

  if (config.max_native_image_bytes != 0 || config.UsesPreparedSelection()) {
#if FML_OS_IOS
    if (config.ios_aot_link) {
      settings.shorebird_use_prepared_native_source = true;
      settings.shorebird_commit_bundled_source =
          [attempt = policy.attempt(),
           identity = settings.shorebird_interpreter_base_identity] {
            return shorebird::Updater::Instance().CommitStartupSource(
                attempt, true, identity);
          };
      return StartupResult::kAdmitted;
    }
    if (config.UsesPreparedSelection() &&
        !SelectPreparedInterpreterPatch(
            shorebird_yaml, config.release_version, settings,
            shorebird::InterpreterPatchTarget::kIOSArm64)) {
      settings.shorebird_boot_refused = true;
      settings.shorebird_updater_configured = false;
      return RefuseShorebirdConfiguration(policy.attempt());
    }
#endif
#if FML_OS_ANDROID
    settings.shorebird_use_prepared_native_source = true;
#endif
    // Preserve release paths for BASE; the actual loader begins the source.
    return StartupResult::kAdmitted;
  }
  std::string active_path = FindLegacyPatch(policy.attempt());
#if FML_OS_IOS
  if (!AllowShorebirdOperation(policy.attempt())) {
    settings.shorebird_boot_refused = true;
    settings.shorebird_updater_configured = false;
    return StartupResult::kIncompatible;
  }
  BindInterpreterOperations(settings);
#endif
  if (!active_path.empty()) {
    FML_LOG(INFO) << "Shorebird updater: active path: " << active_path;

#if FML_OS_IOS && SHOREBIRD_MIXED_MODE && !SHOREBIRD_SECURITY_HARDENED
    // A linked AOT patch (vmcode v1). The updater has verified its signed hash
    // over the whole file and its header against this release; the engine
    // checks the release text hash again against the mapped release and runs
    // the release if the patch does not load or link (runtime/shorebird/
    // mixed_patch.h).
    const std::string kVmcodeSuffix = ".vmcode";
    if (active_path.size() > kVmcodeSuffix.size() &&
        active_path.compare(active_path.size() - kVmcodeSuffix.size(),
                            kVmcodeSuffix.size(), kVmcodeSuffix) == 0) {
      settings.shorebird_mixed_patch_path = active_path;
      settings.shorebird_interpreter_patch =
          shorebird::SelectInterpreterPatchForProcess(nullptr);
      return StartupResult::kAdmitted;
    }
#endif
#if FML_OS_IOS
    // An encrypted artifact is JSON/bytecode data, never a native image. Keep
    // the reviewed base snapshot linked and install only before its main runs.
    settings.shorebird_interpreter_patch =
        shorebird::SelectInterpreterPatchForProcess(PinInterpreterPatch(
            CreateInterpreterPatchConfig(
                shorebird_yaml, config.release_version, active_path,
                settings.shorebird_interpreter_replacement_base.get(),
                shorebird::InterpreterPatchTarget::kIOSArm64),
            policy.attempt()));
#elif SHOREBIRD_USE_INTERPRETER
    // Front-insert rather than clear. A linked patch carries only the code it
    // rewrote, and everything it linked against still executes out of the base
    // image, so the base has to stay resolvable for the life of the process.
    // SearchMapping takes the first path that resolves a symbol, so the patch
    // still wins the lookup without evicting the base.
    settings.application_library_paths.insert(
        settings.application_library_paths.begin(), active_path);
#else
    settings.application_library_paths.clear();
    settings.application_library_paths.emplace_back(active_path);
#endif
  } else {
    FML_LOG(INFO) << "Shorebird updater: no active patch.";
#if FML_OS_IOS
    settings.shorebird_interpreter_patch =
        shorebird::SelectInterpreterPatchForProcess(nullptr);
#endif
  }

#if FML_OS_IOS && SHOREBIRD_SECURITY_HARDENED
  if (!settings.shorebird_interpreter_patch &&
      !settings.shorebird_interpreter_replacement_base) {
    settings.shorebird_commit_bundled_source =
        [attempt = policy.attempt(),
         identity = settings.shorebird_interpreter_base_identity] {
          return shorebird::Updater::Instance().CommitStartupSource(
              attempt, true, identity);
        };
  }
#endif

  // Launch reporting does not happen here. ResolveIsolateData in
  // runtime/dart_snapshot.cc reports the start, so a FlutterEngineGroup or
  // add-to-app host that calls ConfigureShorebird() without ever creating a
  // Shell does not record a boot that never happened. The update thread
  // starts from the Shell's launch-success report, after the boot is
  // recorded; see the Updater class comment.
  return StartupResult::kAdmitted;
}

void* FileCallbacksImpl::Open() {
  // Only iOS sets a base snapshot. Its patches are generated from
  // just the Dart parts of the snapshot, excluding the Mach-O headers and code
  // signature, which change on every build and whenever the app is re-signed.
#if SHOREBIRD_MIXED_MODE && SHOREBIRD_SECURITY_HARDENED
  if (pending_snapshot) {
    return *pending_snapshot
               ? SnapshotsDataHandle::createForSnapshots(**pending_snapshot)
                     .release()
               : nullptr;
  }
#endif
  std::lock_guard<std::mutex> lock(vm_snapshot_mutex);
  if (!vm_snapshot) {
    return nullptr;
  }
  // vm_snapshot, not isolate_snapshot: both resolve the same symbol now, but
  // only the VM path is patch-blind, and this stream must be the unpatched
  // base.
  return SnapshotsDataHandle::createForSnapshots(*vm_snapshot).release();
}

uintptr_t FileCallbacksImpl::Read(void* file,
                                  uint8_t* buffer,
                                  uintptr_t length) {
  return reinterpret_cast<SnapshotsDataHandle*>(file)->Read(buffer, length);
}

int64_t FileCallbacksImpl::Seek(void* file, int64_t offset, int32_t whence) {
  // Currently we only support blob handles.
  return reinterpret_cast<SnapshotsDataHandle*>(file)->Seek(offset, whence);
}

void FileCallbacksImpl::Close(void* file) {
  delete reinterpret_cast<SnapshotsDataHandle*>(file);
}

}  // namespace flutter
