// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "flutter/shell/platform/embedder/shorebird_aot_data.h"

#include <filesystem>
#include <mutex>

#include "flutter/fml/file.h"
#include "flutter/fml/native_library.h"
#include "flutter/runtime/dart_snapshot.h"
#include "flutter/runtime/dart_vm.h"
#include "flutter/shell/common/shorebird/shorebird.h"
#include "third_party/dart/runtime/include/dart_native_api.h"

#if FML_OS_MACOSX && !FML_OS_IOS
#include <Security/Security.h>
#include <dlfcn.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <stdlib.h>
#include "flutter/fml/platform/darwin/cf_utils.h"
#endif

namespace flutter::shorebird {

#if FML_OS_MACOSX && !FML_OS_IOS
namespace {
#if SHOREBIRD_SECURITY_HARDENED
std::string CanonicalMacOSPath(const std::string& path) {
  char resolved[PATH_MAX];
  return !path.empty() && path.front() == '/' &&
                 path.find('\0') == std::string::npos &&
                 realpath(path.c_str(), resolved)
             ? std::string(resolved)
             : std::string();
}

bool IsWithinMacOSDirectory(const std::string& path,
                            const std::string& directory) {
  return !directory.empty() && path.starts_with(directory + "/");
}

std::string MacOSURLPath(CFURLRef url) {
  uint8_t path[PATH_MAX];
  return url && CFURLGetFileSystemRepresentation(url, true, path, sizeof(path))
             ? reinterpret_cast<const char*>(path)
             : "";
}

bool ValidateSealedResource(SecStaticCodeRef owner,
                            const std::filesystem::path& relative_path,
                            const std::string& bytes) {
  if (bytes.empty()) {
    return false;
  }
  fml::CFRef<CFStringRef> relative(CFStringCreateWithFileSystemRepresentation(
      kCFAllocatorDefault, relative_path.c_str()));
  fml::CFRef<CFDataRef> contents(CFDataCreateWithBytesNoCopy(
      kCFAllocatorDefault, reinterpret_cast<const uint8_t*>(bytes.data()),
      bytes.size(), kCFAllocatorNull));
  return relative && contents &&
         SecCodeValidateFileResource(owner, relative, contents,
                                     kSecCSDefaultFlags) == errSecSuccess;
}
#endif

bool PinHostSnapshots(const std::string& path,
                      Settings& settings,
                      std::string& identity) {
  auto library = fml::NativeLibrary::Create(path.c_str());
  if (!library) {
    return false;
  }
  const auto* data = library->ResolveSymbol(DartSnapshot::kVMDataSymbol);
  const auto* instructions =
      library->ResolveSymbol(DartSnapshot::kVMInstructionsSymbol);
  Dl_info data_image = {};
  Dl_info instructions_image = {};
  char expected_path[PATH_MAX];
  char image_path[PATH_MAX];
  if (!data || !instructions || !dladdr(data, &data_image) ||
      !dladdr(instructions, &instructions_image) ||
      data_image.dli_fbase != instructions_image.dli_fbase ||
      !data_image.dli_fname || !realpath(path.c_str(), expected_path) ||
      !realpath(data_image.dli_fname, image_path) ||
      std::string(expected_path) != image_path) {
    return false;
  }
  const auto data_size = Dart_SnapshotDataSize(data);
  const auto instructions_size = Dart_SnapshotInstrSize(instructions);
  if (data_size <= 0 || instructions_size <= 0) {
    return false;
  }
  identity = ImageSourceIdentity('B', fml::NonOwnedMapping(data, data_size)) +
             ImageSourceIdentity(
                 'I', fml::NonOwnedMapping(instructions, instructions_size));
  auto mapping = [library](const uint8_t* bytes) {
    return [library, bytes]() {
      return std::make_unique<fml::NonOwnedMapping>(
          bytes, 0, [library](const uint8_t*, size_t) {});
    };
  };
  settings.vm_snapshot_data = mapping(data);
  settings.vm_snapshot_instr = mapping(instructions);
  settings.isolate_snapshot_data = mapping(data);
  settings.isolate_snapshot_instr = mapping(instructions);
  settings.shorebird_strict_snapshot_callbacks = true;
  return true;
}
}  // namespace
#endif

MacOSShorebirdPackagedPaths ResolveMacOSShorebirdPackagedPaths(
    const std::string& application,
    const std::string& dart_bundle,
    const std::string& executable,
    const std::string& assets) {
#if FML_OS_MACOSX && !FML_OS_IOS && SHOREBIRD_SECURITY_HARDENED
  const auto app = CanonicalMacOSPath(application);
  const auto bundle = CanonicalMacOSPath(dart_bundle);
  if (!app.ends_with(".app") ||
      (bundle != app &&
       (!bundle.ends_with(".framework") ||
        !IsWithinMacOSDirectory(bundle, app + "/Contents/Frameworks")))) {
    return {};
  }
  MacOSShorebirdPackagedPaths paths;
  paths.owner = bundle;
  const auto assets_path = CanonicalMacOSPath(assets);
  if (IsWithinMacOSDirectory(assets_path, bundle)) {
    auto yaml = CanonicalMacOSPath(
        (std::filesystem::path(assets_path) / "shorebird.yaml").string());
    if (IsWithinMacOSDirectory(yaml, assets_path) && fml::IsFile(yaml)) {
      paths.yaml = std::move(yaml);
    }
    paths.assets = assets_path;
  }
  auto executable_path = CanonicalMacOSPath(executable);
  if (IsWithinMacOSDirectory(executable_path, bundle) &&
      fml::IsFile(executable_path)) {
    paths.executable = std::move(executable_path);
  }
  return paths;
#else
  return {};
#endif
}

MacOSShorebirdPackagedPaths ResolveMacOSInterpreterPaths(
    const std::string& executable,
    const std::string& assets) {
#if FML_OS_MACOSX && !FML_OS_IOS && SHOREBIRD_SECURITY_HARDENED
  char running_path[PATH_MAX];
  uint32_t length = sizeof(running_path);
  if (_NSGetExecutablePath(running_path, &length) != 0) {
    return {};
  }
  const auto running = CanonicalMacOSPath(running_path);
  const auto macos = std::filesystem::path(running).parent_path();
  const auto contents = macos.parent_path();
  const auto app = contents.parent_path();
  if (macos.filename() != "MacOS" || contents.filename() != "Contents" ||
      app.extension() != ".app") {
    return {};
  }
  const auto host = CanonicalMacOSPath(executable);
  if (host.empty()) {
    return {};
  }
  auto bundle = app;
  if (host != running) {
    bundle = std::filesystem::path(host).parent_path();
    while (bundle != bundle.root_path() && bundle.extension() != ".framework") {
      bundle = bundle.parent_path();
    }
  }
  return ResolveMacOSShorebirdPackagedPaths(app.string(), bundle.string(), host,
                                            assets);
#else
  return {};
#endif
}

HostReadiness VerifyMacOSShorebirdPackagedHost(
    const MacOSShorebirdPackagedPaths& paths,
    const InstalledShorebirdPolicy& policy,
    const std::string& compiled_scope,
    std::string& identity) {
#if FML_OS_MACOSX && !FML_OS_IOS && SHOREBIRD_SECURITY_HARDENED
  if (!policy.admitted() || paths.executable.empty() || paths.yaml.empty() ||
      paths.owner.empty() || !fml::IsFile(paths.executable)) {
    return HostReadiness::kConfigurationRefused;
  }
  const auto trust = GetValueFromYaml(policy.bytes(), "deployment_trust");
  if (trust == "development-fixture") {
    // Rust admits this declaration only in compiled development engines.
    const auto executable = fml::FileMapping::CreateReadOnly(paths.executable);
    if (!executable) {
      return HostReadiness::kConfigurationRefused;
    }
    identity = ImageSourceIdentity('M', *executable);
    return identity.empty() ? HostReadiness::kConfigurationRefused
                            : HostReadiness::kReady;
  }
  if (trust != "macos-team") {
    return HostReadiness::kConfigurationRefused;
  }

  fml::CFRef<CFURLRef> owner_url(CFURLCreateFromFileSystemRepresentation(
      kCFAllocatorDefault, reinterpret_cast<const uint8_t*>(paths.owner.data()),
      paths.owner.size(), true));
  SecStaticCodeRef owner_ref = nullptr;
  if (!owner_url || SecStaticCodeCreateWithPath(owner_url, kSecCSDefaultFlags,
                                                &owner_ref) != errSecSuccess) {
    return HostReadiness::kIdentityUnavailable;
  }
  fml::CFRef<SecStaticCodeRef> owner(owner_ref);
  constexpr auto flags =
      kSecCSStrictValidate | kSecCSCheckNestedCode | kSecCSRestrictSymlinks;
  if (!owner) {
    return HostReadiness::kIdentityUnavailable;
  }
  if (SecStaticCodeCheckValidity(owner, flags, nullptr) != errSecSuccess) {
    return HostReadiness::kIdentityMismatch;
  }
  CFDictionaryRef info_ref = nullptr;
  if (SecCodeCopySigningInformation(owner, kSecCSSigningInformation,
                                    &info_ref) != errSecSuccess) {
    return HostReadiness::kIdentityUnavailable;
  }
  fml::CFRef<CFDictionaryRef> info(info_ref);
  if (!info) {
    return HostReadiness::kIdentityUnavailable;
  }
  const auto main = CFDictionaryGetValue(info, kSecCodeInfoMainExecutable);
  const auto code_hash = CFDictionaryGetValue(info, kSecCodeInfoUnique);
  if (!main || CFGetTypeID(main) != CFURLGetTypeID() || !code_hash ||
      CFGetTypeID(code_hash) != CFDataGetTypeID()) {
    return HostReadiness::kIdentityUnavailable;
  }
  if (CanonicalMacOSPath(MacOSURLPath(static_cast<CFURLRef>(main))) !=
      paths.executable) {
    return HostReadiness::kIdentityMismatch;
  }

  fml::CFRef<CFBundleRef> bundle(
      CFBundleCreate(kCFAllocatorDefault, owner_url));
  if (!bundle) {
    return HostReadiness::kIdentityUnavailable;
  }
  fml::CFRef<CFURLRef> resource_base(
      CFBundleCopySupportFilesDirectoryURL(bundle));
  fml::CFRef<CFURLRef> resource_directory(
      CFBundleCopyResourcesDirectoryURL(bundle));
  const auto logical_base = MacOSURLPath(resource_base);
  const auto logical_resources = MacOSURLPath(resource_directory);
  const auto base = CanonicalMacOSPath(logical_base);
  const auto resources = CanonicalMacOSPath(logical_resources);
  if (base.empty() || resources.empty()) {
    return HostReadiness::kIdentityUnavailable;
  }
  const auto assets = std::filesystem::path(paths.assets);
  if ((base != paths.owner && !IsWithinMacOSDirectory(base, paths.owner)) ||
      !IsWithinMacOSDirectory(logical_resources, logical_base) ||
      !IsWithinMacOSDirectory(resources, base) ||
      !IsWithinMacOSDirectory(paths.assets, resources) ||
      paths.yaml != (assets / "shorebird.yaml").string()) {
    return HostReadiness::kIdentityMismatch;
  }
  // A versioned framework seals Resources/... even when the installed files
  // resolve through that directory to Versions/Current/Resources/....
  const auto sealed_assets =
      std::filesystem::path(logical_resources.substr(logical_base.size() + 1)) /
      paths.assets.substr(resources.size() + 1);
  if (!ValidateSealedResource(owner, sealed_assets / "shorebird.yaml",
                              policy.bytes())) {
    return HostReadiness::kIdentityMismatch;
  }
  if (!compiled_scope.empty()) {
    const auto scope_name = ReleaseScopeAssetName("macos", ShorebirdHostArch());
    const auto scope = (assets / scope_name).string();
    const auto scope_path = CanonicalMacOSPath(scope);
    if (scope_name.empty() || scope_path.empty()) {
      return HostReadiness::kConfigurationRefused;
    }
    if (scope_path != scope) {
      return HostReadiness::kIdentityMismatch;
    }
    if (!ValidateSealedResource(owner, sealed_assets / scope_name,
                                compiled_scope)) {
      return HostReadiness::kConfigurationRefused;
    }
  }
  const auto cdhash = static_cast<CFDataRef>(code_hash);
  const auto count = CFDataGetLength(cdhash);
  if (count <= 0) {
    return HostReadiness::kIdentityUnavailable;
  }
  identity = "M";
  identity.append(reinterpret_cast<const char*>(CFDataGetBytePtr(cdhash)),
                  count);
  return HostReadiness::kReady;
#else
  return HostReadiness::kConfigurationRefused;
#endif
}

bool ConfigureSignedNativeHost(const std::string& path,
                               const std::string& signed_identity,
                               Settings& settings) {
#if FML_OS_MACOSX && !FML_OS_IOS
  struct LoadedHost {
    std::string path;
    std::string signed_identity;
    std::string source_identity;
    Settings snapshots;
  };
  static std::mutex native_host_mutex;
  static std::shared_ptr<const LoadedHost> native_host;
  auto& updater = Updater::Instance();
  const auto attempt = settings.shorebird_startup_attempt;
  auto use = [&](const LoadedHost& host) {
    settings.vm_snapshot_data = host.snapshots.vm_snapshot_data;
    settings.vm_snapshot_instr = host.snapshots.vm_snapshot_instr;
    settings.isolate_snapshot_data = host.snapshots.isolate_snapshot_data;
    settings.isolate_snapshot_instr = host.snapshots.isolate_snapshot_instr;
    settings.shorebird_strict_snapshot_callbacks = true;
  };
  if (path.empty() || signed_identity.size() < 2 ||
      signed_identity.size() > 33 || signed_identity.front() != 'M') {
    return false;
  }
  std::shared_ptr<const LoadedHost> loaded;
  {
    std::lock_guard<std::mutex> lock(native_host_mutex);
    loaded = native_host;
  }
  if (loaded) {
    if (loaded->path != path || loaded->signed_identity != signed_identity ||
        !updater.CommitStartupSource(attempt, true, loaded->source_identity)) {
      return false;
    }
    use(*loaded);
    return true;
  }
  auto observed = std::make_shared<LoadedHost>();
  observed->path = path;
  observed->signed_identity = signed_identity;
  std::string mapped_identity;
  // Stage the already verified Mach-O before committing the exact snapshots.
  // The snapshot callbacks remain local until the updater grants that source.
  if (!updater.AllowsStartupWork(attempt) ||
      !PinHostSnapshots(path, observed->snapshots, mapped_identity) ||
      mapped_identity.size() != 66) {
    return false;
  }
  observed->source_identity = mapped_identity + signed_identity;
  if (!updater.CommitStartupSource(attempt, true, observed->source_identity)) {
    return false;
  }
  {
    std::lock_guard<std::mutex> lock(native_host_mutex);
    if (!native_host) {
      native_host = observed;
    }
    loaded = native_host;
  }
  if (loaded->path != path || loaded->signed_identity != signed_identity ||
      loaded->source_identity != observed->source_identity) {
    return false;
  }
  use(*loaded);
  return true;
#else
  return false;
#endif
}

bool ConfigureSignedInterpreterHost(const ShorebirdConfigArgs& args,
                                    Settings& settings,
                                    bool has_asset_override) {
  if (!args.installed_policy) {
#if FML_OS_MACOSX && !FML_OS_IOS && SHOREBIRD_SECURITY_HARDENED
    const auto paths = ResolveMacOSInterpreterPaths(
        args.release_app_library_path, settings.assets_path);
    const InstalledShorebirdPolicy policy(
        args.shorebird_yaml,
        MacOSPolicyResource{paths.owner, paths.executable, paths.yaml});
#else
    const InstalledShorebirdPolicy policy(args.shorebird_yaml);
#endif
    auto admitted = args;
    admitted.installed_policy = &policy;
    return ConfigureSignedInterpreterHost(admitted, settings,
                                          has_asset_override);
  }
  if (!args.installed_policy->admitted()) {
    return false;
  }
#if FML_OS_MACOSX && !FML_OS_IOS && (FML_ARCH_CPU_ARM64 || FML_ARCH_CPU_X86_64)
  // Full replacement can execute only the reviewed, signed host's snapshot.
  // Reject user-supplied snapshot buffers, ELF data and command-line overrides.
  if (has_asset_override || !flutter::DartVM::IsRunningPrecompiledCode() ||
      args.release_app_library_path.empty() || settings.vm_snapshot_data ||
      settings.vm_snapshot_instr || settings.isolate_snapshot_data ||
      settings.isolate_snapshot_instr ||
      !settings.vm_snapshot_data_path.empty() ||
      !settings.vm_snapshot_instr_path.empty() ||
      !settings.isolate_snapshot_data_path.empty() ||
      !settings.isolate_snapshot_instr_path.empty() ||
      !settings.application_library_paths.empty() ||
      !settings.vmservice_snapshot_library_path.empty()) {
    RefuseShorebirdConfiguration(args.installed_policy->attempt());
    return false;
  }
  Settings attempt = settings;
  auto packaged = args;
#if SHOREBIRD_SECURITY_HARDENED
  const auto paths = ResolveMacOSInterpreterPaths(args.release_app_library_path,
                                                  settings.assets_path);
  const MacOSPolicyResource resource{paths.owner, paths.executable, paths.yaml};
  if (paths.executable.empty() || paths.yaml.empty() ||
      args.installed_policy->macos_resource() != resource ||
      (!args.assets_path.empty() &&
       CanonicalMacOSPath(args.assets_path) != paths.assets)) {
    RefuseShorebirdConfiguration(args.installed_policy->attempt());
    return false;
  }
  packaged.release_app_library_path = paths.executable;
  attempt.assets_path = paths.assets;
  packaged.assets_path = attempt.assets_path;
#endif
  const auto establish_host = [&](const std::string& scope) {
    std::string host_identity;
#if SHOREBIRD_SECURITY_HARDENED
    std::string signed_identity;
    const auto readiness = VerifyMacOSShorebirdPackagedHost(
        paths, *args.installed_policy, scope, signed_identity);
    if (readiness != HostReadiness::kReady) {
      return readiness;
    }
    attempt.shorebird_interpreter_base_identity += signed_identity;
#endif
    if (!Updater::Instance().AllowsStartupHost(
            args.installed_policy->attempt()) ||
        !PinHostSnapshots(packaged.release_app_library_path, attempt,
                          host_identity)) {
      return HostReadiness::kConfigurationRefused;
    }
    attempt.shorebird_interpreter_base_identity += host_identity;
    attempt.application_library_paths = {packaged.release_app_library_path};
    return HostReadiness::kReady;
  };
  if (!flutter::ConfigureShorebirdInterpreter(
          packaged, attempt, args.installed_policy, establish_host)) {
    return false;
  }
  settings = std::move(attempt);
  return true;
#else
  // Never fall through on unsupported hosts to native ELF loading, JIT, or
  // an inactive application snapshot.
  RefuseShorebirdConfiguration(args.installed_policy->attempt());
  return false;
#endif
}

}  // namespace flutter::shorebird
