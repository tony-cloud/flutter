// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef FLUTTER_SHELL_PLATFORM_EMBEDDER_SHOREBIRD_AOT_DATA_H_
#define FLUTTER_SHELL_PLATFORM_EMBEDDER_SHOREBIRD_AOT_DATA_H_

#include <cstddef>
#include <cstdint>
#include <string>

#include "flutter/shell/platform/embedder/embedder.h"

namespace flutter {
class InstalledShorebirdPolicy;
struct ShorebirdConfigArgs;
struct Settings;
}  // namespace flutter

namespace flutter::shorebird {

enum class HostReadiness : int32_t;

// First-party signed-host initializer. Copies settings synchronously before
// returning; neither args pointer is retained. No public embedder ABI changes.
FlutterEngineResult InitializeWithShorebirdInterpreter(
    size_t version,
    const FlutterRendererConfig* renderer_config,
    const FlutterProjectArgs* project_args,
    void* user_data,
    FLUTTER_API_SYMBOL(FlutterEngine) * engine_out,
    const ShorebirdConfigArgs* shorebird_args);

// Pin the signed macOS ARM64 or x64 host's symbols and configure immutable
// bytecode settings. Rejects external AOT sources; no executable patch mapping
// occurs.
bool ConfigureSignedInterpreterHost(const ShorebirdConfigArgs& args,
                                    Settings& settings,
                                    bool has_asset_override = false);
bool ConfigureSignedNativeHost(const std::string& path,
                               const std::string& signed_identity,
                               Settings& settings);

struct MacOSShorebirdPackagedPaths {
  std::string executable;
  std::string assets;
  std::string yaml;
  std::string owner;
};

MacOSShorebirdPackagedPaths ResolveMacOSShorebirdPackagedPaths(
    const std::string& application,
    const std::string& dart_bundle,
    const std::string& executable,
    const std::string& assets);

MacOSShorebirdPackagedPaths ResolveMacOSInterpreterPaths(
    const std::string& executable,
    const std::string& assets);

HostReadiness VerifyMacOSShorebirdPackagedHost(
    const MacOSShorebirdPackagedPaths& paths,
    const InstalledShorebirdPolicy& policy,
    const std::string& compiled_scope,
    std::string& identity);

// Engine-internal Linux hook; does not extend the public AOT source ABI.
// Takes ownership of fd on every path. Result ownership matches CreateAOTData.
FlutterEngineResult CreateAOTDataFromFD(int fd,
                                        uint64_t selection_id,
                                        FlutterEngineAOTData* data_out);

// Engine-internal native memory source for macOS, Windows, and Linux tests.
// Borrows authenticated immutable bytes for this call. Loaded mappings and
// Windows unwind tables are retained across engine lifetimes.
FlutterEngineResult CreateAOTDataFromMemory(const uint8_t* bytes,
                                            uint64_t length,
                                            uint64_t selection_id,
                                            FlutterEngineAOTData* data_out);

}  // namespace flutter::shorebird

#endif  // FLUTTER_SHELL_PLATFORM_EMBEDDER_SHOREBIRD_AOT_DATA_H_
