// Copyright 2013 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef FLUTTER_RUNTIME_SHOREBIRD_MIXED_PATCH_H_
#define FLUTTER_RUNTIME_SHOREBIRD_MIXED_PATCH_H_

#include <memory>
#include <optional>
#include <string>

#include "flutter/fml/mapping.h"

namespace flutter {
namespace shorebird {

struct MixedPatchSnapshot {
  std::shared_ptr<const fml::Mapping> data;
  std::shared_ptr<const fml::Mapping> instructions;
  uint64_t linked_entries = 0;
};

#if SHOREBIRD_SECURITY_HARDENED
class PreparedBootSource;

// The updater has already committed this selection. Only its verified memory
// lease can feed the ELF loader. Failure must stop the launch.
std::optional<MixedPatchSnapshot> LoadPreparedMixedPatch(
    const PreparedBootSource& source,
    const std::shared_ptr<const fml::Mapping>& release_instructions);
#else
// Legacy and development fixtures only.
std::optional<MixedPatchSnapshot> LoadMixedPatch(
    const std::string& path,
    const std::shared_ptr<const fml::Mapping>& release_instructions);
#endif

}  // namespace shorebird
}  // namespace flutter

#endif  // FLUTTER_RUNTIME_SHOREBIRD_MIXED_PATCH_H_
