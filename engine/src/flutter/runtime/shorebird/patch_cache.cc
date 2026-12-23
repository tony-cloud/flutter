// Copyright 2013 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "flutter/runtime/shorebird/patch_cache.h"

#include <cstring>
#include <mutex>

#include "flutter/fml/logging.h"
#include "flutter/fml/mapping.h"
#include "flutter/runtime/shorebird/patch_mapping.h"
#include "flutter/shell/common/shorebird/updater.h"
#include "third_party/dart/runtime/include/dart_api.h"

namespace flutter {

// PatchCacheEntry implementation

std::shared_ptr<PatchCacheEntry> PatchCacheEntry::Create(
    const std::string& path) {
  // Open native patches are ordinary ELF files, even when stored with the
  // updater's .vmcode extension. The public loader does not understand the
  // proprietary linker header used by older Shorebird SDKs.
  auto elf_mapping = fml::FileMapping::CreateReadOnly(path);
  if (!elf_mapping) {
    FML_LOG(ERROR) << "Failed to map file: " << path;
    return nullptr;
  }

  constexpr uint8_t kElfMagic[] = {0x7f, 'E', 'L', 'F'};
  if (elf_mapping->GetSize() < sizeof(kElfMagic) ||
      std::memcmp(elf_mapping->GetMapping(), kElfMagic, sizeof(kElfMagic)) !=
          0) {
    FML_LOG(ERROR) << "Patch is not a public ELF snapshot: " << path;
    return nullptr;
  }

  const char* error = nullptr;
  // One data blob and one text blob. The VM isolate folded into the isolate
  // group, so the VM and isolate symbols now name the same buffers and
  // Dart_LoadELF resolves a single pair.
  const uint8_t* isolate_data = nullptr;
  const uint8_t* isolate_instrs = nullptr;

  Dart_LoadedElf* elf =
      Dart_LoadELF(path.c_str(), 0, &error, &isolate_data, &isolate_instrs);

  if (elf == nullptr) {
    FML_LOG(ERROR) << "Failed to load patch at " << path
                   << " error: " << (error != nullptr ? error : "unknown");
    return nullptr;
  }

  if (isolate_data == nullptr || isolate_instrs == nullptr) {
    FML_LOG(ERROR) << "Loaded patch ELF at " << path
                   << " is missing isolate snapshot symbols";
    Dart_UnloadELF(elf);
    return nullptr;
  }

  FML_LOG(INFO) << "Loaded patch from " << path;

  return std::shared_ptr<PatchCacheEntry>(
      new PatchCacheEntry(path, elf, isolate_data, isolate_instrs));
}

PatchCacheEntry::PatchCacheEntry(const std::string& path,
                                 Dart_LoadedElf* elf,
                                 const uint8_t* isolate_data,
                                 const uint8_t* isolate_instrs)
    : path_(path),
      elf_(elf),
      isolate_data_(isolate_data),
      isolate_instrs_(isolate_instrs) {}

PatchCacheEntry::~PatchCacheEntry() {
  if (elf_ != nullptr) {
    FML_LOG(INFO) << "Unloading patch from " << path_;
    Dart_UnloadELF(elf_);
    elf_ = nullptr;
  }
}

PatchCache& PatchCache::Instance() {
  static PatchCache instance;
  return instance;
}

std::shared_ptr<PatchCacheEntry> PatchCache::GetOrLoad(
    const std::string& path) {
  std::lock_guard<std::mutex> lock(mutex_);

  // Check if we have a cached entry that's still alive
  auto it = cache_.find(path);
  if (it != cache_.end()) {
    if (auto entry = it->second.lock()) {
      FML_LOG(INFO) << "PatchCache hit for " << path;
      return entry;
    }
    // Entry expired, remove it
    cache_.erase(it);
  }

  // Load a new entry
  auto entry = PatchCacheEntry::Create(path);
  if (entry) {
    cache_[path] = entry;  // Store weak_ptr
  }

  return entry;
}

void PatchCache::PruneExpired() {
  std::lock_guard<std::mutex> lock(mutex_);

  for (auto it = cache_.begin(); it != cache_.end();) {
    if (it->second.expired()) {
      it = cache_.erase(it);
    } else {
      ++it;
    }
  }
}

std::shared_ptr<const fml::Mapping> TryLoadFromPatch(
    const std::vector<std::string>& native_library_paths,
    PatchSymbol symbol) {
  if (native_library_paths.empty()) {
    return nullptr;
  }

  // Check if the first path is a Shorebird patch (.vmcode file)
  const auto& patch_path = native_library_paths.front();
  constexpr char kVmcodeSuffix[] = ".vmcode";
  constexpr size_t kVmcodeSuffixLen = sizeof(kVmcodeSuffix) - 1;
  const bool is_patch =
      patch_path.size() > kVmcodeSuffixLen &&
      patch_path.compare(patch_path.size() - kVmcodeSuffixLen, kVmcodeSuffixLen,
                         kVmcodeSuffix) == 0;
  if (!is_patch) {
    return nullptr;
  }

  // Load the patch using the cache.
  auto cache_entry = PatchCache::Instance().GetOrLoad(patch_path);
  if (!cache_entry) {
    // Boot the base image rather than aborting. PatchCacheEntry::Create has
    // already logged why the load failed.
    FML_LOG(ERROR) << "Shorebird: patch load failed, running base code from "
                      "the app image instead of "
                   << patch_path;
    // ReportLaunchStart already promoted this patch to current_boot, so
    // without a failure report it stays "running" in the updater's books
    // while base code executes, and the next launch retries the same patch.
    // Guarded once per process, so the second symbol lookup is a no-op.
    shorebird::Updater::Instance().ReportLaunchFailure();
    return nullptr;
  }

  std::shared_ptr<const fml::Mapping> mapping;
  if (symbol == PatchSymbol::kIsolateData) {
    FML_LOG(INFO) << "Loading isolate data from patch";
    mapping = PatchMapping::CreateIsolateData(cache_entry);
  } else {
    FML_LOG(INFO) << "Loading isolate instructions from patch";
    mapping = PatchMapping::CreateIsolateInstructions(cache_entry);
  }
  if (!mapping) {
    FML_LOG(ERROR) << "Shorebird: patch snapshot invalid, running base code "
                      "from the app image instead of "
                   << patch_path;
    shorebird::Updater::Instance().ReportLaunchFailure();
    return nullptr;
  }
  return mapping;
}

}  // namespace flutter
