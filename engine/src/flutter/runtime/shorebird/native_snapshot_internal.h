// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef FLUTTER_RUNTIME_SHOREBIRD_NATIVE_SNAPSHOT_INTERNAL_H_
#define FLUTTER_RUNTIME_SHOREBIRD_NATIVE_SNAPSHOT_INTERNAL_H_

#include <dlfcn.h>

#include <functional>
#include <mutex>
#include <string>
#include <utility>

#include "flutter/fml/mapping.h"
#include "flutter/fml/native_library.h"

namespace flutter::shorebird::internal {

// dlsym also searches dependencies. Both symbols must belong to the selected
// image, even when a dependency exports a complete snapshot.
inline bool IsSnapshotFromImage(const fml::Mapping& data,
                                const fml::Mapping& instructions,
                                const std::string& image_identity) {
  Dl_info data_image = {};
  Dl_info instructions_image = {};
  return data.GetMapping() && instructions.GetMapping() &&
         dladdr(data.GetMapping(), &data_image) &&
         dladdr(instructions.GetMapping(), &instructions_image) &&
         data_image.dli_fbase &&
         data_image.dli_fbase == instructions_image.dli_fbase &&
         data_image.dli_fname && instructions_image.dli_fname &&
         image_identity == data_image.dli_fname &&
         image_identity == instructions_image.dli_fname;
}

class AndroidBundledSnapshot {
 public:
  AndroidBundledSnapshot(std::string path,
                         const char* data_symbol,
                         const char* instructions_symbol)
      : path_(std::move(path)),
        data_symbol_(data_symbol),
        instructions_symbol_(instructions_symbol) {}

  fml::RefPtr<fml::NativeLibrary> Library(
      const std::function<bool()>& allow_load = {}) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!library_ && (!allow_load || allow_load())) {
      auto loaded = fml::NativeLibrary::Create(path_.c_str());
      if (!loaded) {
        return nullptr;
      }
      const fml::SymbolMapping data(loaded, data_symbol_.c_str());
      const fml::SymbolMapping instructions(loaded, instructions_symbol_.c_str());
      if (IsSnapshotFromImage(data, instructions, path_)) {
        library_ = std::move(loaded);
      }
    }
    return library_;
  }

 private:
  std::string path_;
  std::string data_symbol_;
  std::string instructions_symbol_;
  std::mutex mutex_;
  fml::RefPtr<fml::NativeLibrary> library_;
};

}  // namespace flutter::shorebird::internal

#endif  // FLUTTER_RUNTIME_SHOREBIRD_NATIVE_SNAPSHOT_INTERNAL_H_
