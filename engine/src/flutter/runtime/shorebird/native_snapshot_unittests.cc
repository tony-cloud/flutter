// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Run from engine/src on macOS with an absolute scratch directory in OUT.
//   dir=flutter/runtime/shorebird
//   c++ -dynamiclib "$dir/native_snapshot_fixture.cc" -o "$OUT/fixture.dylib"
//   c++ -std=c++20 -I. -Wl,-dead_strip "$dir/native_snapshot_unittests.cc" \
//     flutter/fml/{mapping,logging,log_settings,log_settings_state}.cc \
//     flutter/fml/platform/posix/{mapping_posix,native_library_posix}.cc \
//     -o "$OUT/test"
//   "$OUT/test" "$OUT/fixture.dylib"

#include "flutter/runtime/shorebird/native_snapshot_internal.h"

#include <cassert>

using flutter::shorebird::internal::AndroidBundledSnapshot;
using flutter::shorebird::internal::IsSnapshotFromImage;

int main(int argc, char** argv) {
  assert(argc == 2);
  const std::string path = argv[1];
  AndroidBundledSnapshot bundled(path, "kDartSnapshotData", "kDartSnapshotText");
  assert(!bundled.Library([] { return false; }));
  auto library = bundled.Library();
  assert(library);
  assert(!library->ResolveSymbol("kDartSnapshotData"));
  assert(!library->ResolveSymbol("kDartSnapshotText"));
  assert(bundled.Library([] { return false; }).get() == library.get());

  const fml::SymbolMapping data(library, "kDartSnapshotData");
  const fml::SymbolMapping text(library, "kDartSnapshotText");
  assert(*data.GetMapping() == 1 && *text.GetMapping() == 2);
  assert(!IsSnapshotFromImage(data, text, path + ".other"));
  assert(AndroidBundledSnapshot(path, "plainData", "plainText").Library());
  assert(!AndroidBundledSnapshot(path, "missing", "plainText").Library());
  assert(!AndroidBundledSnapshot(path, "plainData", "missing").Library());

  // Confirm that these names really resolve before testing origin rejection.
  assert(library->ResolveSymbol("malloc") && library->ResolveSymbol("free"));
  assert(!AndroidBundledSnapshot(path, "plainData", "malloc").Library());
  assert(!AndroidBundledSnapshot(path, "malloc", "plainText").Library());
  assert(!AndroidBundledSnapshot(path, "malloc", "free").Library());
  return 0;
}
