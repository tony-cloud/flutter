// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include <cstdlib>

extern "C" {
unsigned char _kDartSnapshotData = 1;
unsigned char _kDartSnapshotText = 2;
unsigned char plainData = 3;
unsigned char plainText = 4;

// Keep libc as a dependency whose symbols dlsym can find through this image.
void* AllocateForTest() {
  return std::malloc(1);
}
}
