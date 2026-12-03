// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#ifndef FLUTTER_SHELL_PLATFORM_ANDROID_SHOREBIRD_INSTALLATION_KEY_PROVIDER_ANDROID_H_
#define FLUTTER_SHELL_PLATFORM_ANDROID_SHOREBIRD_INSTALLATION_KEY_PROVIDER_ANDROID_H_

#include <jni.h>

namespace flutter::shorebird {

// Called from the embedding's Java thread after raw signed policy admission.
void ConfigureAndroidInstallationKeyStore(JNIEnv* env, jobject context);

}  // namespace flutter::shorebird

#endif  // FLUTTER_SHELL_PLATFORM_ANDROID_SHOREBIRD_INSTALLATION_KEY_PROVIDER_ANDROID_H_
