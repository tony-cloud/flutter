// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#include "flutter/shell/platform/android/shorebird_installation_key_provider_android.h"

#include <algorithm>
#include <atomic>
#include <utility>

#include "flutter/fml/platform/android/jni_util.h"
#include "flutter/fml/platform/android/scoped_java_ref.h"
#include "flutter/shell/common/shorebird/shorebird_installation_key_provider.h"

namespace flutter::shorebird {
namespace {

using fml::jni::ScopedJavaGlobalRef;
using fml::jni::ScopedJavaLocalRef;

struct StoreMethods {
  ScopedJavaGlobalRef<jobject> provider;
  jmethodID point;
  jmethodID sign;
  jmethodID read;
  jmethodID write;
  jmethodID remove;
};
std::atomic<const StoreMethods*> android_store{nullptr};

bool ClearException(JNIEnv* env) {
  if (!env->ExceptionCheck()) {
    return false;
  }
  env->ExceptionClear();
  return true;
}

template <typename T>
ScopedJavaLocalRef<T> CheckedLocal(JNIEnv* env, T object) {
  if (ClearException(env)) {
    return {};
  }
  return ScopedJavaLocalRef<T>(env, object);
}

bool ReadBytes(JNIEnv* env, jbyteArray array, uint8_t* bytes, size_t length) {
  if (!array || env->GetArrayLength(array) != static_cast<jsize>(length)) {
    return false;
  }
  env->GetByteArrayRegion(array, 0, length, reinterpret_cast<jbyte*>(bytes));
  return !ClearException(env);
}

void WipeKeyArray(JNIEnv* env, jbyteArray array) {
  if (!array) {
    return;
  }
  const jsize len = env->GetArrayLength(array);
  if (ClearException(env) || len <= 0) {
    return;
  }
  constexpr GrantKey zeros{};
  const auto chunk_max = static_cast<jsize>(zeros.size());
  for (jsize offset = 0; offset < len;) {
    const jsize chunk = std::min(chunk_max, len - offset);
    env->SetByteArrayRegion(array, offset, chunk,
                            reinterpret_cast<const jbyte*>(zeros.data()));
    if (ClearException(env)) {
      return;
    }
    offset += chunk;
  }
}

class AndroidKeyStore final : public InstallationKeyStore {
 public:
  AndroidKeyStore(const StoreMethods& methods, std::string scope)
      : methods_(methods), scope_(std::move(scope)) {}

  bool PublicPoint(bool create, InstallationPublicPoint& point) override {
    auto* env = fml::jni::AttachCurrentThread();
    if (!env) {
      return false;
    }
    auto scope = CheckedLocal(env, env->NewStringUTF(scope_.c_str()));
    if (scope.is_null()) {
      return false;
    }
    auto result = CheckedLocal(env, static_cast<jbyteArray>(env->CallObjectMethod(
        methods_.provider.obj(), methods_.point, scope.obj(),
        static_cast<jboolean>(create))));
    return ReadBytes(env, result.obj(), point.data(), point.size());
  }

  bool SignProof(std::string_view message,
                 InstallationSignature& signature) override {
    auto* env = fml::jni::AttachCurrentThread();
    if (!env) {
      return false;
    }
    auto scope = CheckedLocal(env, env->NewStringUTF(scope_.c_str()));
    if (scope.is_null()) {
      return false;
    }
    auto input = JavaBytes(env, message);
    if (input.is_null()) {
      return false;
    }
    auto result = CheckedLocal(env, static_cast<jbyteArray>(env->CallObjectMethod(
        methods_.provider.obj(), methods_.sign, scope.obj(), input.obj())));
    if (result.is_null()) {
      return false;
    }
    // DER-encoded P-256 signatures fit in 72 bytes.
    std::array<uint8_t, 72> der{};
    size_t size = env->GetArrayLength(result.obj());
    return size > 0 && size <= der.size() &&
           ReadBytes(env, result.obj(), der.data(), size) &&
           DecodeInstallationSignature(
               std::string_view(reinterpret_cast<const char*>(der.data()), size),
               signature);
  }

  bool ReadKey(const std::string& handle, GrantKey& key) override {
    auto* env = fml::jni::AttachCurrentThread();
    if (!env) {
      return false;
    }
    auto scope = CheckedLocal(env, env->NewStringUTF(scope_.c_str()));
    if (scope.is_null()) {
      return false;
    }
    auto identifier = CheckedLocal(env, env->NewStringUTF(handle.c_str()));
    if (identifier.is_null()) {
      return false;
    }
    auto result = CheckedLocal(env, static_cast<jbyteArray>(env->CallObjectMethod(
        methods_.provider.obj(), methods_.read, scope.obj(), identifier.obj())));
    if (result.is_null()) {
      return false;
    }
    const bool read = ReadBytes(env, result.obj(), key.data(), key.size());
    WipeKeyArray(env, result.obj());
    return read;
  }

  bool WriteKey(const std::string& handle, const GrantKey& key) override {
    auto* env = fml::jni::AttachCurrentThread();
    if (!env) {
      return false;
    }
    auto scope = CheckedLocal(env, env->NewStringUTF(scope_.c_str()));
    if (scope.is_null()) {
      return false;
    }
    auto identifier = CheckedLocal(env, env->NewStringUTF(handle.c_str()));
    if (identifier.is_null()) {
      return false;
    }
    auto input = JavaBytes(env, {reinterpret_cast<const char*>(key.data()),
                                 key.size()});
    if (input.is_null()) {
      return false;
    }
    const jboolean written = env->CallBooleanMethod(
        methods_.provider.obj(), methods_.write, scope.obj(), identifier.obj(), input.obj());
    const bool refused = ClearException(env);
    WipeKeyArray(env, input.obj());
    return !refused && written == JNI_TRUE;
  }

  bool DeleteKey(const std::string& handle) override {
    auto* env = fml::jni::AttachCurrentThread();
    if (!env) {
      return false;
    }
    auto scope = CheckedLocal(env, env->NewStringUTF(scope_.c_str()));
    if (scope.is_null()) {
      return false;
    }
    auto identifier = CheckedLocal(env, env->NewStringUTF(handle.c_str()));
    if (identifier.is_null()) {
      return false;
    }
    const jboolean deleted = env->CallBooleanMethod(
        methods_.provider.obj(), methods_.remove, scope.obj(), identifier.obj());
    return !ClearException(env) && deleted == JNI_TRUE;
  }

 private:
  static ScopedJavaLocalRef<jbyteArray> JavaBytes(JNIEnv* env,
                                                 std::string_view bytes) {
    auto array = CheckedLocal(env, env->NewByteArray(bytes.size()));
    if (array.is_null()) {
      return {};
    }
    env->SetByteArrayRegion(array.obj(), 0, bytes.size(),
                            reinterpret_cast<const jbyte*>(bytes.data()));
    return ClearException(env) ? ScopedJavaLocalRef<jbyteArray>()
                               : std::move(array);
  }

  const StoreMethods& methods_;
  const std::string scope_;
};

}  // namespace

void ConfigureAndroidInstallationKeyStore(JNIEnv* env, jobject context) {
  if (!context || android_store.load()) {
    return;
  }
  auto type = CheckedLocal(env, env->FindClass(
      "io/flutter/embedding/engine/shorebird/ShorebirdInstallationKeyStore"));
  if (type.is_null()) {
    return;
  }
  const auto lookup = [env, &type](const char* name, const char* signature) {
    auto method = env->GetMethodID(type.obj(), name, signature);
    return ClearException(env) ? nullptr : method;
  };
  const auto construct = lookup("<init>", "(Landroid/content/Context;)V");
  auto methods = std::make_unique<StoreMethods>();
  methods->point = lookup("publicPoint", "(Ljava/lang/String;Z)[B");
  methods->sign = lookup("signProof", "(Ljava/lang/String;[B)[B");
  methods->read = lookup("readKey", "(Ljava/lang/String;Ljava/lang/String;)[B");
  methods->write = lookup("writeKey", "(Ljava/lang/String;Ljava/lang/String;[B)Z");
  methods->remove = lookup("deleteKey", "(Ljava/lang/String;Ljava/lang/String;)Z");
  if (!construct || !methods->point || !methods->sign || !methods->read ||
      !methods->write || !methods->remove) {
    return;
  }
  const auto provider = CheckedLocal(
      env, env->NewObject(type.obj(), construct, context));
  if (provider.is_null()) {
    return;
  }
  methods->provider.Reset(env, provider.obj());
  if (ClearException(env) || methods->provider.is_null()) {
    return;
  }
  const StoreMethods* expected = nullptr;
  if (android_store.compare_exchange_strong(expected, methods.get())) {
    // The updater keeps using the attached Java store for the entire process.
    methods.release();
  }
}

std::unique_ptr<InstallationKeyStore> CreatePlatformInstallationKeyStore(
    const std::string& namespace_path) {
  const auto* methods = android_store.load();
  return methods ? std::make_unique<AndroidKeyStore>(
                       *methods, InstallationKeyScope(namespace_path))
                 : nullptr;
}

}  // namespace flutter::shorebird
