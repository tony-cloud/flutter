// Copyright 2013 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#define FML_USED_ON_EMBEDDER

#include <android/log.h>
#include <sys/system_properties.h>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

#include "common/settings.h"
#include "flutter/fml/command_line.h"
#include "flutter/fml/file.h"
#include "flutter/fml/logging.h"
#include "flutter/fml/message_loop.h"
#include "flutter/fml/paths.h"
#include "flutter/fml/platform/android/jni_util.h"
#include "flutter/fml/platform/android/paths_android.h"
#include "flutter/lib/ui/plugins/callback_cache.h"
#include "flutter/runtime/dart_vm.h"
#include "flutter/runtime/shorebird/native_snapshot.h"  // nogncheck
#include "flutter/shell/common/shorebird/shorebird.h"
#include "flutter/shell/common/switches.h"
#include "flutter/shell/platform/android/android_context_vk_impeller.h"
#include "flutter/shell/platform/android/android_rendering_selector.h"
#include "flutter/shell/platform/android/context/android_context.h"
#include "flutter/shell/platform/android/flutter_main.h"
#include "flutter/shell/platform/android/shorebird_installation_key_provider_android.h"
#include "flutter/shell/platform/android/shorebird_release_scope.h"
#include "impeller/base/validation.h"
#include "impeller/toolkit/android/proc_table.h"
#include "txt/platform.h"

namespace flutter {

constexpr int kMinimumAndroidApiLevelForImpeller = 29;

extern "C" {
#if FLUTTER_RUNTIME_MODE == FLUTTER_RUNTIME_MODE_DEBUG
// Used for debugging dart:* sources.
extern const uint8_t kPlatformStrongDill[];
extern const intptr_t kPlatformStrongDillSize;
#endif
}

namespace {

fml::jni::ScopedJavaGlobalRef<jclass>* g_flutter_jni_class = nullptr;

// Workaround for crashes in Vivante GL driver on Android.
//
// See:
//   * https://github.com/flutter/flutter/issues/167850
//   * http://crbug.com/141785
#ifdef FML_OS_ANDROID
bool IsVivante() {
  char product_model[PROP_VALUE_MAX];
  __system_property_get("ro.hardware.egl", product_model);
  return strcmp(product_model, "VIVANTE") == 0;
}
#else
bool IsVivante() {
  return false;
}
#endif  // FML_OS_ANDROID

}  // anonymous namespace

FlutterMain::FlutterMain(const flutter::Settings& settings,
                         flutter::AndroidRenderingAPI android_rendering_api,
                         ShorebirdStartup shorebird_startup)
    : settings_(settings),
      shorebird_startup_(std::move(shorebird_startup)),
      android_rendering_api_(android_rendering_api) {}

FlutterMain::~FlutterMain() = default;

static std::unique_ptr<FlutterMain> g_flutter_main;

FlutterMain& FlutterMain::Get() {
  FML_CHECK(g_flutter_main) << "ensureInitializationComplete must have already "
                               "been called.";
  return *g_flutter_main;
}

const flutter::Settings& FlutterMain::GetSettings() const {
  return settings_;
}

flutter::Settings FlutterMain::GetSettingsForLaunch() const {
  auto settings = settings_;
  const auto& inputs = shorebird_startup_;
  if (!inputs.enabled) {
    return settings;
  }
  const InstalledShorebirdPolicy policy(inputs.installed_policy);
#if SHOREBIRD_SECURITY_HARDENED
  if (!policy.admitted()) {
#if !SHOREBIRD_USE_INTERPRETER
    settings.shorebird_boot_refused =
        policy.result() != shorebird::StartupResult::kIntegrityRefused ||
        !DartVM::IsRunningPrecompiledCode() ||
        !shorebird::ConfigureAndroidBundledSnapshot(
            settings, inputs.installed_aot_path, true) ||
        !settings.shorebird_commit_bundled_source();
#else
    settings.shorebird_boot_refused = true;
#endif
    return settings;
  }
#endif

#if SHOREBIRD_SECURITY_HARDENED && !SHOREBIRD_USE_INTERPRETER
  if (DartVM::IsRunningPrecompiledCode() &&
      (inputs.installed_native_library_dir.empty() ||
       settings.application_library_paths !=
           std::vector<std::string>{
               "libapp.so",
               fml::paths::JoinPaths(
                   {inputs.installed_native_library_dir, "libapp.so"})})) {
    settings.shorebird_boot_refused = true;
    RefuseShorebirdConfiguration(policy.attempt());
    return settings;
  }
#endif
  const auto* compiled_scope =
      policy.requires_prepared_selection() ? &inputs.compiled_scope : nullptr;
  [[maybe_unused]] const auto startup = ConfigureShorebird(
      inputs.code_cache_path, inputs.app_storage_path, settings, policy,
      inputs.version, inputs.version_code, 0, compiled_scope);
#if SHOREBIRD_SECURITY_HARDENED && !SHOREBIRD_USE_INTERPRETER
  if (startup == shorebird::StartupResult::kAdmitted &&
      DartVM::IsRunningPrecompiledCode() &&
      !shorebird::ConfigureAndroidBundledSnapshot(
          settings, inputs.installed_aot_path, false)) {
    settings.shorebird_boot_refused = true;
    settings.shorebird_updater_configured = false;
    RefuseShorebirdConfiguration(policy.attempt());
  }
#endif
  return settings;
}

flutter::AndroidRenderingAPI FlutterMain::GetAndroidRenderingAPI() {
  return android_rendering_api_;
}

void FlutterMain::Init(JNIEnv* env,
                       jclass clazz,
                       jobject context,
                       jobjectArray jargs,
                       jstring kernelPath,
                       jstring appStoragePath,
                       jstring engineCachesPath,
                       jbyteArray shorebirdYaml,
                       jbyteArray signerDigests,
                       jstring installedAotPath,
                       jstring installedNativeLibraryDir,
                       jstring version,
                       jstring versionCode,
                       jlong initTimeMillis,
                       jint api_level) {
  std::vector<std::string> args;
  args.push_back("flutter");
  for (auto& arg : fml::jni::StringArrayToVector(env, jargs)) {
    args.push_back(std::move(arg));
  }
  auto command_line = fml::CommandLineFromIterators(args.begin(), args.end());

  auto settings = SettingsFromCommandLine(command_line, true);

  // Turn systracing on if ATrace_isEnabled is true and the user did not already
  // request systracing
  if (!settings.trace_systrace) {
    settings.trace_systrace =
        impeller::android::GetProcTable().TraceIsEnabled();
    if (settings.trace_systrace) {
      __android_log_print(
          ANDROID_LOG_INFO, "Flutter",
          "ATrace was enabled at startup. Flutter and Dart "
          "tracing will be forwarded to systrace and will not show up in "
          "Dart DevTools.");
    }
  }
  // The API level must be provided from java, as the NDK function
  // android_get_device_api_level() is only available on API 24 and greater, and
  // Flutter still supports 21, 22, and 23.

  AndroidRenderingAPI android_rendering_api =
      SelectedRenderingAPI(settings, api_level);

  settings.warn_on_impeller_opt_out = true;
#if !SLIMPELLER
  switch (android_rendering_api) {
    case AndroidRenderingAPI::kSoftware:
    case AndroidRenderingAPI::kSkiaOpenGLES:
      settings.enable_impeller = false;
      break;
    case AndroidRenderingAPI::kImpellerOpenGLES:
    case AndroidRenderingAPI::kImpellerVulkan:
    case AndroidRenderingAPI::kImpellerAutoselect:
      settings.enable_impeller = true;
      break;
  }
#endif  // !SLIMPELLER

#if FLUTTER_RELEASE
  // On most platforms the timeline is always disabled in release mode.
  // On Android, enable it in release mode only when using systrace.
  settings.enable_timeline_event_handler = settings.trace_systrace;
#endif  // FLUTTER_RELEASE

  // Restore the callback cache.
  // TODO(chinmaygarde): Route all cache file access through FML and remove this
  // setter.
  flutter::DartCallbackCache::SetCachePath(
      fml::jni::JavaStringToString(env, appStoragePath));

  auto code_cache_path = fml::jni::JavaStringToString(env, engineCachesPath);
  auto app_storage_path = fml::jni::JavaStringToString(env, appStoragePath);
  fml::paths::InitializeAndroidCachesPath(code_cache_path);

  ShorebirdStartup shorebird_startup;
  bool restore_callback_cache = true;
#if FLUTTER_RELEASE || SHOREBIRD_SECURITY_HARDENED
  auto read_bytes = [env](jbyteArray bytes, size_t limit) -> std::string {
    if (!bytes) {
      return {};
    }
    const auto size = env->GetArrayLength(bytes);
    if (size < 0 || static_cast<size_t>(size) > limit) {
      return {};
    }
    std::string result(size, '\0');
    env->GetByteArrayRegion(bytes, 0, size,
                            reinterpret_cast<jbyte*>(result.data()));
    return result;
  };
  const auto signer_digests = read_bytes(signerDigests, 32 * 32);
  shorebird::BindAndroidInstalledSigners(
      reinterpret_cast<const uint8_t*>(signer_digests.data()),
      signer_digests.size() % 32 == 0 ? signer_digests.size() / 32 : 0);
  shorebird_startup.enabled = true;
  shorebird_startup.installed_policy =
      read_bytes(shorebirdYaml, kMaxInstalledShorebirdYamlBytes);
  shorebird_startup.installed_aot_path =
      fml::jni::JavaStringToString(env, installedAotPath);
  shorebird_startup.installed_native_library_dir =
      fml::jni::JavaStringToString(env, installedNativeLibraryDir);
  shorebird_startup.code_cache_path = code_cache_path;
  shorebird_startup.app_storage_path = app_storage_path;
  shorebird_startup.version = fml::jni::JavaStringToString(env, version);
  shorebird_startup.version_code =
      fml::jni::JavaStringToString(env, versionCode);
  // The installed APK is immutable. Retain the original scope bytes for each
  // engine's checked init after authenticating the raw policy.
  const auto admission = shorebird::Updater::Instance().AdmitInstalledYaml(
      shorebird_startup.installed_policy);
  restore_callback_cache = admission == shorebird::StartupResult::kAdmitted;
#if !SHOREBIRD_SECURITY_HARDENED
  restore_callback_cache |=
      admission == shorebird::StartupResult::kUnconfigured;
#endif
  if (admission == shorebird::StartupResult::kAdmitted &&
      PreparedSelectionIsMarked(shorebird_startup.installed_policy)) {
    if (shorebird::CompiledSelectionProtocol(shorebird_startup.installed_policy) == 3) {
      shorebird::ConfigureAndroidInstallationKeyStore(env, context);
    }
    LoadShorebirdReleaseScopeFromAPK(env, context,
                                     &shorebird_startup.compiled_scope);
  }
#endif

  if (restore_callback_cache) {
    flutter::DartCallbackCache::LoadCacheFromDisk();
  }

  if (!flutter::DartVM::IsRunningPrecompiledCode() && kernelPath) {
    // Check to see if the appropriate kernel files are present and configure
    // settings accordingly.
    auto application_kernel_path =
        fml::jni::JavaStringToString(env, kernelPath);

    if (fml::IsFile(application_kernel_path)) {
      settings.application_kernel_asset = application_kernel_path;
    }
  }

  settings.task_observer_add = [](intptr_t key, const fml::closure& callback) {
    fml::TaskQueueId queue_id = fml::MessageLoop::GetCurrentTaskQueueId();
    fml::MessageLoopTaskQueues::GetInstance()->AddTaskObserver(queue_id, key,
                                                               callback);
    return queue_id;
  };

  settings.task_observer_remove = [](fml::TaskQueueId queue_id, intptr_t key) {
    fml::MessageLoopTaskQueues::GetInstance()->RemoveTaskObserver(queue_id,
                                                                  key);
  };

  settings.log_message_callback = [](const std::string& tag,
                                     const std::string& message) {
    __android_log_print(ANDROID_LOG_INFO, tag.c_str(), "%.*s",
                        static_cast<int>(message.size()), message.c_str());
  };

  settings.enable_platform_isolates = true;

#if FLUTTER_RUNTIME_MODE == FLUTTER_RUNTIME_MODE_DEBUG
  // There are no ownership concerns here as all mappings are owned by the
  // embedder and not the engine.
  auto make_mapping_callback = [](const uint8_t* mapping, size_t size) {
    return [mapping, size]() {
      return std::make_unique<fml::NonOwnedMapping>(mapping, size);
    };
  };

  settings.dart_library_sources_kernel =
      make_mapping_callback(kPlatformStrongDill, kPlatformStrongDillSize);
#endif  // FLUTTER_RUNTIME_MODE == FLUTTER_RUNTIME_MODE_DEBUG

  // Not thread safe. Will be removed when FlutterMain is refactored to no
  // longer be a singleton.
  g_flutter_main.reset(new FlutterMain(settings, android_rendering_api,
                                       std::move(shorebird_startup)));
  g_flutter_main->SetupDartVMServiceUriCallback(env);
}

void FlutterMain::SetupDartVMServiceUriCallback(JNIEnv* env) {
  g_flutter_jni_class = new fml::jni::ScopedJavaGlobalRef<jclass>(
      env, env->FindClass("io/flutter/embedding/engine/FlutterJNI"));
  if (g_flutter_jni_class->is_null()) {
    return;
  }
  jfieldID uri_field = env->GetStaticFieldID(
      g_flutter_jni_class->obj(), "vmServiceUri", "Ljava/lang/String;");
  if (uri_field == nullptr) {
    return;
  }

  auto set_uri = [env, uri_field](const std::string& uri) {
    fml::jni::ScopedJavaLocalRef<jstring> java_uri =
        fml::jni::StringToJavaString(env, uri);
    env->SetStaticObjectField(g_flutter_jni_class->obj(), uri_field,
                              java_uri.obj());
  };

  fml::MessageLoop::EnsureInitializedForCurrentThread();
  fml::RefPtr<fml::TaskRunner> platform_runner =
      fml::MessageLoop::GetCurrent().GetTaskRunner();

  vm_service_uri_callback_ = DartServiceIsolate::AddServerStatusCallback(
      [platform_runner, set_uri](const std::string& uri) {
        platform_runner->PostTask([uri, set_uri] { set_uri(uri); });
      });
}

static void PrefetchDefaultFontManager(JNIEnv* env, jclass jcaller) {
  // Initialize a singleton owned by Skia.
  txt::GetDefaultFontManager();
}

bool FlutterMain::Register(JNIEnv* env) {
  static const JNINativeMethod methods[] = {
      {
          .name = "nativeInit",
          .signature = "(Landroid/content/Context;[Ljava/lang/String;Ljava/"
                       "lang/String;Ljava/lang/String;Ljava/lang/String;[B[B"
                       "Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;"
                       "Ljava/lang/String;JI)V",
          .fnPtr = reinterpret_cast<void*>(&Init),
      },
      {
          .name = "nativePrefetchDefaultFontManager",
          .signature = "()V",
          .fnPtr = reinterpret_cast<void*>(&PrefetchDefaultFontManager),
      },
  };

  jclass clazz = env->FindClass("io/flutter/embedding/engine/FlutterJNI");

  if (clazz == nullptr) {
    return false;
  }

  return env->RegisterNatives(clazz, methods, std::size(methods)) == 0;
}

// static
AndroidRenderingAPI FlutterMain::SelectedRenderingAPI(
    const flutter::Settings& settings,
    int api_level) {
#if !SLIMPELLER
  if (settings.enable_software_rendering) {
    if (settings.enable_impeller) {
      FML_CHECK(!settings.enable_impeller)
          << "Impeller does not support software rendering. Either disable "
             "software rendering or disable impeller.";
    }
    return AndroidRenderingAPI::kSoftware;
  }

  // Debug/Profile only functionality for testing a specific
  // backend configuration.
#ifndef FLUTTER_RELEASE
  if (settings.requested_rendering_backend == "opengles" &&
      settings.enable_impeller) {
    return AndroidRenderingAPI::kImpellerOpenGLES;
  }
  if (settings.requested_rendering_backend == "vulkan" &&
      settings.enable_impeller) {
    return AndroidRenderingAPI::kImpellerVulkan;
  }
#endif

  if (settings.enable_impeller &&
      api_level >= kMinimumAndroidApiLevelForImpeller && !IsVivante()) {
    return AndroidRenderingAPI::kImpellerAutoselect;
  }

  return AndroidRenderingAPI::kSkiaOpenGLES;
#else
  return AndroidRenderingAPI::kImpellerAutoselect;
#endif  // !SLIMPELLER
}

}  // namespace flutter
