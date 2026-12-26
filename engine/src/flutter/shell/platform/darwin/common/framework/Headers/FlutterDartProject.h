// Copyright 2013 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef FLUTTER_SHELL_PLATFORM_DARWIN_COMMON_FRAMEWORK_HEADERS_FLUTTERDARTPROJECT_H_
#define FLUTTER_SHELL_PLATFORM_DARWIN_COMMON_FRAMEWORK_HEADERS_FLUTTERDARTPROJECT_H_

#import <Foundation/Foundation.h>

#import "FlutterMacros.h"

// Open Shorebird encrypted-delivery key lookup. Register before any Flutter
// engine initializes the updater. The callback runs on updater workers and must
// remain valid for the process lifetime. Return a provisioned 32-byte per-patch
// key for key_id + authenticated AAD; never return a server master secret.
#ifndef FLUTTER_SHOREBIRD_PATCH_DECRYPTION_API_
#define FLUTTER_SHOREBIRD_PATCH_DECRYPTION_API_
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef bool (*FlutterShorebirdPatchDecryptionKeyProvider)(const char* _Nonnull key_id,
                                                           const char* _Nonnull aad,
                                                           uint8_t* _Nonnull key_out,
                                                           size_t capacity,
                                                           size_t* _Nonnull written);
typedef bool (*FlutterShorebirdPatchDecryptionKeyProviderV2)(
    const char* _Nonnull key_id,
    const char* _Nonnull aad,
    const char* _Nonnull verified_selection_context_json,
    uint8_t* _Nonnull key_out,
    size_t capacity,
    size_t* _Nonnull written);
bool shorebird_set_patch_decryption_key_provider_v2(
    FlutterShorebirdPatchDecryptionKeyProviderV2 _Nullable provider);
// Non-null enables required encrypted delivery; null disables it before init.
// Returns false after initialization. Requires strict signed-response policies.
bool shorebird_set_patch_decryption_key_provider(
    FlutterShorebirdPatchDecryptionKeyProvider _Nullable provider);
struct ShorebirdInstallationKeyProviderV3;
bool shorebird_set_installation_key_provider_v3(
    const struct ShorebirdInstallationKeyProviderV3* _Nonnull provider);
// Begin on an admitted release, then pass the public JSON through the app's
// authenticated account flow. Free the returned copy when it is no longer used.
char* _Nullable shorebird_begin_installation_enrollment_v3(void);
void shorebird_free_string(const char* _Nullable value);
bool shorebird_complete_installation_enrollment_v3(
    const uint8_t* _Nonnull binding_receipt_json,
    size_t length);
#ifdef __cplusplus
}
#endif
#endif  // FLUTTER_SHOREBIRD_PATCH_DECRYPTION_API_

NS_ASSUME_NONNULL_BEGIN

/** Resolves a 32-byte AES key from app-owned local storage (for example Keychain).
 * Return nil when the key is unavailable or the user is not entitled to it.
 * The provider may run on the engine UI thread and must not perform network I/O.
 */
typedef NSData* _Nullable (^FlutterShorebirdAotPatchKeyProvider)(NSString* keyIdentifier);

/** Receives copied updater-verified v2 descriptor/digest JSON. Authenticate
 * provisioning independently; this context is authorization metadata, not a
 * credential. V2 never falls back to the legacy single-argument provider.
 */
typedef NSData* _Nullable (^FlutterShorebirdAotPatchKeyProviderV2)(NSString* keyIdentifier,
                                                                   NSData* verifiedSelectionJSON);

/**
 * A set of Flutter and Dart assets used by a `FlutterEngine` to initialize execution.
 *
 */
FLUTTER_DARWIN_EXPORT
@interface FlutterDartProject : NSObject

/**
 * Initializes a Flutter Dart project from a bundle.
 *
 * The bundle must either contain a flutter_assets resource directory, or set the Info.plist key
 * FLTAssetsPath to override that name (if you are doing a custom build using a different name).
 *
 * @param bundle The bundle containing the Flutter assets directory. If nil, the App framework
 *               created by Flutter will be used.
 */
- (instancetype)initWithPrecompiledDartBundle:(nullable NSBundle*)bundle NS_DESIGNATED_INITIALIZER;
/**
 * Unavailable - use `init` instead.
 */
- (instancetype)initFromDefaultSourceForConfiguration API_UNAVAILABLE(macos)
    FLUTTER_UNAVAILABLE("Use -init instead.");

/**
 * Returns the default identifier for the bundle where we expect to find the Flutter Dart
 * application.
 */
+ (NSString*)defaultBundleIdentifier;

#if TARGET_OS_IOS
/**
 * Returns the current verified iOS AOT link's patch_number, selection_id,
 * linked_entries and main_succeeded. Returns nil for bundled code or when
 * this startup has no committed link. Main succeeds after the root entrypoint
 * completes and the engine accepts its launch report.
 */
+ (nullable NSDictionary<NSString*, NSNumber*>*)shorebirdAotLinkActivation;
#endif

/**
 * Registers the native app's interpreter-patch key provider process-wide.
 * Call exactly once, before constructing any FlutterDartProject/FlutterEngine.
 * Returns NO if already registered, nil, or startup has sealed registration.
 * The engine retains the block for the process lifetime. Raw keys must never
 * be placed in shorebird.yaml, assets, Dart defines, or application logs.
 */
+ (BOOL)setShorebirdAotPatchKeyProvider:(FlutterShorebirdAotPatchKeyProvider)provider
    NS_SWIFT_NAME(setShorebirdAotPatchKeyProvider(_:));

/** Registers a selection-aware provider under the same startup lifetime rules. */
+ (BOOL)setShorebirdAotPatchKeyProviderV2:(FlutterShorebirdAotPatchKeyProviderV2)provider
    NS_SWIFT_NAME(setShorebirdAotPatchKeyProviderV2(_:));

/**
 * An NSArray of NSStrings to be passed as command line arguments to the Dart entrypoint.
 *
 * If this is not explicitly set, this will default to the contents of
 * [NSProcessInfo arguments], without the binary name.
 *
 * Set this to nil to pass no arguments to the Dart entrypoint.
 */
@property(nonatomic, nullable, copy)
    NSArray<NSString*>* dartEntrypointArguments API_UNAVAILABLE(ios);

/**
 * Returns the file name for the given asset. If the bundle with the identifier
 * "io.flutter.flutter.app" exists, it will try use that bundle; otherwise, it
 * will use the main bundle.  To specify a different bundle, use
 * `+lookupKeyForAsset:fromBundle`.
 *
 * @param asset The name of the asset. The name can be hierarchical.
 * @return the file name to be used for lookup in the main bundle.
 */
+ (NSString*)lookupKeyForAsset:(NSString*)asset;

/**
 * Returns the file name for the given asset.
 * The returned file name can be used to access the asset in the supplied bundle.
 *
 * @param asset The name of the asset. The name can be hierarchical.
 * @param bundle The `NSBundle` to use for looking up the asset.
 * @return the file name to be used for lookup in the main bundle.
 */
+ (NSString*)lookupKeyForAsset:(NSString*)asset fromBundle:(nullable NSBundle*)bundle;

/**
 * Returns the file name for the given asset which originates from the specified package.
 * The returned file name can be used to access the asset in the application's main bundle.
 *
 * @param asset The name of the asset. The name can be hierarchical.
 * @param package The name of the package from which the asset originates.
 * @return the file name to be used for lookup in the main bundle.
 */
+ (NSString*)lookupKeyForAsset:(NSString*)asset fromPackage:(NSString*)package;

/**
 * Returns the file name for the given asset which originates from the specified package.
 * The returned file name can be used to access the asset in the specified bundle.
 *
 * @param asset The name of the asset. The name can be hierarchical.
 * @param package The name of the package from which the asset originates.
 * @param bundle The bundle to use when doing the lookup.
 * @return the file name to be used for lookup in the main bundle.
 */
+ (NSString*)lookupKeyForAsset:(NSString*)asset
                   fromPackage:(NSString*)package
                    fromBundle:(nullable NSBundle*)bundle;

@end

NS_ASSUME_NONNULL_END

#endif  // FLUTTER_SHELL_PLATFORM_DARWIN_COMMON_FRAMEWORK_HEADERS_FLUTTERDARTPROJECT_H_
