// Copyright 2013 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#import "flutter/shell/platform/darwin/common/framework/Headers/FlutterDartProject.h"
#import "flutter/shell/platform/darwin/macos/framework/Source/FlutterDartProject_Internal.h"

#include <vector>

#import <Metal/Metal.h>

#include "flutter/runtime/shorebird/interpreter_patch.h"
#include "flutter/shell/platform/common/engine_switches.h"

static NSString* const kICUBundlePath = @"icudtl.dat";

static BOOL DoesHardwareSupportWideGamut() {
  static BOOL result = NO;
  static dispatch_once_t once_token = 0;
  dispatch_once(&once_token, ^{
    id<MTLDevice> device = MTLCreateSystemDefaultDevice();
    // Wide gamut on macOS requires Apple3+ GPU family (Apple Silicon M1+).
    // This uses 10-bit BGRA format (same as iOS) for consistency.
    // Intel Macs (Mac1/Mac2 family) do not support wide gamut.
    result = [device supportsFamily:MTLGPUFamilyApple3];
  });
  return result;
}
static NSString* const kAppBundleIdentifier = @"io.flutter.flutter.app";

#if SHOREBIRD_SECURITY_HARDENED
FlutterShorebirdPackagedPaths FLTResolveShorebirdPackagedPaths(NSString* application,
                                                               NSString* dartBundle,
                                                               NSString* executable,
                                                               NSString* assets) {
  return flutter::shorebird::ResolveMacOSShorebirdPackagedPaths(
      application.fileSystemRepresentation ?: "", dartBundle.fileSystemRepresentation ?: "",
      executable.fileSystemRepresentation ?: "", assets.fileSystemRepresentation ?: "");
}
#endif

#pragma mark - Private interface declaration.
@interface FlutterDartProject ()
/**
 Get the Flutter assets name path by pass the bundle. If bundle is nil, we use the main bundle as
 default.
 */
+ (NSString*)flutterAssetsNameWithBundle:(NSBundle*)bundle;
@end

@implementation FlutterDartProject {
  NSBundle* _dartBundle;
  NSString* _assetsPath;
  NSString* _ICUDataPath;
}

+ (BOOL)setShorebirdAotPatchKeyProviderV2:(FlutterShorebirdAotPatchKeyProviderV2)provider {
  if (!provider) {
    return NO;
  }
  FlutterShorebirdAotPatchKeyProviderV2 retainedProvider = [provider copy];
  return flutter::shorebird::RegisterInterpreterKeyProviderV2(
      [retainedProvider](const char* keyId, const std::string& context, uint8_t* buffer,
                         intptr_t capacity, intptr_t* length) {
        @autoreleasepool {
          NSString* identifier = [NSString stringWithUTF8String:keyId];
          NSData* selection = [NSData dataWithBytes:context.data() length:context.size()];
          NSData* key = identifier ? retainedProvider(identifier, selection) : nil;
          if (!key || key.length != 32 || capacity < 32) {
            return false;
          }
          [key getBytes:buffer length:32];
          *length = 32;
          return true;
        }
      });
}

+ (BOOL)setShorebirdAotPatchKeyProvider:(FlutterShorebirdAotPatchKeyProvider)provider {
  if (!provider) {
    return NO;
  }
  FlutterShorebirdAotPatchKeyProvider retainedProvider = [provider copy];
  return flutter::shorebird::RegisterInterpreterKeyProvider(
      [retainedProvider](const char* keyId, uint8_t* buffer, intptr_t capacity, intptr_t* length) {
        @autoreleasepool {
          NSString* identifier = [NSString stringWithUTF8String:keyId];
          NSData* key = identifier ? retainedProvider(identifier) : nil;
          if (!key || key.length != 32 || capacity < 32) {
            return false;
          }
          [key getBytes:buffer length:32];
          *length = 32;
          return true;
        }
      });
}

- (instancetype)init {
  return [self initWithPrecompiledDartBundle:nil];
}

- (instancetype)initWithPrecompiledDartBundle:(NSBundle*)bundle {
  self = [super init];
  NSAssert(self, @"Super init cannot be nil");
  flutter::shorebird::SealInterpreterKeyProvider();

  _dartBundle = bundle ?: FLTFrameworkBundleWithIdentifier(kAppBundleIdentifier);
  if (_dartBundle == nil) {
    // The bundle isn't loaded and can't be found by bundle ID. Find it by path.
    _dartBundle = [NSBundle bundleWithURL:[NSBundle.mainBundle.privateFrameworksURL
                                              URLByAppendingPathComponent:@"App.framework"]];
  }
#if !SHOREBIRD_SECURITY_HARDENED
  if (!_dartBundle.isLoaded) {
    [_dartBundle load];
  }
#endif
  _dartEntrypointArguments = [[NSProcessInfo processInfo] arguments];
  // Remove the first element as it's the binary name
  _dartEntrypointArguments = [_dartEntrypointArguments
      subarrayWithRange:NSMakeRange(1, _dartEntrypointArguments.count - 1)];
  return self;
}

- (instancetype)initWithAssetsPath:(NSString*)assets ICUDataPath:(NSString*)icuPath {
  self = [super init];
  NSAssert(self, @"Super init cannot be nil");
  flutter::shorebird::SealInterpreterKeyProvider();
  _assetsPath = assets;
  _ICUDataPath = icuPath;
  return self;
}

- (BOOL)enableImpeller {
  NSNumber* enableImpeller =
      [[NSBundle mainBundle] objectForInfoDictionaryKey:@"FLTEnableImpeller"];
  if (enableImpeller != nil) {
    return enableImpeller.boolValue;
  }
  return YES;
}

- (BOOL)enableWideGamut {
  return self.enableImpeller && DoesHardwareSupportWideGamut();
}

- (BOOL)enableFlutterGPU {
  NSNumber* enableFlutterGPU =
      [[NSBundle mainBundle] objectForInfoDictionaryKey:@"FLTEnableFlutterGPU"];
  if (enableFlutterGPU != nil) {
    return enableFlutterGPU.boolValue;
  }
  return NO;
}

- (BOOL)enableSDFs {
  return YES;
}

- (NSString*)shorebirdDartExecutablePath {
  return _dartBundle.executablePath;
}

- (NSString*)shorebirdDartBundlePath {
  return _dartBundle.bundlePath;
}

- (NSString*)assetsPath {
  if (_assetsPath) {
    return _assetsPath;
  }

  // If there's no App.framework, fall back to checking the main bundle for assets.
  NSBundle* assetBundle = _dartBundle ?: [NSBundle mainBundle];
  NSString* flutterAssetsName = [assetBundle objectForInfoDictionaryKey:@"FLTAssetsPath"];
  if (flutterAssetsName == nil) {
    flutterAssetsName = @"flutter_assets";
  }
  NSString* path = [assetBundle pathForResource:flutterAssetsName ofType:@""];
  if (!path) {
    NSLog(@"Failed to find path for \"%@\"", flutterAssetsName);
  }
  return path;
}

- (NSString*)ICUDataPath {
  if (_ICUDataPath) {
    return _ICUDataPath;
  }

  NSString* path = [[NSBundle bundleForClass:[self class]] pathForResource:kICUBundlePath
                                                                    ofType:nil];
  if (!path) {
    NSLog(@"Failed to find path for \"%@\"", kICUBundlePath);
  }
  return path;
}

+ (NSString*)flutterAssetsNameWithBundle:(NSBundle*)bundle {
  if (bundle == nil) {
    bundle = FLTFrameworkBundleWithIdentifier(kAppBundleIdentifier);
  }
  if (bundle == nil) {
    bundle = [NSBundle mainBundle];
  }
  NSString* flutterAssetsName = [bundle objectForInfoDictionaryKey:@"FLTAssetsPath"];
  if (flutterAssetsName == nil) {
    flutterAssetsName = @"Contents/Frameworks/App.framework/Resources/flutter_assets";
  }
  return flutterAssetsName;
}

+ (NSString*)lookupKeyForAsset:(NSString*)asset {
  return [self lookupKeyForAsset:asset fromBundle:nil];
}

+ (NSString*)lookupKeyForAsset:(NSString*)asset fromBundle:(nullable NSBundle*)bundle {
  NSString* flutterAssetsName = [FlutterDartProject flutterAssetsNameWithBundle:bundle];
  return [NSString stringWithFormat:@"%@/%@", flutterAssetsName, asset];
}

+ (NSString*)lookupKeyForAsset:(NSString*)asset fromPackage:(NSString*)package {
  return [self lookupKeyForAsset:asset fromPackage:package fromBundle:nil];
}

+ (NSString*)lookupKeyForAsset:(NSString*)asset
                   fromPackage:(NSString*)package
                    fromBundle:(nullable NSBundle*)bundle {
  return [self lookupKeyForAsset:[NSString stringWithFormat:@"packages/%@/%@", package, asset]
                      fromBundle:bundle];
}

+ (NSString*)defaultBundleIdentifier {
  return kAppBundleIdentifier;
}

@end
