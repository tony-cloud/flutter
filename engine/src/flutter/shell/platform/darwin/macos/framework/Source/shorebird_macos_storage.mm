// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#import "flutter/shell/platform/darwin/macos/framework/Source/shorebird_macos_storage.h"

#import <Security/SecTask.h>

#include <pwd.h>
#include <unistd.h>

namespace flutter::shorebird {
namespace {

NSString* const kStorageMode = @"ShorebirdMacOSStorageMode";
NSString* const kIsolated = @"isolated-user-v1";

bool HasQualifiedMode(NSDictionary* info) {
  NSString* platform = [kStorageMode stringByAppendingString:@"-"];
  NSString* device = [kStorageMode stringByAppendingString:@"~"];
  for (NSString* key in info) {
    if ([key hasPrefix:platform] || [key hasPrefix:device]) {
      return true;
    }
  }
  return false;
}

bool IsFixtureBundle(NSString* bundle_id) {
  NSString* prefix = @"org.tonycloud.shorebird-macos-ffi.";
  if (![bundle_id hasPrefix:prefix] || bundle_id.length != prefix.length + 12) {
    return false;
  }
  NSCharacterSet* hex = [NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"];
  return [[bundle_id substringFromIndex:prefix.length] rangeOfCharacterFromSet:hex.invertedSet]
             .location == NSNotFound;
}

NSString* AccountHome(uid_t uid) {
  struct passwd entry;
  struct passwd* result = nullptr;
  char buffer[16384];
  if (getpwuid_r(uid, &entry, buffer, sizeof(buffer), &result) != 0 || !result || !entry.pw_dir) {
    return nil;
  }
  return [NSString stringWithUTF8String:entry.pw_dir];
}

id SandboxEntitlement() {
  SecTaskRef task = SecTaskCreateFromSelf(nullptr);
  if (!task) {
    return nil;
  }
  id value = CFBridgingRelease(
      SecTaskCopyValueForEntitlement(task, CFSTR("com.apple.security.app-sandbox"), nullptr));
  CFRelease(task);
  return value;
}

}  // namespace

NSString* ResolveMacOSStorageRoot(const MacOSStorageContext& context) {
  if (!context.raw_info || !context.home.isAbsolutePath || HasQualifiedMode(context.raw_info) ||
      HasQualifiedMode(context.bundle_info)) {
    return nil;
  }
  id mode = context.raw_info[kStorageMode];
  id bundle_mode = context.bundle_info[kStorageMode];
  if (!mode && !bundle_mode) {
    return [context.home stringByAppendingPathComponent:@"Library/Application Support/shorebird"];
  }
  if (![kIsolated isEqual:mode] || ![kIsolated isEqual:bundle_mode] || context.uid == 0 ||
      context.uid != context.euid || context.sandbox_entitlement != (__bridge id)kCFBooleanTrue ||
      !IsFixtureBundle(context.bundle_id) ||
      ![context.bundle_id isEqual:context.raw_info[@"CFBundleIdentifier"]] ||
      !context.account_home.isAbsolutePath) {
    return nil;
  }

  NSString* expected = [context.account_home
      stringByAppendingPathComponent:[NSString stringWithFormat:@"Library/Containers/%@/Data",
                                                               context.bundle_id]];
  if (![context.home isEqualToString:expected]) {
    return nil;
  }
  return [expected stringByAppendingPathComponent:@"Library/ShorebirdHostTest/shorebird"];
}

NSString* ResolveMacOSStorageRoot() {
  NSBundle* bundle = NSBundle.mainBundle;
  NSDictionary* info = bundle.infoDictionary;
  // NSBundle can resolve platform-qualified keys before returning its dictionary.
  // Only a packaged app with an explicit, unqualified Info.plist key can opt in.
  NSDictionary* raw = @{};
  if ([bundle.bundleURL.pathExtension caseInsensitiveCompare:@"app"] == NSOrderedSame) {
    NSURL* url = [bundle.bundleURL URLByAppendingPathComponent:@"Contents/Info.plist"];
    raw = [NSDictionary dictionaryWithContentsOfURL:url error:nil];
  }
  const uid_t uid = getuid();
  const bool selected = raw[kStorageMode] != nil;
  return ResolveMacOSStorageRoot({raw, info, bundle.bundleIdentifier, NSHomeDirectory(), uid,
                                  geteuid(), selected ? AccountHome(uid) : nil,
                                  selected ? SandboxEntitlement() : nil});
}

}  // namespace flutter::shorebird
