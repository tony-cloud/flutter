// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef FLUTTER_SHELL_PLATFORM_DARWIN_MACOS_FRAMEWORK_SOURCE_SHOREBIRD_MACOS_STORAGE_H_
#define FLUTTER_SHELL_PLATFORM_DARWIN_MACOS_FRAMEWORK_SOURCE_SHOREBIRD_MACOS_STORAGE_H_

#import <Foundation/Foundation.h>

namespace flutter::shorebird {

// A nil root refuses startup before the updater sees any configuration.
NSString* ResolveMacOSStorageRoot();

// Keep the policy testable without launching an app or opening any storage.
struct MacOSStorageContext {
  NSDictionary* raw_info;
  NSDictionary* bundle_info;
  NSString* bundle_id;
  NSString* home;
  uid_t uid;
  uid_t euid;
  NSString* account_home;
  id sandbox_entitlement;
};

NSString* ResolveMacOSStorageRoot(const MacOSStorageContext& context);

}  // namespace flutter::shorebird

#endif  // FLUTTER_SHELL_PLATFORM_DARWIN_MACOS_FRAMEWORK_SOURCE_SHOREBIRD_MACOS_STORAGE_H_
