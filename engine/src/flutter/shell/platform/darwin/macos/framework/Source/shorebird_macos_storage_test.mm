// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// From engine/src, compile this file and shorebird_macos_storage.mm together
// with xcrun clang++ -std=c++17 -fobjc-arc -I. -framework Foundation -framework Security.
#import "flutter/shell/platform/darwin/macos/framework/Source/shorebird_macos_storage.h"

#include <cstdio>
#include <cstdlib>

namespace {

using flutter::shorebird::MacOSStorageContext;
using flutter::shorebird::ResolveMacOSStorageRoot;

NSString* const kKey = @"ShorebirdMacOSStorageMode";
NSString* const kMode = @"isolated-user-v1";
NSString* const kFixture = @"org.tonycloud.shorebird-macos-ffi.012345abcdef";

MacOSStorageContext Fixture(NSString* identifier = kFixture) {
  NSDictionary* info = @{kKey : kMode, @"CFBundleIdentifier" : identifier};
  NSString* home = [NSString stringWithFormat:@"/Users/test/Library/Containers/%@/Data", identifier];
  return {info, info, identifier, home, 501, 501, @"/Users/test", @YES};
}

void Expect(const char* label, const MacOSStorageContext& context, NSString* expected = nil) {
  NSString* actual = ResolveMacOSStorageRoot(context);
  if (actual != expected && ![actual isEqualToString:expected]) {
    std::fprintf(stderr, "Unexpected storage resolution for %s\n", label);
    std::exit(EXIT_FAILURE);
  }
}

}  // namespace

int main() {
  @autoreleasepool {
    Expect("ordinary host", {@{}, @{}, @"org.example.app", @"/Users/test", 501, 501, nil, nil},
           @"/Users/test/Library/Application Support/shorebird");
    NSDictionary* app = @{@"CFBundleIdentifier" : @"org.example.app"};
    Expect("ordinary host without sandbox",
           {app, app, @"org.example.app", @"/Users/example", 501, 501, @"/Users/example", @NO},
           @"/Users/example/Library/Application Support/shorebird");
    Expect("ordinary host with sandbox",
           {app, app, @"org.example.app", @"/Users/example/Library/Containers/org.example.app/Data",
            501, 501, @"/Users/example", @YES},
           @"/Users/example/Library/Containers/org.example.app/Data"
            "/Library/Application Support/shorebird");
    NSDictionary* unrelated = @{@"ShorebirdMacOSStorageModeDescription" : @"example"};
    Expect("unrelated key", {unrelated, unrelated, nil, @"/Users/test", 501, 501, nil, nil},
           @"/Users/test/Library/Application Support/shorebird");
    Expect("isolated host", Fixture(),
           @"/Users/test/Library/Containers/org.tonycloud.shorebird-macos-ffi.012345abcdef/Data"
            "/Library/ShorebirdHostTest/shorebird");

    auto context = Fixture();
    context.raw_info = nil;
    Expect("unreadable plist", context);
    context.raw_info = @{};
    Expect("missing plist mode", context);
    context = Fixture();
    context.bundle_info = @{};
    Expect("missing bundle mode", context);
    for (id mode in @[ @YES, @1, @[], @"", @"isolated-user-v2", @"isolated-user-v1 " ]) {
      context = Fixture();
      context.raw_info = context.bundle_info = @{kKey : mode, @"CFBundleIdentifier" : kFixture};
      Expect("invalid mode", context);
    }
    for (NSString* key in @[ @"ShorebirdMacOSStorageMode-macos", @"ShorebirdMacOSStorageMode~mac" ]) {
      context = Fixture();
      context.raw_info = @{key : kMode, @"CFBundleIdentifier" : kFixture};
      context.bundle_info = @{};
      Expect("qualified mode alone", context);
      context = Fixture();
      context.raw_info = @{kKey : kMode, key : kMode, @"CFBundleIdentifier" : kFixture};
      Expect("qualified and plain modes", context);
    }

    context = Fixture();
    context.uid = context.euid = 0;
    Expect("root", context);
    context.uid = 501;
    Expect("effective root", context);
    context.euid = 502;
    Expect("different user", context);
    context = Fixture();
    context.sandbox_entitlement = nil;
    Expect("missing sandbox", context);
    for (id entitlement in @[ @NO, @1, @"true" ]) {
      context.sandbox_entitlement = entitlement;
      Expect("invalid sandbox entitlement", context);
    }

    for (NSString* identifier in @[
           @"org.example.app", @"org.tonycloud.shorebird-macos-ffi.012345abcde",
           @"org.tonycloud.shorebird-macos-ffi.012345abcdef0",
           @"org.tonycloud.shorebird-macos-ffi.012345ABCDEf",
           @"org.tonycloud.shorebird-macos-ffi.012345abcdeg"
         ]) {
      Expect("invalid bundle identifier", Fixture(identifier));
    }
    context = Fixture();
    context.raw_info = @{kKey : kMode, @"CFBundleIdentifier" : @"org.example.app"};
    Expect("bundle and plist disagree", context);
    context = Fixture();
    context.home = @"/Users/test";
    Expect("ordinary home", context);
    context.home = @"/Users/test/Library/Containers/org.tonycloud.shorebird-macos-ffi.abcdef012345/Data";
    Expect("another container", context);
    context = Fixture();
    context.account_home = @"/Users/other";
    Expect("another account", context);
    context.account_home = nil;
    Expect("missing account", context);
  }
  return EXIT_SUCCESS;
}
