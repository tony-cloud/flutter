// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#include "flutter/shell/common/shorebird/shorebird_installation_key_provider.h"

#include "gtest/gtest.h"

namespace flutter::shorebird {
namespace {

// The SEC1 uncompressed generator of P-256.
constexpr InstallationPublicPoint kPublicPoint = {
      0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc,
      0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d,
      0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
      0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb,
      0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31,
      0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5};

TEST(InstallationKeyEncoding, AcceptsCanonicalFiniteP256Point) {
  auto point = kPublicPoint;
  EXPECT_TRUE(ValidateInstallationPoint(point));
  point.back() ^= 1;
  EXPECT_FALSE(ValidateInstallationPoint(point));
  point.back() ^= 1;
  point.front() = 0x06;
  EXPECT_FALSE(ValidateInstallationPoint(point));
}

TEST(InstallationKeyEncoding, MarkerCopyCannotOpenAnotherApplicationScope) {
  constexpr char kAppA[] = "11111111-1111-4111-8111-111111111111";
  constexpr char kAppB[] = "22222222-2222-4222-8222-222222222222";
  const auto a = InstallationKeyNamespacePath("/private/updater", kAppA);
  const auto b = InstallationKeyNamespacePath("/private/updater", kAppB);
  ASSERT_FALSE(a.empty());
  ASSERT_FALSE(b.empty());
  EXPECT_TRUE(InstallationKeyNamespacePath("/private/updater", "../foreign").empty());
  // An app-ID change within the same OS storage and access group still changes
  // the signing tag and marker scope. Older release versions retain the scope.
  constexpr char kGroup[] = "0123ABCXYZ.com.example.app";
  const auto scope = InstallationKeyScope(a, kGroup);
  EXPECT_NE(scope, InstallationKeyScope(b, kGroup));
  EXPECT_NE(scope, InstallationKeyScope(a, "9876ABCXYZ.com.example.app"));
  EXPECT_NE(scope, InstallationKeyScope(
                       InstallationKeyNamespacePath("/different/updater", kAppA),
                       kGroup));
  const InstallationMarker marker{std::string(64, 'a'), kPublicPoint};
  const auto encoded = EncodeInstallationMarker(scope, marker);
  InstallationMarker decoded;
  EXPECT_TRUE(DecodeInstallationMarker(encoded, scope, decoded));
  EXPECT_EQ(decoded.alias, marker.alias);
  EXPECT_EQ(decoded.point, marker.point);
  EXPECT_FALSE(DecodeInstallationMarker(
      encoded, InstallationKeyScope(b, kGroup), decoded));
  auto corrupt = encoded;
  corrupt.back() ^= 1;
  EXPECT_FALSE(DecodeInstallationMarker(corrupt, scope, decoded));
}

TEST(InstallationKeyEncoding, RequiresExactAppPrivateAppleAccessGroup) {
  EXPECT_TRUE(ValidAppleInstallationAccessGroup("0123ABCXYZ.com.example.app",
                                               "com.example.app"));
  EXPECT_FALSE(ValidAppleInstallationAccessGroup("0123ABCXYZ.com.example.shared",
                                                "com.example.app"));
  EXPECT_FALSE(ValidAppleInstallationAccessGroup("0123ABCXYZ.com.Example.app",
                                                "com.example.app"));
  EXPECT_FALSE(ValidAppleInstallationAccessGroup("0123abcxyz.com.example.app",
                                                "com.example.app"));
  EXPECT_FALSE(ValidAppleInstallationAccessGroup("0123ABCXYZ.com.*", "com.*"));
}

TEST(InstallationKeyEncoding, ConvertsStrictDerAndNormalizesHighS) {
  // r = 1, s = n - 1. The DER INTEGER for s needs a leading zero.
  constexpr uint8_t der[] = {
      0x30, 0x26, 0x02, 0x01, 0x01, 0x02, 0x21, 0x00, 0xff, 0xff,
      0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
      0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x50};
  const std::string_view input(reinterpret_cast<const char*>(der), sizeof(der));
  InstallationSignature signature{};
  ASSERT_TRUE(DecodeInstallationSignature(input, signature));
  InstallationSignature normalized{};
  normalized[31] = 1;
  normalized[63] = 1;
  EXPECT_EQ(signature, normalized);

  auto trailing = std::string(input) + "x";
  EXPECT_FALSE(DecodeInstallationSignature(trailing, signature));
  constexpr char zero_r[] = {0x30, 0x06, 0x02, 0x01, 0, 0x02, 0x01, 1};
  EXPECT_FALSE(DecodeInstallationSignature({zero_r, sizeof(zero_r)}, signature));
}

}  // namespace
}  // namespace flutter::shorebird
