// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
package io.flutter.embedding.engine.shorebird;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.Arrays;
import org.junit.Test;

public class ShorebirdInstallationKeyStoreTest {
  private static String identity(char character) {
    char[] chars = new char[64];
    Arrays.fill(chars, character);
    return new String(chars);
  }

  @Test
  public void aChangedAdmittedScopeCannotReuseACopiedMarkerOrAlias() {
    String appA = identity('a');
    String appB = identity('b');
    String markerIdentity = identity('c');
    byte[] point = new byte[65];
    point[0] = 4;
    byte[] marker = ShorebirdInstallationKeyStore.encodeMarker(appA, markerIdentity, point);

    assertEquals(markerIdentity, ShorebirdInstallationKeyStore.markerIdentity(marker, appA));
    assertNull(ShorebirdInstallationKeyStore.markerIdentity(marker, appB));
    assertNotEquals(
        ShorebirdInstallationKeyStore.installAlias(appA, markerIdentity),
        ShorebirdInstallationKeyStore.installAlias(appB, markerIdentity));
    assertTrue(ShorebirdInstallationKeyStore.markerMatchesPoint(marker, point));
    point[64] ^= 1;
    assertFalse(ShorebirdInstallationKeyStore.markerMatchesPoint(marker, point));
  }
}
