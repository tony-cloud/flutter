// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
package io.flutter.embedding.engine.shorebird;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.system.Os;
import android.system.OsConstants;
import androidx.annotation.Keep;
import java.io.DataInputStream;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** AndroidKeyStore operations for the engine's checked installation provider. */
@Keep
final class ShorebirdInstallationKeyStore {
  private static final String KEY_STORE = "AndroidKeyStore";
  private static final String INSTALL_PREFIX = "open-shorebird.install.v3:";
  private static final String CACHE_PREFIX = "open-shorebird.key-cache.v3:";
  private static final int NONCE_BYTES = 12;
  private static final int KEY_BYTES = 32;
  private static final int POINT_BYTES = 65;
  private static final int IDENTITY_BYTES = 64;
  private static final int MARKER_BYTES = IDENTITY_BYTES * 2 + POINT_BYTES;
  private static final int WRAPPED_BYTES = NONCE_BYTES + KEY_BYTES + 16;
  private final Context context;

  @Keep
  private ShorebirdInstallationKeyStore(Context context) {
    this.context = context.getApplicationContext();
  }

  private static String newIdentity() {
    byte[] bytes = new byte[32];
    new SecureRandom().nextBytes(bytes);
    char[] hex = "0123456789abcdef".toCharArray();
    char[] identity = new char[64];
    for (int i = 0; i < bytes.length; i++) {
      identity[i * 2] = hex[(bytes[i] & 0xff) >>> 4];
      identity[i * 2 + 1] = hex[bytes[i] & 0x0f];
    }
    return new String(identity);
  }

  private static boolean validHandle(String handle) {
    return handle != null && handle.matches("[0-9a-f]{64}");
  }

  static String installAlias(String scope, String identity) {
    return INSTALL_PREFIX + scope + ":" + identity;
  }

  static byte[] encodeMarker(String scope, String identity, byte[] point) {
    byte[] encoded = new byte[MARKER_BYTES];
    byte[] prefix = (scope + identity).getBytes(StandardCharsets.US_ASCII);
    System.arraycopy(prefix, 0, encoded, 0, prefix.length);
    System.arraycopy(point, 0, encoded, prefix.length, point.length);
    return encoded;
  }

  static String markerIdentity(byte[] marker, String scope) {
    if (!validHandle(scope)
        || marker.length != MARKER_BYTES
        || !scope.equals(new String(marker, 0, IDENTITY_BYTES, StandardCharsets.US_ASCII))
        || marker[IDENTITY_BYTES * 2] != 4) {
      return null;
    }
    String identity = new String(marker, IDENTITY_BYTES, IDENTITY_BYTES, StandardCharsets.US_ASCII);
    return validHandle(identity) ? identity : null;
  }

  static boolean markerMatchesPoint(byte[] marker, byte[] point) {
    return marker.length == MARKER_BYTES
        && point != null
        && point.length == POINT_BYTES
        && Arrays.equals(point, Arrays.copyOfRange(marker, IDENTITY_BYTES * 2, MARKER_BYTES));
  }

  private static byte[] readExact(File path, int size) throws IOException {
    try (DataInputStream file = new DataInputStream(new FileInputStream(path))) {
      byte[] bytes = new byte[size];
      file.readFully(bytes);
      if (file.read() != -1) {
        throw new IOException("Unexpected installation item size");
      }
      return bytes;
    }
  }

  private static void atomicWrite(File path, byte[] bytes) throws Exception {
    File directory = path.getParentFile();
    File temp = File.createTempFile("write-", null, directory);
    try {
      try (FileOutputStream file = new FileOutputStream(temp)) {
        file.write(bytes);
        file.getFD().sync();
      }
      Os.rename(temp.getPath(), path.getPath());
      FileDescriptor dir =
          Os.open(directory.getPath(), OsConstants.O_RDONLY | OsConstants.O_NOFOLLOW, 0);
      try {
        if (!OsConstants.S_ISDIR(Os.fstat(dir).st_mode)) {
          throw new IOException("Installation marker parent is not a directory");
        }
        Os.fsync(dir);
      } finally {
        Os.close(dir);
      }
    } finally {
      temp.delete();
    }
  }

  private interface Operation<T> {
    T run(File dir, KeyStore store, String alias, byte[] point) throws Exception;
  }

  // Serializes marker and keystore changes across provider calls and app processes.
  private synchronized <T> T operate(String scope, boolean create, Operation<T> operation) {
    if (context == null || !validHandle(scope)) {
      return null;
    }
    try {
      File root = new File(context.getNoBackupFilesDir(), "shorebird-installation-v3");
      File dir = new File(root, scope);
      if (!dir.isDirectory() && (!create || (!dir.mkdirs() && !dir.isDirectory()))) {
        return null;
      }
      try (RandomAccessFile lock = new RandomAccessFile(new File(dir, "lock"), "rw");
          FileLock ignored = lock.getChannel().lock()) {
        File marker = new File(dir, "installation");
        byte[] record = marker.exists() ? readExact(marker, MARKER_BYTES) : null;
        String identity = record == null ? null : markerIdentity(record, scope);
        if (record != null && identity == null) {
          return null;
        }
        KeyStore store = KeyStore.getInstance(KEY_STORE);
        store.load(null);
        String alias = identity == null ? null : installAlias(scope, identity);
        byte[] publicPoint;
        if (alias == null || !store.containsAlias(alias)) {
          if (!create) {
            return null;
          }
          identity = newIdentity();
          alias = installAlias(scope, identity);
          if (store.containsAlias(alias)) {
            return null;
          }
          publicPoint = generate(store, alias);
          if (publicPoint == null) {
            return null;
          }
          // After interrupted publication only explicit enrollment may
          // generate another key, using a fresh alias.
          atomicWrite(marker, encodeMarker(scope, identity, publicPoint));
        } else {
          publicPoint = point(store, alias);
          if (!markerMatchesPoint(record, publicPoint)) {
            return null;
          }
        }
        return operation.run(dir, store, alias, publicPoint);
      }
    } catch (Exception unavailable) {
      return null;
    }
  }

  private static byte[] generate(KeyStore store, String alias) throws GeneralSecurityException {
    KeyPairGenerator generator =
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEY_STORE);
    generator.initialize(
        new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .build());
    generator.generateKeyPair();
    byte[] point = point(store, alias);
    if (point == null) {
      store.deleteEntry(alias);
    }
    return point;
  }

  private static void writeCoordinate(byte[] point, int offset, byte[] coordinate) {
    int count = Math.min(KEY_BYTES, coordinate.length);
    System.arraycopy(coordinate, coordinate.length - count, point, offset + KEY_BYTES - count, count);
  }

  private static byte[] point(KeyStore store, String alias) throws GeneralSecurityException {
    Certificate certificate = store.getCertificate(alias);
    if (certificate == null
        || !(certificate.getPublicKey() instanceof ECPublicKey)
        || !(store.getKey(alias, null) instanceof PrivateKey)) {
      return null;
    }
    ECPublicKey key = (ECPublicKey) certificate.getPublicKey();
    if (key.getW().getAffineX().signum() < 0
        || key.getW().getAffineY().signum() < 0
        || key.getW().getAffineX().bitLength() > 256
        || key.getW().getAffineY().bitLength() > 256) {
      return null;
    }
    byte[] point = new byte[POINT_BYTES];
    point[0] = 4;
    writeCoordinate(point, 1, key.getW().getAffineX().toByteArray());
    writeCoordinate(point, 33, key.getW().getAffineY().toByteArray());
    return point;
  }

  @Keep
  private byte[] publicPoint(String scope, boolean create) {
    return operate(scope, create, (dir, store, alias, point) -> point);
  }

  @Keep
  private byte[] signProof(String scope, byte[] message) {
    return operate(
        scope,
        false,
        (dir, store, alias, point) -> {
          Key key = store.getKey(alias, null);
          if (!(key instanceof PrivateKey)) {
            return null;
          }
          Signature signer = Signature.getInstance("SHA256withECDSA");
          signer.initSign((PrivateKey) key);
          signer.update(message);
          return signer.sign();
        });
  }

  private static SecretKey wrapper(KeyStore store, String alias, boolean create) throws Exception {
    String wrapAlias = alias + ":cache";
    Key existing = store.getKey(wrapAlias, null);
    if (existing instanceof SecretKey) {
      return (SecretKey) existing;
    }
    if (!create || existing != null || store.containsAlias(wrapAlias)) {
      return null;
    }
    KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEY_STORE);
    generator.init(
        new KeyGenParameterSpec.Builder(
                wrapAlias, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build());
    return generator.generateKey();
  }

  private static byte[] cacheContext(String alias, String handle) {
    return (CACHE_PREFIX + alias + ":" + handle).getBytes(StandardCharsets.US_ASCII);
  }

  @Keep
  private byte[] readKey(String scope, String handle) {
    if (!validHandle(handle)) {
      return null;
    }
    return operate(
        scope,
        false,
        (dir, store, alias, point) -> {
          SecretKey wrappingKey = wrapper(store, alias, false);
          if (wrappingKey == null) {
            return null;
          }
          byte[] stored = readExact(new File(dir, "key-" + handle), WRAPPED_BYTES);
          Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
          cipher.init(
              Cipher.DECRYPT_MODE, wrappingKey, new GCMParameterSpec(128, stored, 0, NONCE_BYTES));
          cipher.updateAAD(cacheContext(alias, handle));
          return cipher.doFinal(stored, NONCE_BYTES, stored.length - NONCE_BYTES);
        });
  }

  @Keep
  private boolean writeKey(String scope, String handle, byte[] key) {
    try {
      if (!validHandle(handle) || key == null || key.length != KEY_BYTES) {
        return false;
      }
      return Boolean.TRUE.equals(
          operate(
              scope,
              false,
              (dir, store, alias, point) -> {
                SecretKey wrappingKey = wrapper(store, alias, true);
                if (wrappingKey == null) {
                  return false;
                }
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, wrappingKey);
                cipher.updateAAD(cacheContext(alias, handle));
                byte[] nonce = cipher.getIV();
                byte[] wrapped = cipher.doFinal(key);
                if (nonce.length != NONCE_BYTES || wrapped.length + nonce.length != WRAPPED_BYTES) {
                  return false;
                }
                byte[] bytes = Arrays.copyOf(nonce, WRAPPED_BYTES);
                System.arraycopy(wrapped, 0, bytes, NONCE_BYTES, wrapped.length);
                atomicWrite(new File(dir, "key-" + handle), bytes);
                return true;
              }));
    } finally {
      if (key != null) {
        Arrays.fill(key, (byte) 0);
      }
    }
  }

  @Keep
  private boolean deleteKey(String scope, String handle) {
    if (!validHandle(handle)) {
      return false;
    }
    return Boolean.TRUE.equals(
        operate(
            scope,
            false,
            (dir, store, alias, point) -> {
              File item = new File(dir, "key-" + handle);
              return !item.exists() || item.delete();
            }));
  }
}
