// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';

import 'package:crypto/crypto.dart' show sha256;
import 'package:file/memory.dart';
import 'package:flutter_tools/src/shorebird/shorebird_ed25519.dart';
import 'package:flutter_tools/src/shorebird/shorebird_release_trust.dart';
import 'package:test/test.dart';

import 'shorebird_release_trust_fixtures.dart';

ShorebirdReleaseTrust _verify(String bundle, {String? root, int minimum = 1}) =>
    verifyShorebirdReleaseTrust(
      utf8.encode(bundle),
      pinnedRoot: utf8.encode(root ?? rootPayload(1, <List<int>>[rootSeed])),
      minDelegationsVersion: minimum,
    );

String _defaultDelegations() => delegationsPayload(
  1,
  1,
  manifest: <List<int>>[manifestSeed],
  catalog: <List<int>>[catalogSeed],
);

String _signed(String delegations, [List<List<int>>? signers]) => bundle(
  const <Map<String, Object?>>[],
  envelope(
    kShorebirdReleaseDelegationsSignatureDomain,
    delegations,
    signers ?? <List<int>>[rootSeed],
  ),
);

Matcher _refused(String code) => throwsA(
  isA<ShorebirdReleaseTrustException>().having(
    (ShorebirdReleaseTrustException e) => e.code,
    'code',
    code,
  ),
);

void main() {
  test('the Python reference bundle verifies under its pinned root', () {
    final ShorebirdReleaseTrust trust = verifyShorebirdReleaseTrust(
      utf8.encode(kDevelopmentBundle),
      pinnedRoot: base64.decode(kDevelopmentRootPin),
    );
    expect(utf8.decode(base64.decode(kDevelopmentRootPin)), rootPayload(1, <List<int>>[rootSeed]));
    expect(trust.development, isTrue);
    expect(trust.rootVersion, 1);
    // The value release_trust.rs `PYTHON_DELEGATIONS_SHA256` pins.
    expect(
      trust.delegationsSha256,
      '79a604ff91d68aadcbd12c4fa4a3e42c5dce2b4d9ce71a1ef22dc3977cb994df',
    );
    expect(trust.compactBundle, kDevelopmentBundle);
    expect(trust.roleKey(ShorebirdSigningRole.buildManifest, keyId(manifestSeed)), isNotEmpty);
    // The repository's artifact-catalog development key is delegated for
    // that role only.
    const catalogKey = 'sha256:86d46e09d92b413100bb65c1f098235ed23ddb84e081b574c20be11d15fd6584';
    expect(trust.roleKey(ShorebirdSigningRole.artifactCatalog, catalogKey), isNotEmpty);
    expect(
      () => trust.roleKey(ShorebirdSigningRole.buildManifest, catalogKey),
      _refused('manifest_signer_role'),
    );
  });

  test('an operator root is not a development root', () {
    final ShorebirdReleaseTrust trust = _verify(operatorBundle(), root: operatorRoot);
    expect(trust.development, isFalse);
    expect(trust.rootSha256, 'sha256:${sha256.convert(utf8.encode(operatorRoot))}');
  });

  test('role confusion, unknown, revoked and rotated-out keys are refused', () {
    final ShorebirdReleaseTrust trust = _verify(_signed(_defaultDelegations()));
    for (final confused in <List<int>>[catalogSeed, rootSeed]) {
      expect(
        () => trust.roleKey(ShorebirdSigningRole.buildManifest, keyId(confused)),
        _refused('manifest_signer_role'),
      );
    }
    expect(
      () => trust.roleKey(ShorebirdSigningRole.buildManifest, keyId(strangerSeed)),
      _refused('manifest_untrusted_signer'),
    );
    final ShorebirdReleaseTrust rotated = _verify(
      _signed(
        delegationsPayload(
          2,
          1,
          manifest: <List<int>>[nextManifestSeed],
          revoked: <String>[keyId(manifestSeed)],
        ),
      ),
      minimum: 2,
    );
    expect(
      () => rotated.roleKey(ShorebirdSigningRole.buildManifest, keyId(manifestSeed)),
      _refused('manifest_signer_revoked'),
    );
    expect(
      rotated.roleKey(ShorebirdSigningRole.buildManifest, keyId(nextManifestSeed)),
      isNotEmpty,
    );
    // The old delegations under a raised floor.
    expect(() => _verify(_signed(_defaultDelegations()), minimum: 2), _refused('trust_rollback'));
  });

  test('delegations must be signed by a threshold of the root', () {
    for (final signers in <List<List<int>>>[
      <List<int>>[manifestSeed],
      <List<int>>[strangerSeed],
    ]) {
      expect(() => _verify(_signed(_defaultDelegations(), signers)), _refused('trust_unverified'));
    }
    // A root-domain signature over delegations bytes is not accepted.
    expect(
      () => _verify(
        bundle(
          const <Map<String, Object?>>[],
          envelope(kShorebirdReleaseRootSignatureDomain, _defaultDelegations(), <List<int>>[
            rootSeed,
          ]),
        ),
      ),
      _refused('trust_unverified'),
    );
    final String twoOfTwo = rootPayload(1, <List<int>>[rootSeed, nextRootSeed], threshold: 2);
    expect(
      () => _verify(_signed(_defaultDelegations()), root: twoOfTwo),
      _refused('trust_unverified'),
    );
    expect(
      _verify(
        _signed(_defaultDelegations(), <List<int>>[rootSeed, nextRootSeed]),
        root: twoOfTwo,
      ).rootVersion,
      1,
    );
  });

  test('a root rotation needs both thresholds and no gap', () {
    final String next = rootPayload(2, <List<int>>[nextRootSeed]);
    final Map<String, Object?> delegations = envelope(
      kShorebirdReleaseDelegationsSignatureDomain,
      delegationsPayload(1, 2, manifest: <List<int>>[manifestSeed]),
      <List<int>>[nextRootSeed],
    );
    final ShorebirdReleaseTrust trust = _verify(
      bundle(<Map<String, Object?>>[
        envelope(kShorebirdReleaseRootSignatureDomain, next, <List<int>>[rootSeed, nextRootSeed]),
      ], delegations),
    );
    expect(trust.rootVersion, 2);
    for (final only in <List<int>>[rootSeed, nextRootSeed]) {
      expect(
        () => _verify(
          bundle(<Map<String, Object?>>[
            envelope(kShorebirdReleaseRootSignatureDomain, next, <List<int>>[only]),
          ], delegations),
        ),
        _refused('trust_unverified'),
      );
    }
    final String skipped = rootPayload(3, <List<int>>[nextRootSeed]);
    expect(
      () => _verify(
        bundle(<Map<String, Object?>>[
          envelope(kShorebirdReleaseRootSignatureDomain, skipped, <List<int>>[
            rootSeed,
            nextRootSeed,
          ]),
        ], delegations),
      ),
      _refused('trust_unverified'),
    );
  });

  test('malformed bundles, payloads and pins are refused', () {
    final String good = _signed(_defaultDelegations());
    for (final bad in <String>[
      '',
      '{}',
      good.replaceFirst('"contract_version":2', '"contract_version":1'),
      good.replaceFirst('{', '{"x":1,'),
      'x' * (kShorebirdReleaseTrustMaxBytes + 1),
      // Same key in two roles; a root key delegated; a revoked key delegated.
      _signed(
        delegationsPayload(
          1,
          1,
          manifest: <List<int>>[manifestSeed],
          catalog: <List<int>>[manifestSeed],
        ),
      ),
      _signed(delegationsPayload(1, 1, manifest: <List<int>>[rootSeed])),
      _signed(
        delegationsPayload(
          1,
          1,
          manifest: <List<int>>[manifestSeed],
          revoked: <String>[keyId(manifestSeed)],
        ),
      ),
      // A non-canonical payload (whitespace) under a valid signature.
      _signed(_defaultDelegations().replaceFirst(',', ', ')),
    ]) {
      expect(() => _verify(bad), _refused('trust_malformed'), reason: bad);
    }
    for (final pin in <String>[
      '',
      '{}',
      rootPayload(1, <List<int>>[rootSeed], threshold: 2),
    ]) {
      expect(() => _verify(good, root: pin), _refused('trust_malformed'), reason: pin);
    }
  });

  test('build-time checks: expiry and key validity windows', () {
    final ShorebirdReleaseTrust trust = _verify(
      _signed(
        delegationsPayload(
          1,
          1,
          manifest: <List<int>>[manifestSeed],
          notBefore: '2027-01-01T00:00:00Z',
          notAfter: '2028-01-01T00:00:00Z',
        ),
      ),
    );
    final String id = keyId(manifestSeed);
    expect(
      trust.roleKey(ShorebirdSigningRole.buildManifest, id, at: DateTime.utc(2027, 6)),
      ed25519PublicKey(manifestSeed),
    );
    for (final outside in <DateTime>[DateTime.utc(2026, 12), DateTime.utc(2028)]) {
      expect(
        () => trust.roleKey(ShorebirdSigningRole.buildManifest, id, at: outside),
        _refused('signer_outside_window'),
      );
    }
    expect(
      () => trust.roleKey(ShorebirdSigningRole.buildManifest, id, at: DateTime.utc(2036, 12)),
      _refused('trust_expired'),
    );
  });

  group('security & parity regression tests (contract §10)', () {
    List<int> distinctSeed(int n) => List<int>.generate(
      32,
      (int i) => i == 0
          ? n
          : i == 31
          ? ((n * 7 + 3) & 0xff)
          : 0x42,
    );

    Map<String, Object?> rawEnvelope(
      String domain,
      List<int> payloadBytes,
      List<List<int>> signers,
    ) {
      final List<int> message = utf8.encode('$domain${sha256.convert(payloadBytes)}');
      return <String, Object?>{
        'payload': base64.encode(payloadBytes),
        'signatures': <Object?>[
          for (final List<int> s in signers)
            <String, Object?>{
              'key_id': keyId(s),
              'signature': base64.encode(ed25519Sign(s, message)),
            },
        ],
      };
    }

    test('rejects same-version forks, unsigned/repeated anchors, and out-of-order chains', () {
      final String pinV1 = rootPayload(1, <List<int>>[nextRootSeed]);
      final String v1Fork = rootPayload(1, <List<int>>[strangerSeed]);
      final List<int> v2Seed = distinctSeed(20);
      final String v2Valid = rootPayload(2, <List<int>>[v2Seed]);
      final String v2Fork = rootPayload(2, <List<int>>[strangerSeed]);

      final Map<String, Object?> delV1 = envelope(
        kShorebirdReleaseDelegationsSignatureDomain,
        delegationsPayload(1, 1, manifest: <List<int>>[manifestSeed]),
        <List<int>>[nextRootSeed],
      );
      final Map<String, Object?> delV2 = envelope(
        kShorebirdReleaseDelegationsSignatureDomain,
        delegationsPayload(1, 2, manifest: <List<int>>[manifestSeed]),
        <List<int>>[v2Seed],
      );

      final Map<String, Object?> v1AnchorOk = envelope(
        kShorebirdReleaseRootSignatureDomain,
        pinV1,
        <List<int>>[nextRootSeed],
      );
      final Map<String, Object?> v1AnchorBadSig = envelope(
        kShorebirdReleaseRootSignatureDomain,
        pinV1,
        <List<int>>[strangerSeed],
      );
      final Map<String, Object?> v1ForkEnv = envelope(
        kShorebirdReleaseRootSignatureDomain,
        v1Fork,
        <List<int>>[strangerSeed],
      );
      final Map<String, Object?> v2ValidEnv = envelope(
        kShorebirdReleaseRootSignatureDomain,
        v2Valid,
        <List<int>>[nextRootSeed, v2Seed],
      );
      final Map<String, Object?> v2ForkEnv = envelope(
        kShorebirdReleaseRootSignatureDomain,
        v2Fork,
        <List<int>>[nextRootSeed, strangerSeed],
      );

      for (final (String label, String doc, String pin) in <(String, String, String)>[
        ('same-version fork at pinned v1', bundle(<Map<String, Object?>>[v1ForkEnv], delV1), pinV1),
        ('unsigned/bad-sig anchor at v1', bundle(<Map<String, Object?>>[v1AnchorBadSig], delV1), pinV1),
        ('repeated v1 anchor', bundle(<Map<String, Object?>>[v1AnchorOk, v1AnchorOk], delV1), pinV1),
        ('same-version fork at v2', bundle(<Map<String, Object?>>[v2ValidEnv, v2ForkEnv], delV2), pinV1),
        ('out-of-order post-pin v2 then v1', bundle(<Map<String, Object?>>[v2ValidEnv, v1AnchorOk], delV2), pinV1),
        ('pre-pin entry under v2 pin', bundle(<Map<String, Object?>>[v1AnchorOk, v2ValidEnv], delV2), v2Valid),
        (
          'pre-pin fork under v2 pin',
          bundle(<Map<String, Object?>>[v1AnchorOk, v1ForkEnv, v2ValidEnv], delV2),
          v2Valid,
        ),
      ]) {
        expect(() => _verify(doc, root: pin), _refused('trust_unverified'), reason: label);
      }
    });

    test('flags intermediate development root key injected in prod v1 -> dev v2 -> prod v3', () {
      final List<int> v1Seed = nextRootSeed;
      final List<int> devSeed = rootSeed; // DEVELOPMENT-ONLY root seed [1]*32
      final List<int> v3Seed = distinctSeed(33);
      final String v1 = rootPayload(1, <List<int>>[v1Seed]);
      final String v2Dev = rootPayload(2, <List<int>>[devSeed]);
      final String v3Prod = rootPayload(3, <List<int>>[v3Seed]);

      final String doc = bundle(
        <Map<String, Object?>>[
          envelope(kShorebirdReleaseRootSignatureDomain, v2Dev, <List<int>>[v1Seed, devSeed]),
          envelope(kShorebirdReleaseRootSignatureDomain, v3Prod, <List<int>>[devSeed, v3Seed]),
        ],
        envelope(
          kShorebirdReleaseDelegationsSignatureDomain,
          delegationsPayload(1, 3, manifest: <List<int>>[manifestSeed]),
          <List<int>>[v3Seed],
        ),
      );
      final ShorebirdReleaseTrust trust = _verify(doc, root: v1);
      expect(trust.rootVersion, 3);
      expect(trust.development, isTrue);
    });

    test('enforces combined 32-key cap, 16-entry chain cap, signature cap, and unique revoked_key_ids', () {
      final seeds = List<List<int>>.generate(65, (int i) => distinctSeed(i + 10));
      // Combined 16 + 16 = 32 keys passes.
      final String ok32 = _signed(
        delegationsPayload(
          1,
          1,
          manifest: seeds.sublist(0, 16),
          catalog: seeds.sublist(16, 32),
        ),
      );
      expect(_verify(ok32).delegationsVersion, 1);

      // Combined 17 + 16 = 33 keys fails with trust_malformed.
      final String overCombined33 = _signed(
        delegationsPayload(
          1,
          1,
          manifest: seeds.sublist(0, 17),
          catalog: seeds.sublist(17, 33),
        ),
      );
      expect(utf8.encode(overCombined33).length, lessThanOrEqualTo(kShorebirdReleaseTrustMaxBytes));
      expect(() => _verify(overCombined33), _refused('trust_malformed'));

      // 33 keys in a single role or in a root document fail with trust_malformed.
      expect(
        () => _verify(_signed(delegationsPayload(1, 1, manifest: seeds.sublist(0, 33)))),
        _refused('trust_malformed'),
      );
      expect(
        () => _verify(_signed(_defaultDelegations()), root: rootPayload(1, seeds.sublist(0, 33))),
        _refused('trust_malformed'),
      );

      // >16 chain entries (17 entries) fails with trust_malformed.
      final Map<String, Object?> anchor = envelope(
        kShorebirdReleaseRootSignatureDomain,
        rootPayload(1, <List<int>>[rootSeed]),
        <List<int>>[rootSeed],
      );
      final String overChain = bundle(
        List<Map<String, Object?>>.filled(17, anchor),
        envelope(kShorebirdReleaseDelegationsSignatureDomain, _defaultDelegations(), <List<int>>[
          rootSeed,
        ]),
      );
      expect(utf8.encode(overChain).length, lessThanOrEqualTo(kShorebirdReleaseTrustMaxBytes));
      expect(() => _verify(overChain), _refused('trust_malformed'));

      // >64 signatures on an envelope fails with trust_malformed.
      final String overSigs = bundle(
        const <Map<String, Object?>>[],
        envelope(kShorebirdReleaseDelegationsSignatureDomain, _defaultDelegations(), seeds),
      );
      expect(utf8.encode(overSigs).length, lessThanOrEqualTo(kShorebirdReleaseTrustMaxBytes));
      expect(() => _verify(overSigs), _refused('trust_malformed'));

      // Duplicate revoked_key_ids fails with trust_malformed.
      final String dupRevoked = _signed(
        delegationsPayload(
          1,
          1,
          manifest: <List<int>>[manifestSeed],
          revoked: <String>[keyId(strangerSeed), keyId(strangerSeed)],
        ),
      );
      expect(() => _verify(dupRevoked), _refused('trust_malformed'));

      // issued_at >= expires_at fails with trust_malformed.
      final String badWindow = _signed(
        delegationsPayload(
          1,
          1,
          manifest: <List<int>>[manifestSeed],
          issuedAt: '2030-01-01T00:00:00Z',
          expiresAt: '2030-01-01T00:00:00Z',
        ),
      );
      expect(() => _verify(badWindow), _refused('trust_malformed'));
    });

    test('rejects UTF-8 BOM, unicode-escaped duplicate keys, non-canonical JSON, and deep nesting', () {
      final bom = <int>[0xef, 0xbb, 0xbf];
      final String rootV1 = rootPayload(1, <List<int>>[rootSeed]);
      final String del = _defaultDelegations();

      // UTF-8 BOM on signed delegations payload, signed root payload, pinned root, and outer bundle.
      final String bomDelBundle = bundle(
        const <Map<String, Object?>>[],
        rawEnvelope(
          kShorebirdReleaseDelegationsSignatureDomain,
          <int>[...bom, ...utf8.encode(del)],
          <List<int>>[rootSeed],
        ),
      );
      expect(() => _verify(bomDelBundle), _refused('trust_malformed'));

      final String v2 = rootPayload(2, <List<int>>[nextRootSeed]);
      final String bomV2Bundle = bundle(
        <Map<String, Object?>>[
          rawEnvelope(
            kShorebirdReleaseRootSignatureDomain,
            <int>[...bom, ...utf8.encode(v2)],
            <List<int>>[rootSeed, nextRootSeed],
          ),
        ],
        envelope(
          kShorebirdReleaseDelegationsSignatureDomain,
          delegationsPayload(1, 2, manifest: <List<int>>[manifestSeed]),
          <List<int>>[nextRootSeed],
        ),
      );
      expect(() => _verify(bomV2Bundle), _refused('trust_malformed'));

      expect(
        () => verifyShorebirdReleaseTrust(
          <int>[...bom, ...utf8.encode(_signed(del))],
          pinnedRoot: utf8.encode(rootV1),
        ),
        _refused('trust_malformed'),
      );
      expect(
        () => verifyShorebirdReleaseTrust(
          utf8.encode(_signed(del)),
          pinnedRoot: <int>[...bom, ...utf8.encode(rootV1)],
        ),
        _refused('trust_malformed'),
      );

      // Duplicate JSON keys with \uXXXX escapes in outer bundle and signed payload.
      final String good = _signed(del);
      final String escapedDupOuter = good.replaceFirst(
        '"schema":"open-shorebird.release-trust"',
        r'"schema":"open-shorebird.release-trust","\u0073chema":"open-shorebird.release-trust"',
      );
      expect(() => _verify(escapedDupOuter), _refused('trust_malformed'));

      final String escapedDupDel = del.replaceFirst(
        '"version":1',
        r'"version":1,"\u0076ersion":1',
      );
      expect(() => _verify(_signed(escapedDupDel)), _refused('trust_malformed'));

      // Non-canonical JSON (unsorted keys) in signed delegations and rotated root payload.
      const unsortedDel =
          '{"version":1,"schema":"open-shorebird.release-delegations","root_version":1,'
          '"roles":{"artifact-catalog":[],"build-manifest":[]},"revoked_key_ids":[],'
          '"issued_at":"2026-11-01T00:00:00Z","expires_at":"2036-11-01T00:00:00Z",'
          '"contract_version":2}';
      expect(() => _verify(_signed(unsortedDel)), _refused('trust_malformed'));

      final String wsV2 = v2.replaceFirst(':', ': ');
      expect(
        () => _verify(
          bundle(
            <Map<String, Object?>>[
              envelope(kShorebirdReleaseRootSignatureDomain, wsV2, <List<int>>[
                rootSeed,
                nextRootSeed,
              ]),
            ],
            envelope(
              kShorebirdReleaseDelegationsSignatureDomain,
              delegationsPayload(1, 2, manifest: <List<int>>[manifestSeed]),
              <List<int>>[nextRootSeed],
            ),
          ),
        ),
        _refused('trust_malformed'),
      );

      // Deeply nested JSON (>128 depth) fails cleanly without stack overflow.
      final deeplyNested = '${'[' * 200}${']' * 200}';
      expect(() => _verify(deeplyNested), _refused('trust_malformed'));
    });

    test('loadShorebirdReleaseTrust rejects non-canonical root pin base64 and oversized files', () {
      final fs = MemoryFileSystem.test();
      fs.file('/trust.json')
        ..createSync()
        ..writeAsStringSync(operatorBundle());
      final String validPin = base64.encode(utf8.encode(operatorRoot));
      expect(
        loadShorebirdReleaseTrust(
          <String, String>{
            kShorebirdReleaseTrustEnvVar: '/trust.json',
            kShorebirdReleaseRootEnvVar: validPin,
          },
          fs,
        ).rootVersion,
        1,
      );

      // Corrupt an unused trailing padding bit in the base64 root pin if padded, or test 'AB=='.
      final nonCanonicalPin = validPin.endsWith('==')
          ? '${validPin.substring(0, validPin.length - 3)}B=='
          : validPin.endsWith('=')
          ? '${validPin.substring(0, validPin.length - 2)}B='
          : 'AB==';
      expect(
        () => loadShorebirdReleaseTrust(
          <String, String>{
            kShorebirdReleaseTrustEnvVar: '/trust.json',
            kShorebirdReleaseRootEnvVar: nonCanonicalPin,
          },
          fs,
        ),
        throwsFormatException,
      );

      // Oversized file (> 32 KiB) is rejected before parsing.
      fs.file('/oversized.json')
        ..createSync()
        ..writeAsBytesSync(List<int>.filled(kShorebirdReleaseTrustMaxBytes + 1, 0x20));
      expect(
        () => loadShorebirdReleaseTrust(
          <String, String>{
            kShorebirdReleaseTrustEnvVar: '/oversized.json',
            kShorebirdReleaseRootEnvVar: validPin,
          },
          fs,
        ),
        throwsFormatException,
      );
    });
  });
}
