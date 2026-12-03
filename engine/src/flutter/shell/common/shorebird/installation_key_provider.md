# Installation keys for selection protocol 3

After the engine admits the signed package, the platform store registers with
the Rust updater. On explicit enrollment, the updater opens or creates the
installation key and returns its public point and admitted target identity.
The application's account backend associates that point with an authenticated
customer and submits the binding to Shorebird. The application passes the
backend's binding receipt to the updater to complete the current enrollment.
The updater owns the provisioning origin, challenge validation, grant checks,
and the scope of any key passed to the interpreter or native loader.

| Platform | Signing key | Grant-key storage |
| --- | --- | --- |
| Android | AndroidKeyStore P-256 | A distinct AndroidKeyStore AES-256 key wraps each entry with AES-GCM. AAD binds the installation alias and the complete grant handle. The marker and wrapped files live in an app-scoped subdirectory of `getNoBackupFilesDir()/shorebird-installation-v3`. |
| iOS and macOS | A permanent P-256 key in the device-local Data Protection Keychain. The provider attempts Secure Enclave generation first and uses software Keychain storage when Secure Enclave is unavailable. | Device-only, nonsynchronizing Keychain items in the main app's private application-identifier access group. The item data contains the complete grant handle. The `installation-v3/<Shorebird app ID>` marker directory under updater application storage is excluded from backup. |
| Windows | A persisted user-scoped CNG P-256 key. The platform KSP is used where supported, with the Microsoft Software KSP for software keys. | Current-user DPAPI binds the local protected item to the cache context. The marker namespace is under LocalAppData. |
| Linux | A software P-256 PKCS#8 key stored in the authenticated desktop session's Secret Service. | Context-bound secrets in the same service. The marker namespace is under the user's XDG cache directory. Protection against other software under the same login depends on the desktop and Secret Service backend. |

Missing, locked, or inaccessible storage defers protected content. Opening an
existing installation never generates a replacement key or searches for keys
using the app ID. A lost marker requires a new key and authenticated account
enrollment. The updater journal and installation ID can survive without the OS
key, and those files alone cannot recover access to protected content.

The marker and signing alias bind the admitted Shorebird app ID and installation
storage namespace. Apple also binds the exact Keychain access group. Apple and
Android check that the reopened key's public point matches the point stored in
the marker. A release version change within the same app and storage namespace
keeps the identity. A change to the installed app ID selects a separate marker
and signing alias, including when the Android package ID stays the same.

On desktop, installing another copy of the executable while retaining the
marker directory preserves the same installation. A desktop installer that
provisions a fresh installation must reset only its dedicated marker namespace.
Normal updates and repairs preserve the marker. Removing old aliases or cached
grant entries is separate from eligibility and must respect OS ownership.

## Apple release signing

Use an explicit App ID for the main application's bundle identifier and
provision the app's private Keychain access group. The group is the concrete
App ID prefix, a period, and the exact bundle identifier. The App ID prefix
can differ from the Team ID. Put the entitlement and any required profile on
the main application. The Flutter framework inherits the running process's
Keychain identity. [Apple entitlement and profile documentation](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)

- On macOS, the engine reads `com.apple.application-identifier` from the
  running code signature. For Developer ID distribution, embed an Apple-issued
  Developer ID provisioning profile in
  `Contents/embedded.provisionprofile` that authorizes the signed
  application identifier and allows access to this group. Include the
  application-identifier entitlement in the final Developer ID signature.
  [Apple Data Protection Keychain requirements](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains)
- On a Mac App Store submission, verify the signed app entitlement and its
  authorization in the embedded profile. An Apple Store-processed build can
  omit the profile. Verify its actual Store signature and app entitlement.
  [Apple requirements for distribution-signed code](https://developer.apple.com/documentation/xcode/creating-distribution-signed-code-for-the-mac)
- On iOS, add `ShorebirdInstallationKeyAccessGroup` to the main app's signed
  `Info.plist` with the Xcode value
  `$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)`. The final expanded
  value must exactly match the signed `application-identifier` entitlement.
  Keep the setting in the main bundle's nonlocalized Info dictionary and
  verify the matching profile on developer-signed exports.

The engine uses one exact group on every Keychain lookup and write. Shared
access groups are outside this provider configuration. The OS enforces the
entitlements of other processes, including any sibling app a publisher
intentionally authorizes for the same group. Missing signing metadata,
unavailable Keychain access, or a locked device defers protected content.

Record the actual provider and storage class when validating a deployed build.
A provider mock exercises the updater contract. Hardware status requires OS
evidence such as Secure Enclave attributes, Android KeyInfo, or the Windows
platform KSP result.

For a release library, run the symbol gate with LLVM tooling matched to the
binary. Use `--format macho` for an Apple framework, `--format elf` for a
Linux or Android shared object, or `--format pe` for a Windows DLL.

```sh
python3 check_installation_provider_exports.py --format macho Flutter.framework/Flutter
```
