// Copyright 2026 The Flutter Authors. All rights reserved.
// BSD-style license: see LICENSE.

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
typedef bool (*FlutterShorebirdPatchDecryptionKeyProvider)(const char* key_id,
                                                           const char* aad,
                                                           uint8_t* key_out,
                                                           size_t capacity,
                                                           size_t* written);
typedef bool (*FlutterShorebirdPatchDecryptionKeyProviderV2)(
    const char* key_id,
    const char* aad,
    const char* verified_selection_context_json,
    uint8_t* key_out,
    size_t capacity,
    size_t* written);
// Mutually exclusive with v1. Context strings are borrowed for this call only.
bool shorebird_set_patch_decryption_key_provider_v2(
    FlutterShorebirdPatchDecryptionKeyProviderV2 provider);
// Non-null enables required encrypted delivery; null disables it before init.
// Returns false after initialization. Requires strict signed-response policies.
bool shorebird_set_patch_decryption_key_provider(
    FlutterShorebirdPatchDecryptionKeyProvider provider);

// The callback table and ABI are defined in updater_engine.h.
struct ShorebirdInstallationKeyProviderV3;
bool shorebird_set_installation_key_provider_v3(
    const struct ShorebirdInstallationKeyProviderV3* provider);

// Begin after updater admission. Pass the returned public enrollment JSON
// through the app's authenticated account flow and free it after copying.
char* shorebird_begin_installation_enrollment_v3(void);
void shorebird_free_string(const char* value);
// Complete with the exact binding receipt returned by the authenticated app
// backend. The bytes are borrowed for this call and limited to 8 KiB.
bool shorebird_complete_installation_enrollment_v3(
    const uint8_t* binding_receipt_json,
    size_t length);
#ifdef __cplusplus
}
#endif
#endif  // FLUTTER_SHOREBIRD_PATCH_DECRYPTION_API_
