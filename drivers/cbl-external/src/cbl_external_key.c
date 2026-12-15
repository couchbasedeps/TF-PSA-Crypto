/*
 *  PSA opaque driver for externally-stored private keys.
 *  See cbl_external_key.h. Added for Couchbase Lite.
 */
/*  Copyright Couchbase, Inc.
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#include "cbl_external_key.h"

#include <string.h>

psa_status_t cbl_external_opaque_import_key(
    const psa_key_attributes_t *attributes,
    const uint8_t *data, size_t data_length,
    uint8_t *key_buffer, size_t key_buffer_size, size_t *key_buffer_length,
    size_t *bits)
{
    if (psa_get_key_type(attributes) != PSA_KEY_TYPE_RSA_KEY_PAIR) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (data_length != sizeof(cbl_external_key_t)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (key_buffer_size < sizeof(cbl_external_key_t)) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    cbl_external_key_t key;
    memcpy(&key, data, sizeof(key));
    if (key.magic != CBL_EXTERNAL_KEY_MAGIC || key.ops == NULL || key.bits == 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    memcpy(key_buffer, &key, sizeof(key));
    *key_buffer_length = sizeof(key);
    *bits = key.bits;
    return PSA_SUCCESS;
}

psa_status_t cbl_external_opaque_export_public_key(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    uint8_t *data, size_t data_size, size_t *data_length)
{
    (void) attributes;
    cbl_external_key_t key;
    if (key_buffer == NULL || key_buffer_size != sizeof(key)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    memcpy(&key, key_buffer, sizeof(key));
    if (key.ops->export_public_key == NULL) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    return key.ops->export_public_key(key.context, data, data_size, data_length);
}

psa_status_t cbl_external_opaque_signature_sign_hash(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    psa_algorithm_t alg, const uint8_t *hash, size_t hash_length,
    uint8_t *signature, size_t signature_size, size_t *signature_length)
{
    (void) attributes;
    cbl_external_key_t key;
    if (key_buffer == NULL || key_buffer_size != sizeof(key)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    memcpy(&key, key_buffer, sizeof(key));
    if (key.ops->sign_hash == NULL) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    return key.ops->sign_hash(key.context, alg, hash, hash_length,
                              signature, signature_size, signature_length);
}
