/**
 * \file cbl_external_key.h
 *
 * \brief PSA opaque driver for private keys whose key material lives outside
 *        this process (for example in the macOS/iOS Keychain or in a Windows
 *        NCrypt provider).
 *
 * This replaces the "RSA-alt" mechanism of Mbed TLS 3.x. A key is imported
 * into PSA with the location #CBL_EXTERNAL_KEY_LOCATION and a
 * #cbl_external_key_t as its "key data". PSA stores that descriptor and
 * forwards signing and public-key export to the callbacks in
 * #cbl_external_key_ops_t, which never see key material because there is none.
 *
 * Decryption is not supported: Mbed TLS 4.x has no RSA key exchange, so TLS
 * never decrypts with the private key.
 *
 * Added for Couchbase Lite; not part of upstream TF-PSA-Crypto.
 */
/*  Copyright Couchbase, Inc.
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */
#ifndef CBL_EXTERNAL_KEY_H
#define CBL_EXTERNAL_KEY_H

#include "psa/crypto.h"

/* The dispatch layer only calls opaque drivers when this is defined. */
#ifndef PSA_CRYPTO_ACCELERATOR_DRIVER_PRESENT
#define PSA_CRYPTO_ACCELERATOR_DRIVER_PRESENT
#endif

#ifdef __cplusplus
extern "C" {
#endif

/** Key location (a vendor-defined one) that dispatches to this driver. */
#define CBL_EXTERNAL_KEY_LOCATION ((psa_key_location_t) 0x800001)

/** Lifetime to give to a key imported into this driver (volatile). */
#define CBL_EXTERNAL_KEY_LIFETIME \
    PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(PSA_KEY_PERSISTENCE_VOLATILE, \
                                                   CBL_EXTERNAL_KEY_LOCATION)

/**
 * Operations on an external private key. Each returns a PSA status code.
 * Any callback may be NULL, in which case the operation is not supported.
 *
 * The callbacks may be called from any thread that uses the PSA key, and
 * must not call back into PSA functions that take the key slot lock for the
 * same key.
 */
typedef struct cbl_external_key_ops {
    /** Sign a hash. \p alg is the full PSA signature algorithm, such as
     *  PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256). */
    psa_status_t (*sign_hash)(void *context, psa_algorithm_t alg,
                              const uint8_t *hash, size_t hash_length,
                              uint8_t *signature, size_t signature_size,
                              size_t *signature_length);

    /** Write the public key in PSA's export format (for RSA, a DER
     *  RSAPublicKey, as psa_export_public_key() produces). */
    psa_status_t (*export_public_key)(void *context,
                                      uint8_t *data, size_t data_size,
                                      size_t *data_length);
} cbl_external_key_ops_t;

#define CBL_EXTERNAL_KEY_MAGIC ((uint32_t) 0x4b454243) /* "CBEK" */

/**
 * The "key data" passed to psa_import_key() for a key with
 * #CBL_EXTERNAL_KEY_LOCATION. PSA keeps a copy of this structure; \c ops and
 * \c context must stay valid until the PSA key is destroyed.
 */
typedef struct cbl_external_key {
    uint32_t magic;                    /**< Must be #CBL_EXTERNAL_KEY_MAGIC. */
    size_t bits;                       /**< Size of the key in bits. */
    const cbl_external_key_ops_t *ops; /**< The operations; not NULL. */
    void *context;                     /**< Passed to every callback. */
} cbl_external_key_t;

/** Entry points called by the generated driver dispatch layer. */
psa_status_t cbl_external_opaque_import_key(
    const psa_key_attributes_t *attributes,
    const uint8_t *data, size_t data_length,
    uint8_t *key_buffer, size_t key_buffer_size, size_t *key_buffer_length,
    size_t *bits);

psa_status_t cbl_external_opaque_export_public_key(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    uint8_t *data, size_t data_size, size_t *data_length);

psa_status_t cbl_external_opaque_signature_sign_hash(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    psa_algorithm_t alg, const uint8_t *hash, size_t hash_length,
    uint8_t *signature, size_t signature_size, size_t *signature_length);

#ifdef __cplusplus
}
#endif

#endif /* CBL_EXTERNAL_KEY_H */
