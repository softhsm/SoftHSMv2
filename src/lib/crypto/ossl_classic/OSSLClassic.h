/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLClassic.h

 OpenSSL 3.0 functions for the libraries that only have the OpenSSL 1.1.1 API
 *****************************************************************************/

#ifndef _SOFTHSM_V2_OSSLCLASSIC_H
#define _SOFTHSM_V2_OSSLCLASSIC_H

#include "config.h"
#include <openssl/opensslv.h>
#include <openssl/bn.h>
#include <openssl/dh.h>
#include <openssl/dsa.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#ifdef WITH_ECC
#include <openssl/ec.h>
#endif

#if OPENSSL_VERSION_NUMBER < 0x30000000L

// The older function takes over the exponent
static inline int EVP_PKEY_CTX_set1_rsa_keygen_pubexp(EVP_PKEY_CTX* ctx, BIGNUM* pubexp)
{
	BIGNUM* copy = BN_dup(pubexp);
	if (copy == NULL) return 0;

	int rv = EVP_PKEY_CTX_set_rsa_keygen_pubexp(ctx, copy);
	if (rv <= 0) BN_free(copy);

	return rv;
}

#endif

namespace OSSL
{
	// The DH secret is padded after the derivation
	static inline bool padDHSecret(EVP_PKEY_CTX* /*ctx*/)
	{
		return true;
	}

	// Put the low-level key in a new EVP_PKEY that takes it over,
	// the key is freed when that fails
	static inline EVP_PKEY* newPKey(RSA* rsa)
	{
		EVP_PKEY* pkey = EVP_PKEY_new();
		if (pkey != NULL && EVP_PKEY_assign_RSA(pkey, rsa)) return pkey;

		EVP_PKEY_free(pkey);
		RSA_free(rsa);
		return NULL;
	}

	static inline EVP_PKEY* newPKey(DSA* dsa)
	{
		EVP_PKEY* pkey = EVP_PKEY_new();
		if (pkey != NULL && EVP_PKEY_assign_DSA(pkey, dsa)) return pkey;

		EVP_PKEY_free(pkey);
		DSA_free(dsa);
		return NULL;
	}

	static inline EVP_PKEY* newPKey(DH* dh)
	{
		EVP_PKEY* pkey = EVP_PKEY_new();
		if (pkey != NULL && EVP_PKEY_assign_DH(pkey, dh)) return pkey;

		EVP_PKEY_free(pkey);
		DH_free(dh);
		return NULL;
	}

#ifdef WITH_ECC
	static inline EVP_PKEY* newPKey(EC_KEY* eckey)
	{
		EVP_PKEY* pkey = EVP_PKEY_new();
		if (pkey == NULL || !EVP_PKEY_assign_EC_KEY(pkey, eckey))
		{
			EVP_PKEY_free(pkey);
			EC_KEY_free(eckey);
			return NULL;
		}

		// OpenSSL 3 makes an SM2 key of a key on the SM2 curve
		if (EVP_PKEY_id(pkey) != EVP_PKEY_EC)
		{
			EVP_PKEY_free(pkey);
			return NULL;
		}

		return pkey;
	}
#endif
}

#endif // !_SOFTHSM_V2_OSSLCLASSIC_H
