/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 softhsm2-keyconv-ossl-provider.cpp

 Creating the keys with the provider API of OpenSSL
 *****************************************************************************/

#include <config.h>
#define KEYCONV_OSSL
#include "softhsm2-keyconv-ossl.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>

// A number of the key and where it is in the key material
struct key_number_t {
	const char* name;
	int tag;
};

// Create the key from its numbers
static EVP_PKEY* crypto_pkey(const char* type, const key_number_t* numbers, size_t count, key_material_t* pkey)
{
	BIGNUM* bns[8] = { NULL };
	OSSL_PARAM* params = NULL;
	EVP_PKEY* ossl_pkey = NULL;
	OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
	EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(NULL, type, NULL);
	bool ok = bld != NULL && ctx != NULL;

	for (size_t i = 0; ok && i < count; i++)
	{
		bns[i] = BN_bin2bn((unsigned char*)pkey[numbers[i].tag].big, pkey[numbers[i].tag].size, NULL);
		ok = bns[i] != NULL && OSSL_PARAM_BLD_push_BN(bld, numbers[i].name, bns[i]);
	}

	if (!ok ||
	    (params = OSSL_PARAM_BLD_to_param(bld)) == NULL ||
	    EVP_PKEY_fromdata_init(ctx) <= 0 ||
	    EVP_PKEY_fromdata(ctx, &ossl_pkey, EVP_PKEY_KEYPAIR, params) <= 0)
	{
		ossl_pkey = NULL;
	}

	OSSL_PARAM_free(params);
	EVP_PKEY_CTX_free(ctx);
	OSSL_PARAM_BLD_free(bld);
	for (size_t i = 0; i < count; i++)
	{
		BN_clear_free(bns[i]);
	}

	return ossl_pkey;
}

// Create the RSA key from the key material
EVP_PKEY* crypto_rsa_pkey(key_material_t* pkey)
{
	static const key_number_t numbers[] = {
		{ OSSL_PKEY_PARAM_RSA_N,            TAG_MODULUS },
		{ OSSL_PKEY_PARAM_RSA_E,            TAG_PUBEXP },
		{ OSSL_PKEY_PARAM_RSA_D,            TAG_PRIVEXP },
		{ OSSL_PKEY_PARAM_RSA_FACTOR1,      TAG_PRIME1 },
		{ OSSL_PKEY_PARAM_RSA_FACTOR2,      TAG_PRIME2 },
		{ OSSL_PKEY_PARAM_RSA_EXPONENT1,    TAG_EXP1 },
		{ OSSL_PKEY_PARAM_RSA_EXPONENT2,    TAG_EXP2 },
		{ OSSL_PKEY_PARAM_RSA_COEFFICIENT1, TAG_COEFF }
	};

	return crypto_pkey("RSA", numbers, 8, pkey);
}

// Create the DSA key from the key material
EVP_PKEY* crypto_dsa_pkey(key_material_t* pkey)
{
	static const key_number_t numbers[] = {
		{ OSSL_PKEY_PARAM_FFC_P,    TAG_PRIME },
		{ OSSL_PKEY_PARAM_FFC_Q,    TAG_SUBPRIME },
		{ OSSL_PKEY_PARAM_FFC_G,    TAG_BASE },
		{ OSSL_PKEY_PARAM_PRIV_KEY, TAG_PRIVVAL },
		{ OSSL_PKEY_PARAM_PUB_KEY,  TAG_PUBVAL }
	};

	return crypto_pkey("DSA", numbers, 5, pkey);
}
