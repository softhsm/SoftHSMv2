/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 softhsm2-util-ossl-provider.cpp

 Getting the key material with the provider API of OpenSSL
 *****************************************************************************/

#include <config.h>
#define UTIL_OSSL
#include "softhsm2-util.h"
#include "softhsm2-util-ossl.h"

#include <openssl/core_names.h>
#include <openssl/x509.h>

// Get a number of the key
BIGNUM* crypto_get_bn(EVP_PKEY* pkey, key_number_t number)
{
	const char* name = NULL;

	switch (number)
	{
		case KEY_RSA_N:    name = OSSL_PKEY_PARAM_RSA_N; break;
		case KEY_RSA_E:    name = OSSL_PKEY_PARAM_RSA_E; break;
		case KEY_RSA_D:    name = OSSL_PKEY_PARAM_RSA_D; break;
		case KEY_RSA_P:    name = OSSL_PKEY_PARAM_RSA_FACTOR1; break;
		case KEY_RSA_Q:    name = OSSL_PKEY_PARAM_RSA_FACTOR2; break;
		case KEY_RSA_DMP1: name = OSSL_PKEY_PARAM_RSA_EXPONENT1; break;
		case KEY_RSA_DMQ1: name = OSSL_PKEY_PARAM_RSA_EXPONENT2; break;
		case KEY_RSA_IQMP: name = OSSL_PKEY_PARAM_RSA_COEFFICIENT1; break;
		case KEY_DSA_P:    name = OSSL_PKEY_PARAM_FFC_P; break;
		case KEY_DSA_Q:    name = OSSL_PKEY_PARAM_FFC_Q; break;
		case KEY_DSA_G:    name = OSSL_PKEY_PARAM_FFC_G; break;
		case KEY_DSA_PRIV: name = OSSL_PKEY_PARAM_PRIV_KEY; break;
		case KEY_DSA_PUB:  name = OSSL_PKEY_PARAM_PUB_KEY; break;
		case KEY_EC_PRIV:  name = OSSL_PKEY_PARAM_PRIV_KEY; break;
	}

	BIGNUM* bn = NULL;
	if (name == NULL || !EVP_PKEY_get_bn_param(pkey, name, &bn))
	{
		return NULL;
	}

	return bn;
}

#ifdef WITH_ECC
// Get the curve and the public point of the EC key
int crypto_get_ec(EVP_PKEY* pkey, EC_GROUP** group, EC_POINT** point)
{
	unsigned char* params = NULL;
	unsigned char* pub = NULL;
	int result = 0;

	int paramsLen = i2d_KeyParams(pkey, &params);
	size_t pubLen = EVP_PKEY_get1_encoded_public_key(pkey, &pub);
	if (paramsLen > 0 && pubLen > 0)
	{
		const unsigned char* p = params;
		*group = d2i_ECPKParameters(NULL, &p, paramsLen);
		*point = *group != NULL ? EC_POINT_new(*group) : NULL;
		result = *point != NULL && EC_POINT_oct2point(*group, *point, pub, pubLen, NULL);
	}

	OPENSSL_free(params);
	OPENSSL_free(pub);

	return result;
}
#endif
