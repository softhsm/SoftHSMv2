/*
 * Copyright (c) 2010 .SE (The Internet Infrastructure Foundation)
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 softhsm2-util-ossl-classic.cpp

 Getting the key material with the classic API of OpenSSL
 *****************************************************************************/

#include <config.h>
#define UTIL_OSSL
#include "softhsm2-util.h"
#include "softhsm2-util-ossl.h"

#include <openssl/rsa.h>
#include <openssl/dsa.h>

// Get a number of the key
BIGNUM* crypto_get_bn(EVP_PKEY* pkey, key_number_t number)
{
	const BIGNUM* bn = NULL;

	if (number <= KEY_RSA_IQMP)
	{
		const BIGNUM* bn_n = NULL;
		const BIGNUM* bn_e = NULL;
		const BIGNUM* bn_d = NULL;
		const BIGNUM* bn_p = NULL;
		const BIGNUM* bn_q = NULL;
		const BIGNUM* bn_dmp1 = NULL;
		const BIGNUM* bn_dmq1 = NULL;
		const BIGNUM* bn_iqmp = NULL;
		const RSA* rsa = EVP_PKEY_get0_RSA(pkey);
		if (rsa == NULL)
		{
			return NULL;
		}
		RSA_get0_factors(rsa, &bn_p, &bn_q);
		RSA_get0_crt_params(rsa, &bn_dmp1, &bn_dmq1, &bn_iqmp);
		RSA_get0_key(rsa, &bn_n, &bn_e, &bn_d);

		switch (number)
		{
			case KEY_RSA_N:    bn = bn_n; break;
			case KEY_RSA_E:    bn = bn_e; break;
			case KEY_RSA_D:    bn = bn_d; break;
			case KEY_RSA_P:    bn = bn_p; break;
			case KEY_RSA_Q:    bn = bn_q; break;
			case KEY_RSA_DMP1: bn = bn_dmp1; break;
			case KEY_RSA_DMQ1: bn = bn_dmq1; break;
			default:           bn = bn_iqmp; break;
		}
	}
	else if (number <= KEY_DSA_PUB)
	{
		const BIGNUM* bn_p = NULL;
		const BIGNUM* bn_q = NULL;
		const BIGNUM* bn_g = NULL;
		const BIGNUM* bn_priv_key = NULL;
		const BIGNUM* bn_pub_key = NULL;
		const DSA* dsa = EVP_PKEY_get0_DSA(pkey);
		if (dsa == NULL)
		{
			return NULL;
		}
		DSA_get0_pqg(dsa, &bn_p, &bn_q, &bn_g);
		DSA_get0_key(dsa, &bn_pub_key, &bn_priv_key);

		switch (number)
		{
			case KEY_DSA_P:    bn = bn_p; break;
			case KEY_DSA_Q:    bn = bn_q; break;
			case KEY_DSA_G:    bn = bn_g; break;
			case KEY_DSA_PRIV: bn = bn_priv_key; break;
			default:           bn = bn_pub_key; break;
		}
	}
#ifdef WITH_ECC
	else
	{
		const EC_KEY* ec_key = EVP_PKEY_get0_EC_KEY(pkey);
		if (ec_key == NULL)
		{
			return NULL;
		}
		bn = EC_KEY_get0_private_key(ec_key);
	}
#endif

	return bn == NULL ? NULL : BN_dup(bn);
}

#ifdef WITH_ECC
// Get the curve and the public point of the EC key
int crypto_get_ec(EVP_PKEY* pkey, EC_GROUP** group, EC_POINT** point)
{
	const EC_KEY* ec_key = EVP_PKEY_get0_EC_KEY(pkey);
	if (ec_key == NULL || EC_KEY_get0_group(ec_key) == NULL || EC_KEY_get0_public_key(ec_key) == NULL)
	{
		return 0;
	}

	*group = EC_GROUP_dup(EC_KEY_get0_group(ec_key));
	*point = *group != NULL ? EC_POINT_dup(EC_KEY_get0_public_key(ec_key), *group) : NULL;

	return *point != NULL;
}
#endif
