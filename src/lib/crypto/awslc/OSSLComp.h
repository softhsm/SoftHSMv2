/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLComp.h

 Adaptation of the shared OpenSSL code to the AWS-LC backend
 *****************************************************************************/

#ifndef _SOFTHSM_V2_OSSLCOMP_H
#define _SOFTHSM_V2_OSSLCOMP_H

#include "config.h"
#include "OSSLClassic.h"
#include <openssl/rsa.h>
#include <openssl/dsa.h>
#include <openssl/dh.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/evp.h>

namespace OSSL
{
	// AWS-LC has no engines that could take over the keys
	static inline void useBuiltinMethod(RSA*) { }
	static inline void useBuiltinMethod(DSA*) { }
	static inline void useBuiltinMethod(DH*) { }
	static inline void useBuiltinMethod(EC_KEY*) { }
}

// The limits that AWS-LC enforces but does not export
#define OPENSSL_RSA_MAX_MODULUS_BITS 16384
#define OPENSSL_DH_MAX_MODULUS_BITS 10000

// DES only comes in the ECB and CBC modes
#define EVP_des_ede_ecb EVP_des_ede
#define EVP_des_ofb() ((const EVP_CIPHER*) NULL)
#define EVP_des_ede_ofb() ((const EVP_CIPHER*) NULL)
#define EVP_des_ede3_ofb() ((const EVP_CIPHER*) NULL)
#define EVP_des_cfb() ((const EVP_CIPHER*) NULL)
#define EVP_des_ede_cfb() ((const EVP_CIPHER*) NULL)
#define EVP_des_ede3_cfb() ((const EVP_CIPHER*) NULL)

// The EC parameters are only encoded and decoded as a part of a key
static inline int i2d_ECPKParameters(const EC_GROUP* group, unsigned char** out)
{
	EC_KEY* key = EC_KEY_new();
	if (key == NULL || !EC_KEY_set_group(key, group))
	{
		EC_KEY_free(key);
		return -1;
	}

	int len = i2d_ECParameters(key, out);
	EC_KEY_free(key);

	return len;
}

static inline EC_GROUP* d2i_ECPKParameters(EC_GROUP** out, const unsigned char** in, long len)
{
	EC_KEY* key = d2i_ECParameters(NULL, in, len);
	if (key == NULL) return NULL;

	EC_GROUP* group = EC_GROUP_dup(EC_KEY_get0_group(key));
	EC_KEY_free(key);

	if (group != NULL && out != NULL)
	{
		EC_GROUP_free(*out);
		*out = group;
	}

	return group;
}

#endif // !_SOFTHSM_V2_OSSLCOMP_H
