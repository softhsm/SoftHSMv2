/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLPKey.h

 Helpers for working with the keys of the OpenSSL providers
 *****************************************************************************/

#ifndef _SOFTHSM_V2_OSSLPKEY_H
#define _SOFTHSM_V2_OSSLPKEY_H

#include "config.h"
#include "ByteString.h"
#include "OSSLUtil.h"
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <vector>

class OSSLParamBuilder
{
public:
	OSSLParamBuilder();
	~OSSLParamBuilder();

	// Add a big number, an empty value makes the key creation fail
	void addBN(const char* name, const ByteString& value);

	// Add a big number unless the value is empty
	void addOptionalBN(const char* name, const ByteString& value);

	// Add a big number and take ownership of it
	void addBN(const char* name, BIGNUM* bn);

	// Add an unsigned integer
	void addUInt(const char* name, unsigned int value);

	// Add an integer
	void addInt(const char* name, int value);

	// Add an octet string
	void addOctets(const char* name, const ByteString& value);

	// Create a key of the given type, NULL on failure. The domain parameters
	// are taken from the other key when it is given.
	EVP_PKEY* newKey(const char* keyType, int selection, const EVP_PKEY* domain = NULL);

private:
	OSSLParamBuilder(const OSSLParamBuilder&);
	OSSLParamBuilder& operator=(const OSSLParamBuilder&);

	OSSL_PARAM_BLD* bld;
	std::vector<BIGNUM*> bns;
	bool failed;
};

namespace OSSL
{
	// Get a big number component of a key, false if the key does not have it
	bool getBNParam(const EVP_PKEY* pkey, const char* name, ByteString& value);

	// Generate a key with the domain parameters of the given key, NULL on failure
	EVP_PKEY* generateKey(EVP_PKEY* domain);

#ifdef WITH_ECC
	// Create an EC key on the DER encoded curve, NULL on failure. The raw
	// public point and the private value are left out when empty.
	EVP_PKEY* newECKey(const ByteString& ec, const ByteString& point, const ByteString& d);

	// Get the DER encoded curve of an EC key
	ByteString getECParams(const EVP_PKEY* pkey);

	// Get the DER encoded public point of an EC key
	ByteString getECPoint(const EVP_PKEY* pkey);
#endif
}

#endif // !_SOFTHSM_V2_OSSLPKEY_H
