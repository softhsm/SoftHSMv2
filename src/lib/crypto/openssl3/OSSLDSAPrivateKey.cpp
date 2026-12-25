/*
 * Copyright (c) 2010 SURFnet bv
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLDSAPrivateKey.cpp

 OpenSSL DSA private key class
 *****************************************************************************/

#include "config.h"
#include "log.h"
#include "OSSLDSAPrivateKey.h"
#include "OSSLPKey.h"
#include "OSSLUtil.h"
#include <openssl/bn.h>
#include <string.h>

// Constructors
OSSLDSAPrivateKey::OSSLDSAPrivateKey()
{
	dsa = NULL;
}

OSSLDSAPrivateKey::OSSLDSAPrivateKey(const EVP_PKEY* inDSA)
{
	dsa = NULL;

	setFromOSSL(inDSA);
}

// Destructor
OSSLDSAPrivateKey::~OSSLDSAPrivateKey()
{
	resetOSSLKey();
}

// The type
/*static*/ const char* OSSLDSAPrivateKey::type = "OpenSSL DSA Private Key";

// Set from OpenSSL representation
void OSSLDSAPrivateKey::setFromOSSL(const EVP_PKEY* inDSA)
{
	ByteString value;

	if (OSSL::getBNParam(inDSA, OSSL_PKEY_PARAM_FFC_P, value)) setP(value);
	if (OSSL::getBNParam(inDSA, OSSL_PKEY_PARAM_FFC_Q, value)) setQ(value);
	if (OSSL::getBNParam(inDSA, OSSL_PKEY_PARAM_FFC_G, value)) setG(value);
	if (OSSL::getBNParam(inDSA, OSSL_PKEY_PARAM_PRIV_KEY, value)) setX(value);
}

// Check if the key is of the given type
bool OSSLDSAPrivateKey::isOfType(const char* inType)
{
	return !strcmp(type, inType);
}

// Setters for the DSA private key components
void OSSLDSAPrivateKey::setX(const ByteString& inX)
{
	DSAPrivateKey::setX(inX);

	resetOSSLKey();
}

// Setters for the DSA domain parameters
void OSSLDSAPrivateKey::setP(const ByteString& inP)
{
	DSAPrivateKey::setP(inP);

	resetOSSLKey();
}

void OSSLDSAPrivateKey::setQ(const ByteString& inQ)
{
	DSAPrivateKey::setQ(inQ);

	resetOSSLKey();
}

void OSSLDSAPrivateKey::setG(const ByteString& inG)
{
	DSAPrivateKey::setG(inG);

	resetOSSLKey();
}

// Encode into PKCS#8 DER
ByteString OSSLDSAPrivateKey::PKCS8Encode()
{
	return OSSL::pkcs8Encode(getOSSLKey());
}

// Decode from PKCS#8 BER
bool OSSLDSAPrivateKey::PKCS8Decode(const ByteString& ber)
{
	EVP_PKEY* pkey = OSSL::pkcs8Decode(ber);
	if (pkey == NULL) return false;
	bool rv = EVP_PKEY_is_a(pkey, "DSA");
	if (rv) setFromOSSL(pkey);
	EVP_PKEY_free(pkey);
	return rv;
}

// Retrieve the OpenSSL representation of the key
EVP_PKEY* OSSLDSAPrivateKey::getOSSLKey()
{
	if (dsa == NULL) createOSSLKey();

	return dsa;
}

void OSSLDSAPrivateKey::resetOSSLKey()
{
	EVP_PKEY_free(dsa);
	dsa = NULL;
}

// Create the OpenSSL representation of the key
void OSSLDSAPrivateKey::createOSSLKey()
{
	if (dsa != NULL) return;

	// A complete key needs the public value as well
	BIGNUM* bn_p = OSSL::byteString2bn(p);
	BIGNUM* bn_q = OSSL::byteString2bn(q);
	BIGNUM* bn_g = OSSL::byteString2bn(g);
	BIGNUM* bn_priv_key = OSSL::byteString2bn(x);
	BIGNUM* bn_pub_key = BN_new();
	BN_CTX* bn_ctx = BN_CTX_new();

	if (bn_p == NULL || bn_g == NULL || bn_priv_key == NULL || bn_pub_key == NULL || bn_ctx == NULL ||
	    !BN_mod_exp(bn_pub_key, bn_g, bn_priv_key, bn_p, bn_ctx))
	{
		BN_free(bn_pub_key);
		bn_pub_key = NULL;
	}
	BN_CTX_free(bn_ctx);

	OSSLParamBuilder bld;
	bld.addBN(OSSL_PKEY_PARAM_FFC_P, bn_p);
	bld.addBN(OSSL_PKEY_PARAM_FFC_Q, bn_q);
	bld.addBN(OSSL_PKEY_PARAM_FFC_G, bn_g);
	bld.addBN(OSSL_PKEY_PARAM_PRIV_KEY, bn_priv_key);
	bld.addBN(OSSL_PKEY_PARAM_PUB_KEY, bn_pub_key);

	dsa = bld.newKey("DSA", EVP_PKEY_KEYPAIR);
	if (dsa == NULL)
	{
		ERROR_MSG("Could not create the DSA private key object");
	}
}
