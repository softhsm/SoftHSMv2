/*
 * Copyright (c) 2010 SURFnet bv
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLDHPrivateKey.cpp

 OpenSSL Diffie-Hellman private key class
 *****************************************************************************/

#include "config.h"
#include "log.h"
#include "OSSLDHPrivateKey.h"
#include "OSSLPKey.h"
#include "OSSLUtil.h"
#include <openssl/bn.h>
#include <string.h>

// Constructors
OSSLDHPrivateKey::OSSLDHPrivateKey()
{
	dh = NULL;
}

OSSLDHPrivateKey::OSSLDHPrivateKey(
	const EVP_PKEY *inDH
)
{
	dh = NULL;

	setFromOSSL(inDH);
}

// Destructor
OSSLDHPrivateKey::~OSSLDHPrivateKey()
{
	resetOSSLKey();
}

// The type
/*static*/ const char* OSSLDHPrivateKey::type = "OpenSSL DH Private Key";


// Check if the key is of the given type
bool OSSLDHPrivateKey::isOfType(const char* inType)
{
	return !strcmp(type, inType);
}

// Setters for the DH private key components
void OSSLDHPrivateKey::setX(const ByteString& inX)
{
	DHPrivateKey::setX(inX);

	resetOSSLKey();
}


// Setters for the DH public key components
void OSSLDHPrivateKey::setP(const ByteString& inP)
{
	DHPrivateKey::setP(inP);

	resetOSSLKey();
}

void OSSLDHPrivateKey::setG(const ByteString& inG)
{
	DHPrivateKey::setG(inG);

	resetOSSLKey();
}


// Encode into PKCS#8 DER
ByteString OSSLDHPrivateKey::PKCS8Encode()
{
	return OSSL::pkcs8Encode(getOSSLKey());
}

// Decode from PKCS#8 BER
bool OSSLDHPrivateKey::PKCS8Decode(const ByteString& ber)
{
	EVP_PKEY* pkey = OSSL::pkcs8Decode(ber);
	if (pkey == NULL) return false;
	bool rv = EVP_PKEY_is_a(pkey, "DH") || EVP_PKEY_is_a(pkey, "DHX");
	if (rv) setFromOSSL(pkey);
	EVP_PKEY_free(pkey);
	return rv;
}

// Retrieve the OpenSSL representation of the key
EVP_PKEY* OSSLDHPrivateKey::getOSSLKey()
{
	if (dh == NULL) createOSSLKey();
	return dh;
}

// Set from OpenSSL representation
void OSSLDHPrivateKey::setFromOSSL(const EVP_PKEY* inDH)
{
	ByteString value;

	if (OSSL::getBNParam(inDH, OSSL_PKEY_PARAM_FFC_P, value)) setP(value);
	if (OSSL::getBNParam(inDH, OSSL_PKEY_PARAM_FFC_G, value)) setG(value);
	if (OSSL::getBNParam(inDH, OSSL_PKEY_PARAM_PRIV_KEY, value)) setX(value);
}

void OSSLDHPrivateKey::resetOSSLKey()
{
	if (dh)
	{
		EVP_PKEY_free(dh);
		dh = NULL;
	}
}

// Create the OpenSSL representation of the key
void OSSLDHPrivateKey::createOSSLKey()
{
	if (dh != NULL) return;

	// A complete key needs the public value as well
	BIGNUM* bn_p = OSSL::byteString2bn(p);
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
	bld.addBN(OSSL_PKEY_PARAM_FFC_G, bn_g);
	bld.addBN(OSSL_PKEY_PARAM_PRIV_KEY, bn_priv_key);
	bld.addBN(OSSL_PKEY_PARAM_PUB_KEY, bn_pub_key);

	dh = bld.newKey("DH", EVP_PKEY_KEYPAIR);
	if (dh == NULL)
	{
		ERROR_MSG("Could not create the DH private key object");
	}
}
