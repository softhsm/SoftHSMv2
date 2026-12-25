/*
 * Copyright (c) 2010 SURFnet bv
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLRSAPrivateKey.cpp

 OpenSSL RSA private key class
 *****************************************************************************/

#include "config.h"
#include "log.h"
#include "OSSLRSAPrivateKey.h"
#include "OSSLPKey.h"
#include <string.h>

// Constructors
OSSLRSAPrivateKey::OSSLRSAPrivateKey()
{
	rsa = NULL;
}

OSSLRSAPrivateKey::OSSLRSAPrivateKey(const EVP_PKEY* inRSA)
{
	rsa = NULL;

	setFromOSSL(inRSA);
}

// Destructor
OSSLRSAPrivateKey::~OSSLRSAPrivateKey()
{
	EVP_PKEY_free(rsa);
}

// The type
/*static*/ const char *OSSLRSAPrivateKey::type = "OpenSSL RSA Private Key";

// Set from OpenSSL representation
void OSSLRSAPrivateKey::setFromOSSL(const EVP_PKEY* inRSA)
{
	if (inRSA == NULL)
	{
		ERROR_MSG("Null RSA key");
		return;
	}

	ByteString value;

	if (OSSL::getBNParam(inRSA, OSSL_PKEY_PARAM_RSA_FACTOR1, value)) setP(value);
	if (OSSL::getBNParam(inRSA, OSSL_PKEY_PARAM_RSA_FACTOR2, value)) setQ(value);
	if (OSSL::getBNParam(inRSA, OSSL_PKEY_PARAM_RSA_EXPONENT1, value)) setDP1(value);
	if (OSSL::getBNParam(inRSA, OSSL_PKEY_PARAM_RSA_EXPONENT2, value)) setDQ1(value);
	if (OSSL::getBNParam(inRSA, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, value)) setPQ(value);
	if (OSSL::getBNParam(inRSA, OSSL_PKEY_PARAM_RSA_N, value)) setN(value);
	if (OSSL::getBNParam(inRSA, OSSL_PKEY_PARAM_RSA_E, value)) setE(value);
	if (OSSL::getBNParam(inRSA, OSSL_PKEY_PARAM_RSA_D, value)) setD(value);
}

// Check if the key is of the given type
bool OSSLRSAPrivateKey::isOfType(const char* inType)
{
	return !strcmp(type, inType);
}

// Setters for the RSA private key components
void OSSLRSAPrivateKey::setP(const ByteString& inP)
{
	RSAPrivateKey::setP(inP);

	EVP_PKEY_free(rsa);
	rsa = NULL;
}

void OSSLRSAPrivateKey::setQ(const ByteString& inQ)
{
	RSAPrivateKey::setQ(inQ);

	EVP_PKEY_free(rsa);
	rsa = NULL;
}

void OSSLRSAPrivateKey::setPQ(const ByteString& inPQ)
{
	RSAPrivateKey::setPQ(inPQ);

	EVP_PKEY_free(rsa);
	rsa = NULL;
}

void OSSLRSAPrivateKey::setDP1(const ByteString& inDP1)
{
	RSAPrivateKey::setDP1(inDP1);

	EVP_PKEY_free(rsa);
	rsa = NULL;
}

void OSSLRSAPrivateKey::setDQ1(const ByteString& inDQ1)
{
	RSAPrivateKey::setDQ1(inDQ1);

	EVP_PKEY_free(rsa);
	rsa = NULL;
}

void OSSLRSAPrivateKey::setD(const ByteString& inD)
{
	RSAPrivateKey::setD(inD);

	EVP_PKEY_free(rsa);
	rsa = NULL;
}

// Setters for the RSA public key components
void OSSLRSAPrivateKey::setN(const ByteString& inN)
{
	RSAPrivateKey::setN(inN);

	EVP_PKEY_free(rsa);
	rsa = NULL;
}

void OSSLRSAPrivateKey::setE(const ByteString& inE)
{
	RSAPrivateKey::setE(inE);

	EVP_PKEY_free(rsa);
	rsa = NULL;
}

// Encode into PKCS#8 DER
ByteString OSSLRSAPrivateKey::PKCS8Encode()
{
	return OSSL::pkcs8Encode(getOSSLKey());
}

// Decode from PKCS#8 BER
bool OSSLRSAPrivateKey::PKCS8Decode(const ByteString& ber)
{
	EVP_PKEY* pkey = OSSL::pkcs8Decode(ber);
	if (pkey == NULL) return false;
	setFromOSSL(pkey);
	EVP_PKEY_free(pkey);
	return true;
}

// Retrieve the OpenSSL representation of the key
EVP_PKEY *OSSLRSAPrivateKey::getOSSLKey()
{
	if (rsa == NULL)
		createOSSLKey();

	return rsa;
}

// Create the OpenSSL representation of the key
void OSSLRSAPrivateKey::createOSSLKey()
{
	if (rsa != NULL)
		return;

	OSSLParamBuilder bld;
	bld.addBN(OSSL_PKEY_PARAM_RSA_N, n);
	bld.addBN(OSSL_PKEY_PARAM_RSA_E, e);
	bld.addBN(OSSL_PKEY_PARAM_RSA_D, d);
	// OpenSSL before 3.0.12 takes the factors only with the CRT parameters
	if (dp1.size() != 0 && dq1.size() != 0 && pq.size() != 0)
	{
		bld.addOptionalBN(OSSL_PKEY_PARAM_RSA_FACTOR1, p);
		bld.addOptionalBN(OSSL_PKEY_PARAM_RSA_FACTOR2, q);
		bld.addBN(OSSL_PKEY_PARAM_RSA_EXPONENT1, dp1);
		bld.addBN(OSSL_PKEY_PARAM_RSA_EXPONENT2, dq1);
		bld.addBN(OSSL_PKEY_PARAM_RSA_COEFFICIENT1, pq);
	}

	rsa = bld.newKey("RSA", EVP_PKEY_KEYPAIR);
	if (rsa == NULL)
	{
		ERROR_MSG("Could not create the RSA private key object");
	}
}
