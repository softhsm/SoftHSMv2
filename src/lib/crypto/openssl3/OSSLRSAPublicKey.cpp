/*
 * Copyright (c) 2010 SURFnet bv
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLRSAPublicKey.cpp

 OpenSSL RSA public key class
 *****************************************************************************/

#include "config.h"
#include "log.h"
#include "OSSLRSAPublicKey.h"
#include "OSSLPKey.h"
#include <string.h>

// Constructors
OSSLRSAPublicKey::OSSLRSAPublicKey()
{
	rsa = NULL;
}

OSSLRSAPublicKey::OSSLRSAPublicKey(const EVP_PKEY* inRSA)
{
	rsa = NULL;

	setFromOSSL(inRSA);
}

// Destructor
OSSLRSAPublicKey::~OSSLRSAPublicKey()
{
	EVP_PKEY_free(rsa);
}

// The type
/*static*/ const char* OSSLRSAPublicKey::type = "OpenSSL RSA Public Key";

// Check if the key is of the given type
bool OSSLRSAPublicKey::isOfType(const char* inType)
{
	return !strcmp(type, inType);
}

// Set from OpenSSL representation
void OSSLRSAPublicKey::setFromOSSL(const EVP_PKEY* inRSA)
{
	if (inRSA == NULL)
	{
		ERROR_MSG("Null RSA key");
		return;
	}

	ByteString value;

	if (OSSL::getBNParam(inRSA, OSSL_PKEY_PARAM_RSA_N, value)) setN(value);
	if (OSSL::getBNParam(inRSA, OSSL_PKEY_PARAM_RSA_E, value)) setE(value);
}

// Setters for the RSA public key components
void OSSLRSAPublicKey::setN(const ByteString& inN)
{
	RSAPublicKey::setN(inN);

	EVP_PKEY_free(rsa);
	rsa = NULL;
}

void OSSLRSAPublicKey::setE(const ByteString& inE)
{
	RSAPublicKey::setE(inE);

	EVP_PKEY_free(rsa);
	rsa = NULL;
}

// Retrieve the OpenSSL representation of the key
EVP_PKEY* OSSLRSAPublicKey::getOSSLKey()
{
	if (rsa == NULL)
		createOSSLKey();

	return rsa;
}

// Create the OpenSSL representation of the key
void OSSLRSAPublicKey::createOSSLKey()
{
	if (rsa != NULL)
		return;

	OSSLParamBuilder bld;
	bld.addBN(OSSL_PKEY_PARAM_RSA_N, n);
	bld.addBN(OSSL_PKEY_PARAM_RSA_E, e);

	rsa = bld.newKey("RSA", EVP_PKEY_PUBLIC_KEY);
	if (rsa == NULL)
	{
		ERROR_MSG("Could not create the RSA public key object");
	}
}
