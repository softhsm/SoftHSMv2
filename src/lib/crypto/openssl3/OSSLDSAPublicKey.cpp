/*
 * Copyright (c) 2010 SURFnet bv
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLDSAPublicKey.cpp

 OpenSSL DSA public key class
 *****************************************************************************/

#include "config.h"
#include "log.h"
#include "OSSLDSAPublicKey.h"
#include "OSSLPKey.h"
#include <string.h>

// Constructors
OSSLDSAPublicKey::OSSLDSAPublicKey()
{
	dsa = NULL;
}

OSSLDSAPublicKey::OSSLDSAPublicKey(const EVP_PKEY* inDSA)
{
	dsa = NULL;

	setFromOSSL(inDSA);
}

// Destructor
OSSLDSAPublicKey::~OSSLDSAPublicKey()
{
	resetOSSLKey();
}

// The type
/*static*/ const char* OSSLDSAPublicKey::type = "OpenSSL DSA Public Key";

// Set from OpenSSL representation
void OSSLDSAPublicKey::setFromOSSL(const EVP_PKEY* inDSA)
{
	ByteString value;

	if (OSSL::getBNParam(inDSA, OSSL_PKEY_PARAM_FFC_P, value)) setP(value);
	if (OSSL::getBNParam(inDSA, OSSL_PKEY_PARAM_FFC_Q, value)) setQ(value);
	if (OSSL::getBNParam(inDSA, OSSL_PKEY_PARAM_FFC_G, value)) setG(value);
	if (OSSL::getBNParam(inDSA, OSSL_PKEY_PARAM_PUB_KEY, value)) setY(value);
}

// Check if the key is of the given type
bool OSSLDSAPublicKey::isOfType(const char* inType)
{
	return !strcmp(type, inType);
}

// Setters for the DSA public key components
void OSSLDSAPublicKey::setP(const ByteString& inP)
{
	DSAPublicKey::setP(inP);

	resetOSSLKey();
}

void OSSLDSAPublicKey::setQ(const ByteString& inQ)
{
	DSAPublicKey::setQ(inQ);

	resetOSSLKey();
}

void OSSLDSAPublicKey::setG(const ByteString& inG)
{
	DSAPublicKey::setG(inG);

	resetOSSLKey();
}

void OSSLDSAPublicKey::setY(const ByteString& inY)
{
	DSAPublicKey::setY(inY);

	resetOSSLKey();
}

// Retrieve the OpenSSL representation of the key
EVP_PKEY* OSSLDSAPublicKey::getOSSLKey()
{
	if (dsa == NULL) createOSSLKey();

	return dsa;
}

void OSSLDSAPublicKey::resetOSSLKey()
{
	EVP_PKEY_free(dsa);
	dsa = NULL;
}

// Create the OpenSSL representation of the key
void OSSLDSAPublicKey::createOSSLKey()
{
	if (dsa != NULL) return;

	OSSLParamBuilder bld;
	bld.addBN(OSSL_PKEY_PARAM_FFC_P, p);
	bld.addBN(OSSL_PKEY_PARAM_FFC_Q, q);
	bld.addBN(OSSL_PKEY_PARAM_FFC_G, g);
	bld.addBN(OSSL_PKEY_PARAM_PUB_KEY, y);

	dsa = bld.newKey("DSA", EVP_PKEY_PUBLIC_KEY);
	if (dsa == NULL)
	{
		ERROR_MSG("Could not create the DSA public key object");
	}
}
