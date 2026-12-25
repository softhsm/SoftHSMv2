/*
 * Copyright (c) 2010 SURFnet bv
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLDHPublicKey.cpp

 OpenSSL Diffie-Hellman public key class
 *****************************************************************************/

#include "config.h"
#include "log.h"
#include "OSSLDHPublicKey.h"
#include "OSSLPKey.h"
#include <string.h>

// The type
/*static*/ const char* OSSLDHPublicKey::type = "OpenSSL DH Public Key";

// Constructors
OSSLDHPublicKey::OSSLDHPublicKey()
{
	dh = NULL;
}

// Check if the key is of the given type
bool OSSLDHPublicKey::isOfType(const char* inType)
{
	return !strcmp(type, inType);
}

OSSLDHPublicKey::OSSLDHPublicKey(
	const EVP_PKEY *inDH
)
{
	dh = NULL;

	setFromOSSL(inDH);
}

// Destructor
OSSLDHPublicKey::~OSSLDHPublicKey()
{
	resetOSSLKey();
}


// Setters for the DH public key components
void OSSLDHPublicKey::setP(const ByteString& inP)
{
	DHPublicKey::setP(inP);

	resetOSSLKey();
}

void OSSLDHPublicKey::setG(const ByteString& inG)
{
	DHPublicKey::setG(inG);

	resetOSSLKey();
}

void OSSLDHPublicKey::setY(const ByteString& inY)
{
	DHPublicKey::setY(inY);

	resetOSSLKey();
}


// Retrieve the OpenSSL representation of the key
EVP_PKEY* OSSLDHPublicKey::getOSSLKey()
{
	if (dh == NULL) createOSSLKey();
	return dh;
}

// Set from OpenSSL representation
void OSSLDHPublicKey::setFromOSSL(const EVP_PKEY* inDH)
{
	ByteString value;

	if (OSSL::getBNParam(inDH, OSSL_PKEY_PARAM_FFC_P, value)) setP(value);
	if (OSSL::getBNParam(inDH, OSSL_PKEY_PARAM_FFC_G, value)) setG(value);
	if (OSSL::getBNParam(inDH, OSSL_PKEY_PARAM_PUB_KEY, value)) setY(value);
}

void OSSLDHPublicKey::resetOSSLKey()
{
	if (dh)
	{
		EVP_PKEY_free(dh);
		dh = NULL;
	}
}

// Create the OpenSSL representation of the key
void OSSLDHPublicKey::createOSSLKey()
{
	if (dh != NULL) return;

	OSSLParamBuilder bld;
	bld.addBN(OSSL_PKEY_PARAM_FFC_P, p);
	bld.addBN(OSSL_PKEY_PARAM_FFC_G, g);
	bld.addBN(OSSL_PKEY_PARAM_PUB_KEY, y);

	dh = bld.newKey("DH", EVP_PKEY_PUBLIC_KEY);
	if (dh == NULL)
	{
		ERROR_MSG("Could not create the DH public key object");
	}
}
