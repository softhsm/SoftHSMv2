/*
 * Copyright (c) 2010 SURFnet bv
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLECPublicKey.cpp

 OpenSSL EC public key class
 *****************************************************************************/

#include "config.h"
#ifdef WITH_ECC
#include "log.h"
#include "DerUtil.h"
#include "OSSLECPublicKey.h"
#include "OSSLPKey.h"
#include <string.h>

// Constructors
OSSLECPublicKey::OSSLECPublicKey()
{
	eckey = NULL;
	orderLength = 0;
}

OSSLECPublicKey::OSSLECPublicKey(const EVP_PKEY* inECKEY)
{
	eckey = NULL;
	orderLength = 0;

	setFromOSSL(inECKEY);
}

// Destructor
OSSLECPublicKey::~OSSLECPublicKey()
{
	resetOSSLKey();
}

// The type
/*static*/ const char* OSSLECPublicKey::type = "OpenSSL EC Public Key";

// Get the base point order length
unsigned long OSSLECPublicKey::getOrderLength() const
{
	return orderLength;
}

// Set from OpenSSL representation
void OSSLECPublicKey::setFromOSSL(const EVP_PKEY* inECKEY)
{
	ByteString inEC = OSSL::getECParams(inECKEY);
	if (inEC.size() != 0)
	{
		setEC(inEC);
	}

	ByteString inQ = OSSL::getECPoint(inECKEY);
	if (inQ.size() != 0)
	{
		setQ(inQ);
	}
}

// Check if the key is of the given type
bool OSSLECPublicKey::isOfType(const char* inType)
{
	return !strcmp(type, inType);
}

// Setters for the EC public key components
void OSSLECPublicKey::setEC(const ByteString& inEC)
{
	ECPublicKey::setEC(inEC);

	orderLength = OSSL::getECOrderLength(inEC);
	resetOSSLKey();
}

void OSSLECPublicKey::setQ(const ByteString& inQ)
{
	ECPublicKey::setQ(inQ);

	resetOSSLKey();
}

// Check that the curve is known and that Q is a valid public key on it
bool OSSLECPublicKey::isValid()
{
	EVP_PKEY* pkey = getOSSLKey();
	if (pkey == NULL) return false;

	EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pkey, NULL);
	bool valid = ctx != NULL && EVP_PKEY_public_check(ctx) == 1;
	EVP_PKEY_CTX_free(ctx);

	return valid;
}

// Retrieve the OpenSSL representation of the key
EVP_PKEY* OSSLECPublicKey::getOSSLKey()
{
	if (eckey == NULL) createOSSLKey();

	return eckey;
}

void OSSLECPublicKey::resetOSSLKey()
{
	EVP_PKEY_free(eckey);
	eckey = NULL;
}

// Create the OpenSSL representation of the key
void OSSLECPublicKey::createOSSLKey()
{
	if (eckey != NULL) return;

	ByteString point = DERUTIL::octet2Raw(q);
	if (point.size() == 0) return;

	// The point at infinity is a single zero byte and is not a public key
	if (point.size() == 1)
	{
		ERROR_MSG("The EC public key is the point at infinity");
		return;
	}

	eckey = OSSL::newECKey(ec, point, ByteString());
	if (eckey == NULL)
	{
		ERROR_MSG("Could not create the EC public key object");
	}
}
#endif
