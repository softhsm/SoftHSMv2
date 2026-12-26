/*
 * Copyright (c) 2010 SURFnet bv
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLECPrivateKey.cpp

 OpenSSL EC private key class
 *****************************************************************************/

#include "config.h"
#ifdef WITH_ECC
#include "log.h"
#include "OSSLECPrivateKey.h"
#include "OSSLPKey.h"
#include <string.h>

// Constructors
OSSLECPrivateKey::OSSLECPrivateKey()
{
	eckey = NULL;
	orderLength = 0;
}

OSSLECPrivateKey::OSSLECPrivateKey(const EVP_PKEY* inECKEY)
{
	eckey = NULL;
	orderLength = 0;

	setFromOSSL(inECKEY);
}

// Destructor
OSSLECPrivateKey::~OSSLECPrivateKey()
{
	resetOSSLKey();
}

// The type
/*static*/ const char* OSSLECPrivateKey::type = "OpenSSL EC Private Key";

// Get the base point order length
unsigned long OSSLECPrivateKey::getOrderLength() const
{
	return orderLength;
}

// Set from OpenSSL representation
void OSSLECPrivateKey::setFromOSSL(const EVP_PKEY* inECKEY)
{
	ByteString inEC = OSSL::getECParams(inECKEY);
	if (inEC.size() != 0)
	{
		setEC(inEC);
	}

	ByteString inD;
	if (OSSL::getBNParam(inECKEY, OSSL_PKEY_PARAM_PRIV_KEY, inD))
	{
		setD(inD);
	}
}

// Check if the key is of the given type
bool OSSLECPrivateKey::isOfType(const char* inType)
{
	return !strcmp(type, inType);
}

// Setters for the EC private key components
void OSSLECPrivateKey::setD(const ByteString& inD)
{
	ECPrivateKey::setD(inD);

	resetOSSLKey();
}

// Setters for the EC public key components
void OSSLECPrivateKey::setEC(const ByteString& inEC)
{
	ECPrivateKey::setEC(inEC);

	orderLength = OSSL::getECOrderLength(inEC);
	resetOSSLKey();
}

// Encode into PKCS#8 DER
ByteString OSSLECPrivateKey::PKCS8Encode()
{
	return OSSL::pkcs8Encode(getOSSLKey());
}

// Decode from PKCS#8 BER
bool OSSLECPrivateKey::PKCS8Decode(const ByteString& ber)
{
	EVP_PKEY* pkey = OSSL::pkcs8Decode(ber);
	if (pkey == NULL) return false;
	// A private value longer than the order cannot be read
	ByteString inD;
	bool rv = EVP_PKEY_is_a(pkey, "EC") &&
		  OSSL::getBNParam(pkey, OSSL_PKEY_PARAM_PRIV_KEY, inD);
	if (rv) setFromOSSL(pkey);
	EVP_PKEY_free(pkey);
	return rv;
}

// Retrieve the OpenSSL representation of the key
EVP_PKEY* OSSLECPrivateKey::getOSSLKey()
{
	if (eckey == NULL) createOSSLKey();

	return eckey;
}

void OSSLECPrivateKey::resetOSSLKey()
{
	EVP_PKEY_free(eckey);
	eckey = NULL;
}

// Create the OpenSSL representation of the key
void OSSLECPrivateKey::createOSSLKey()
{
	if (eckey != NULL) return;

	if (d.size() == 0) return;

	eckey = OSSL::newECKey(ec, ByteString(), d);
	if (eckey == NULL)
	{
		ERROR_MSG("Could not create the EC private key object");
	}
}
#endif
