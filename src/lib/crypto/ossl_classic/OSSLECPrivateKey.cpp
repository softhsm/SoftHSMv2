/*
 * Copyright (c) 2010 SURFnet bv
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
 * DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE
 * GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER
 * IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
 * OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
 * IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*****************************************************************************
 OSSLECPrivateKey.cpp

 OpenSSL EC private key class
 *****************************************************************************/

#include "config.h"
#ifdef WITH_ECC
#include "log.h"
#include "OSSLComp.h"
#include "OSSLECPrivateKey.h"
#include "OSSLUtil.h"
#include <openssl/bn.h>
#include <openssl/ec.h>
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
void OSSLECPrivateKey::setFromOSSL(const EVP_PKEY* inPKEY)
{
	const EC_KEY* inECKEY = EVP_PKEY_get0_EC_KEY(const_cast<EVP_PKEY*>(inPKEY));
	if (inECKEY == NULL) return;

	const EC_GROUP* grp = EC_KEY_get0_group(inECKEY);
	if (grp != NULL)
	{
		ByteString inEC = OSSL::grp2ByteString(grp);
		setEC(inEC);
	}
	const BIGNUM* pk = EC_KEY_get0_private_key(inECKEY);
	if (pk != NULL)
	{
		ByteString inD = OSSL::bn2ByteString(pk);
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
	bool rv = EVP_PKEY_get0_EC_KEY(pkey) != NULL;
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

	EC_KEY* key = EC_KEY_new();
	EC_GROUP* grp = OSSL::byteString2grp(ec);
	BIGNUM* pk = OSSL::byteString2bn(d);
	if (key == NULL || grp == NULL || pk == NULL ||
	    !EC_KEY_set_group(key, grp) ||
	    !EC_KEY_set_private_key(key, pk))
	{
		ERROR_MSG("Could not create the EC private key object");
		EC_KEY_free(key);
		key = NULL;
	}
	BN_clear_free(pk);
	EC_GROUP_free(grp);
	if (key == NULL) return;

	// For PKCS#8 encoding
	EC_KEY_set_enc_flags(key, EC_PKEY_NO_PUBKEY);

	// Use the OpenSSL implementation and not any engine
	OSSL::useBuiltinMethod(key);

	eckey = OSSL::newPKey(key);
	if (eckey == NULL)
	{
		ERROR_MSG("Could not create the EC private key object");
	}
}
#endif
