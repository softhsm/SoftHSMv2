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
 OSSLECPublicKey.cpp

 OpenSSL Elliptic Curve public key class
 *****************************************************************************/

#include "config.h"
#ifdef WITH_ECC
#include "log.h"
#include "OSSLComp.h"
#include "OSSLECPublicKey.h"
#include "OSSLUtil.h"
#include <openssl/bn.h>
#include <openssl/ec.h>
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
void OSSLECPublicKey::setFromOSSL(const EVP_PKEY* inPKEY)
{
	const EC_KEY* inECKEY = EVP_PKEY_get0_EC_KEY(const_cast<EVP_PKEY*>(inPKEY));
	if (inECKEY == NULL) return;

	const EC_GROUP* grp = EC_KEY_get0_group(inECKEY);
	if (grp != NULL)
	{
		ByteString inEC = OSSL::grp2ByteString(grp);
		setEC(inEC);
	}
	const EC_POINT* pub = EC_KEY_get0_public_key(inECKEY);
	if (pub != NULL && grp != NULL)
	{
		ByteString inQ = OSSL::pt2ByteString(pub, grp);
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

	const EC_KEY* key = EVP_PKEY_get0_EC_KEY(pkey);

	return key != NULL && EC_KEY_check_key(key) == 1;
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

	EC_KEY* key = EC_KEY_new();
	EC_GROUP* grp = OSSL::byteString2grp(ec);
	EC_POINT* pub = grp == NULL ? NULL : OSSL::byteString2pt(q, grp);
	if (key == NULL || pub == NULL ||
	    EC_POINT_is_at_infinity(grp, pub) ||
	    !EC_KEY_set_group(key, grp) ||
	    !EC_KEY_set_public_key(key, pub))
	{
		ERROR_MSG("Could not create the EC public key object");
		EC_KEY_free(key);
		key = NULL;
	}
	EC_POINT_free(pub);
	EC_GROUP_free(grp);
	if (key == NULL) return;

	// Use the OpenSSL implementation and not any engine
	OSSL::useBuiltinMethod(key);

	eckey = OSSL::newPKey(key);
	if (eckey == NULL)
	{
		ERROR_MSG("Could not create the EC public key object");
	}
}
#endif
