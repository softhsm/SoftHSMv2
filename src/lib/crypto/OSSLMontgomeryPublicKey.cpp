/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLMontgomeryPublicKey.cpp

 OpenSSL Montgomery (X25519/X448) public key class
 *****************************************************************************/

#include "config.h"
#ifdef WITH_EDDSA
#include "log.h"
#include "DerUtil.h"
#include "OSSLMontgomeryPublicKey.h"
#include "OSSLComp.h"
#include "OSSLUtil.h"
#include <string.h>

#define X25519_KEYLEN	32
#ifdef WITH_ED448
#define X448_KEYLEN	56
#endif

static size_t keyLength(int nid)
{
	if (nid == NID_X25519) return X25519_KEYLEN;
#ifdef WITH_ED448
	if (nid == NID_X448) return X448_KEYLEN;
#endif
	return 0;
}

// Constructors
OSSLMontgomeryPublicKey::OSSLMontgomeryPublicKey()
{
	nid = NID_undef;
	pkey = NULL;
}

OSSLMontgomeryPublicKey::OSSLMontgomeryPublicKey(const EVP_PKEY* inPKEY)
{
	nid = NID_undef;
	pkey = NULL;

	setFromOSSL(inPKEY);
}

// Destructor
OSSLMontgomeryPublicKey::~OSSLMontgomeryPublicKey()
{
	EVP_PKEY_free(pkey);
}

// The type
/*static*/ const char* OSSLMontgomeryPublicKey::type = "OpenSSL Montgomery Public Key";

// Check if the key is of the given type
bool OSSLMontgomeryPublicKey::isOfType(const char* inType)
{
	return !strcmp(type, inType) || MontgomeryPublicKey::isOfType(inType);
}

// Set from OpenSSL representation
void OSSLMontgomeryPublicKey::setFromOSSL(const EVP_PKEY* inPKEY)
{
	int inNid = EVP_PKEY_id(inPKEY);
	size_t len = keyLength(inNid);
	if (len == 0)
	{
		ERROR_MSG("Not a Montgomery key");
		return;
	}

	ByteString raw;
	raw.resize(len);
	if (EVP_PKEY_get_raw_public_key(inPKEY, &raw[0], &len) != 1 || len != raw.size())
	{
		ERROR_MSG("Could not get the raw Montgomery public key");
		return;
	}

	setEC(OSSL::oid2ByteString(inNid));
	setA(DERUTIL::raw2Octet(raw));
}

// Setters for the public key components
void OSSLMontgomeryPublicKey::setEC(const ByteString& inEC)
{
	MontgomeryPublicKey::setEC(inEC);

	nid = OSSL::byteString2oid(inEC);
	if (pkey)
	{
		EVP_PKEY_free(pkey);
		pkey = NULL;
	}
}

void OSSLMontgomeryPublicKey::setA(const ByteString& inA)
{
	MontgomeryPublicKey::setA(inA);

	if (pkey)
	{
		EVP_PKEY_free(pkey);
		pkey = NULL;
	}
}

// Retrieve the OpenSSL representation of the key
EVP_PKEY* OSSLMontgomeryPublicKey::getOSSLKey()
{
	if (pkey == NULL) createOSSLKey();

	return pkey;
}

// Create the OpenSSL representation of the key
void OSSLMontgomeryPublicKey::createOSSLKey()
{
	if (pkey != NULL) return;

	size_t len = keyLength(nid);
	if (len == 0) return;

	// The point is the raw key (PKCS#11 v3.1+) or a DER octet string of it
	ByteString raw = a;
	if (raw.size() != len)
		raw = DERUTIL::octet2Raw(a);
	if (raw.size() != len)
	{
		ERROR_MSG("Invalid size. Expected: %lu, Actual: %lu", (unsigned long) len, (unsigned long) raw.size());
		return;
	}

	pkey = EVP_PKEY_new_raw_public_key(nid, NULL, raw.const_byte_str(), len);
}
#endif
