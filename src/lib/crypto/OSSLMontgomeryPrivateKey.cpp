/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLMontgomeryPrivateKey.cpp

 OpenSSL Montgomery (X25519/X448) private key class
 *****************************************************************************/

#include "config.h"
#ifdef WITH_EDDSA
#include "log.h"
#include "OSSLMontgomeryPrivateKey.h"
#include "OSSLComp.h"
#include "OSSLUtil.h"
#include <openssl/x509.h>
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
OSSLMontgomeryPrivateKey::OSSLMontgomeryPrivateKey()
{
	nid = NID_undef;
	pkey = NULL;
}

OSSLMontgomeryPrivateKey::OSSLMontgomeryPrivateKey(const EVP_PKEY* inPKEY)
{
	nid = NID_undef;
	pkey = NULL;

	setFromOSSL(inPKEY);
}

// Destructor
OSSLMontgomeryPrivateKey::~OSSLMontgomeryPrivateKey()
{
	EVP_PKEY_free(pkey);
}

// The type
/*static*/ const char* OSSLMontgomeryPrivateKey::type = "OpenSSL Montgomery Private Key";

// Check if the key is of the given type
bool OSSLMontgomeryPrivateKey::isOfType(const char* inType)
{
	return !strcmp(type, inType) || MontgomeryPrivateKey::isOfType(inType);
}

// Set from OpenSSL representation
void OSSLMontgomeryPrivateKey::setFromOSSL(const EVP_PKEY* inPKEY)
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
	if (EVP_PKEY_get_raw_private_key(inPKEY, &raw[0], &len) != 1 || len != raw.size())
	{
		ERROR_MSG("Could not get the raw Montgomery private key");
		return;
	}

	setEC(OSSL::oid2ByteString(inNid));
	setK(raw);
}

// Setters for the private key components
void OSSLMontgomeryPrivateKey::setK(const ByteString& inK)
{
	MontgomeryPrivateKey::setK(inK);

	if (pkey)
	{
		EVP_PKEY_free(pkey);
		pkey = NULL;
	}
}

void OSSLMontgomeryPrivateKey::setEC(const ByteString& inEC)
{
	MontgomeryPrivateKey::setEC(inEC);

	nid = OSSL::byteString2oid(inEC);
	if (pkey)
	{
		EVP_PKEY_free(pkey);
		pkey = NULL;
	}
}

// Encode into PKCS#8 DER
ByteString OSSLMontgomeryPrivateKey::PKCS8Encode()
{
	ByteString der;
	EVP_PKEY* key = getOSSLKey();
	if (key == NULL) return der;
	PKCS8_PRIV_KEY_INFO* p8 = EVP_PKEY2PKCS8(key);
	if (p8 == NULL) return der;
	int len = i2d_PKCS8_PRIV_KEY_INFO(p8, NULL);
	if (len <= 0)
	{
		PKCS8_PRIV_KEY_INFO_free(p8);
		return der;
	}
	der.resize(len);
	unsigned char* p = &der[0];
	i2d_PKCS8_PRIV_KEY_INFO(p8, &p);
	PKCS8_PRIV_KEY_INFO_free(p8);
	return der;
}

// Decode from PKCS#8 BER
bool OSSLMontgomeryPrivateKey::PKCS8Decode(const ByteString& ber)
{
	int len = ber.size();
	if (len <= 0) return false;
	const unsigned char* p = ber.const_byte_str();
	PKCS8_PRIV_KEY_INFO* p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, len);
	if (p8 == NULL) return false;
	if (p != ber.const_byte_str() + len)
	{
		// Data after the PrivateKeyInfo
		PKCS8_PRIV_KEY_INFO_free(p8);
		return false;
	}
	EVP_PKEY* key = EVP_PKCS82PKEY(p8);
	PKCS8_PRIV_KEY_INFO_free(p8);
	if (key == NULL) return false;

	// Only X25519 and X448 are Montgomery keys
	if (keyLength(EVP_PKEY_id(key)) == 0)
	{
		EVP_PKEY_free(key);
		return false;
	}

	setFromOSSL(key);
	EVP_PKEY_free(key);
	return true;
}

// Retrieve the OpenSSL representation of the key
EVP_PKEY* OSSLMontgomeryPrivateKey::getOSSLKey()
{
	if (pkey == NULL) createOSSLKey();

	return pkey;
}

// Create the OpenSSL representation of the key
void OSSLMontgomeryPrivateKey::createOSSLKey()
{
	if (pkey != NULL) return;

	size_t len = keyLength(nid);
	if (len == 0) return;

	if (k.size() != len)
	{
		ERROR_MSG("Invalid size. Expected: %lu, Actual: %lu", (unsigned long) len, (unsigned long) k.size());
		return;
	}

	pkey = EVP_PKEY_new_raw_private_key(nid, NULL, k.const_byte_str(), len);
}
#endif
