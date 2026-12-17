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
#include "OSSLECPublicKey.h"
#include "OSSLUtil.h"
#include "DerUtil.h"
#include <openssl/bn.h>
#include <openssl/objects.h>
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/core_names.h>
#include <openssl/params.h>
#endif
#include <string.h>

// Constructors
OSSLECPublicKey::OSSLECPublicKey()
{
	pkey = NULL;
}

OSSLECPublicKey::OSSLECPublicKey(const EVP_PKEY* inPKEY)
{
	pkey = NULL;

	setFromOSSL(inPKEY);
}

// Destructor
OSSLECPublicKey::~OSSLECPublicKey()
{
	EVP_PKEY_free(pkey);
}

// The type
/*static*/ const char* OSSLECPublicKey::type = "OpenSSL EC Public Key";

// Get the base point order length
unsigned long OSSLECPublicKey::getOrderLength() const
{
	EC_GROUP* grp = OSSL::byteString2grp(ec);
	if (grp != NULL)
	{
		BIGNUM* order = BN_new();
		if (order == NULL)
		{
			EC_GROUP_free(grp);
			return 0;
		}
		if (!EC_GROUP_get_order(grp, order, NULL))
		{
			BN_clear_free(order);
			EC_GROUP_free(grp);
			return 0;
		}
		unsigned long len = BN_num_bytes(order);
		BN_clear_free(order);
		EC_GROUP_free(grp);
		return len;
	}
	return 0;
}

// Set from OpenSSL representation
void OSSLECPublicKey::setFromOSSL(const EVP_PKEY* inPKEY)
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	char groupName[80];
	size_t groupNameLen = 0;
	if (EVP_PKEY_get_utf8_string_param(inPKEY, OSSL_PKEY_PARAM_GROUP_NAME,
					   groupName, sizeof(groupName),
					   &groupNameLen) == 1)
	{
		int nid = OBJ_sn2nid(groupName);
		EC_GROUP* grp = (nid != NID_undef) ? EC_GROUP_new_by_curve_name(nid) : NULL;
		if (grp != NULL)
		{
			setEC(OSSL::grp2ByteString(grp));
			EC_GROUP_free(grp);
		}
	}

	size_t pubLen = 0;
	if (EVP_PKEY_get_octet_string_param(inPKEY, OSSL_PKEY_PARAM_PUB_KEY,
					    NULL, 0, &pubLen) == 1 && pubLen > 0)
	{
		ByteString raw;
		raw.resize(pubLen);
		if (EVP_PKEY_get_octet_string_param(inPKEY, OSSL_PKEY_PARAM_PUB_KEY,
						    &raw[0], raw.size(), &pubLen) == 1)
		{
			raw.resize(pubLen);
			setQ(DERUTIL::raw2Octet(raw));
		}
	}
#else
	const EC_KEY* eckey = EVP_PKEY_get0_EC_KEY(inPKEY);
	if (eckey == NULL)
		return;

	const EC_GROUP* grp = EC_KEY_get0_group(eckey);
	if (grp != NULL)
	{
		setEC(OSSL::grp2ByteString(grp));
	}
	const EC_POINT* pub = EC_KEY_get0_public_key(eckey);
	if (pub != NULL && grp != NULL)
	{
		setQ(OSSL::pt2ByteString(pub, grp));
	}
#endif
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

	if (pkey)
	{
		EVP_PKEY_free(pkey);
		pkey = NULL;
	}
}

void OSSLECPublicKey::setQ(const ByteString& inQ)
{
	ECPublicKey::setQ(inQ);

	if (pkey)
	{
		EVP_PKEY_free(pkey);
		pkey = NULL;
	}
}

// Retrieve the OpenSSL representation of the key
EVP_PKEY* OSSLECPublicKey::getOSSLKey()
{
	if (pkey == NULL)
		createOSSLKey();

	return pkey;
}

// Create the OpenSSL representation of the key
void OSSLECPublicKey::createOSSLKey()
{
	if (pkey != NULL)
		return;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	EC_GROUP* grp = OSSL::byteString2grp(ec);
	if (grp == NULL)
	{
		ERROR_MSG("Could not decode EC group");
		return;
	}
	int nid = EC_GROUP_get_curve_name(grp);
	EC_GROUP_free(grp);
	const char* groupName = (nid != NID_undef) ? OBJ_nid2sn(nid) : NULL;
	if (groupName == NULL)
	{
		ERROR_MSG("Only named EC curves are supported");
		return;
	}

	ByteString rawQ = DERUTIL::octet2Raw(q);
	if (rawQ.size() == 0)
	{
		ERROR_MSG("Could not decode EC public point");
		return;
	}

	OSSL_PARAM params[3], *p = params;
	*p++ = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
						const_cast<char*>(groupName), 0);
	*p++ = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
						 &rawQ[0], rawQ.size());
	*p = OSSL_PARAM_construct_end();

	EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
	if (ctx == NULL)
	{
		ERROR_MSG("Could not create EC public key creation context");
		return;
	}
	if ((EVP_PKEY_fromdata_init(ctx) <= 0) ||
	    (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0))
	{
		ERROR_MSG("Could not create public EC key object");
		EVP_PKEY_CTX_free(ctx);
		pkey = NULL;
		return;
	}
	EVP_PKEY_CTX_free(ctx);
#else
	EC_KEY* eckey = EC_KEY_new();
	if (eckey == NULL)
		return;

	EC_GROUP* grp = OSSL::byteString2grp(ec);
	if (grp == NULL || !EC_KEY_set_group(eckey, grp))
	{
		EC_GROUP_free(grp);
		EC_KEY_free(eckey);
		return;
	}

	EC_POINT* pub = OSSL::byteString2pt(q, grp);
	EC_GROUP_free(grp);
	if (pub == NULL || !EC_KEY_set_public_key(eckey, pub))
	{
		EC_POINT_free(pub);
		EC_KEY_free(eckey);
		return;
	}
	EC_POINT_free(pub);

	pkey = EVP_PKEY_new();
	if (pkey == NULL || !EVP_PKEY_assign_EC_KEY(pkey, eckey))
	{
		EVP_PKEY_free(pkey);
		pkey = NULL;
		EC_KEY_free(eckey);
		return;
	}
#endif
}
#endif
