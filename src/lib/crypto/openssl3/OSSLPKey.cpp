/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLPKey.cpp

 Helpers for working with the keys of the OpenSSL providers
 *****************************************************************************/

#include "config.h"
#include "log.h"
#include "DerUtil.h"
#include "OSSLPKey.h"
#include "OSSLUtil.h"
#include <openssl/err.h>
#ifdef WITH_ECC
#include <openssl/ec.h>
#endif

OSSLParamBuilder::OSSLParamBuilder()
{
	bld = OSSL_PARAM_BLD_new();
	failed = (bld == NULL);
}

OSSLParamBuilder::~OSSLParamBuilder()
{
	OSSL_PARAM_BLD_free(bld);

	for (std::vector<BIGNUM*>::iterator i = bns.begin(); i != bns.end(); i++)
	{
		BN_clear_free(*i);
	}
}

void OSSLParamBuilder::addBN(const char* name, const ByteString& value)
{
	addBN(name, OSSL::byteString2bn(value));
}

void OSSLParamBuilder::addOptionalBN(const char* name, const ByteString& value)
{
	if (value.size() != 0)
	{
		addBN(name, value);
	}
}

void OSSLParamBuilder::addBN(const char* name, BIGNUM* bn)
{
	if (bn == NULL)
	{
		failed = true;
		return;
	}

	// The builder only references the number until the key is created
	bns.push_back(bn);

	// OpenSSL then wipes its copy of the value
	BN_set_flags(bn, BN_FLG_SECURE);

	if (!failed && !OSSL_PARAM_BLD_push_BN(bld, name, bn))
	{
		failed = true;
	}
}

void OSSLParamBuilder::addUInt(const char* name, unsigned int value)
{
	if (!failed && !OSSL_PARAM_BLD_push_uint(bld, name, value))
	{
		failed = true;
	}
}

void OSSLParamBuilder::addInt(const char* name, int value)
{
	if (!failed && !OSSL_PARAM_BLD_push_int(bld, name, value))
	{
		failed = true;
	}
}

void OSSLParamBuilder::addOctets(const char* name, const ByteString& value)
{
	if (!failed && !OSSL_PARAM_BLD_push_octet_string(bld, name, value.const_byte_str(), value.size()))
	{
		failed = true;
	}
}

EVP_PKEY* OSSLParamBuilder::newKey(const char* keyType, int selection, const EVP_PKEY* domain /* = NULL */)
{
	if (failed) return NULL;

	OSSL_PARAM* keyParams = OSSL_PARAM_BLD_to_param(bld);
	if (keyParams == NULL) return NULL;

	// The merged parameters use the data of the other two
	OSSL_PARAM* domainParams = NULL;
	OSSL_PARAM* merged = NULL;
	OSSL_PARAM* params = keyParams;
	if (domain != NULL)
	{
		if (EVP_PKEY_todata(domain, EVP_PKEY_KEY_PARAMETERS, &domainParams) > 0)
		{
			merged = OSSL_PARAM_merge(domainParams, keyParams);
		}
		params = merged;
	}

	EVP_PKEY* pkey = NULL;
	EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(NULL, keyType, NULL);
	if (params == NULL ||
	    ctx == NULL ||
	    EVP_PKEY_fromdata_init(ctx) <= 0 ||
	    EVP_PKEY_fromdata(ctx, &pkey, selection, params) <= 0)
	{
		pkey = NULL;
	}

	EVP_PKEY_CTX_free(ctx);
	OSSL_PARAM_free(merged);
	OSSL_PARAM_free(domainParams);
	OSSL_PARAM_free(keyParams);

	return pkey;
}

bool OSSL::getBNParam(const EVP_PKEY* pkey, const char* name, ByteString& value)
{
	BIGNUM* bn = NULL;

	if (!EVP_PKEY_get_bn_param(pkey, name, &bn) || bn == NULL)
	{
		return false;
	}

	value = OSSL::bn2ByteString(bn);
	BN_clear_free(bn);

	return true;
}

EVP_PKEY* OSSL::generateKey(EVP_PKEY* domain)
{
	if (domain == NULL) return NULL;

	EVP_PKEY* pkey = NULL;
	EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(NULL, domain, NULL);
	if (ctx == NULL ||
	    EVP_PKEY_keygen_init(ctx) <= 0 ||
	    EVP_PKEY_keygen(ctx, &pkey) <= 0)
	{
		pkey = NULL;
	}

	EVP_PKEY_CTX_free(ctx);

	return pkey;
}

#ifdef WITH_ECC
EVP_PKEY* OSSL::newECKey(const ByteString& ec, const ByteString& point, const ByteString& d)
{
	if (ec.size() == 0) return NULL;

	const unsigned char* p = ec.const_byte_str();
	EVP_PKEY* curve = d2i_KeyParams(EVP_PKEY_EC, NULL, &p, ec.size());
	if (curve == NULL || (point.size() == 0 && d.size() == 0)) return curve;

	OSSLParamBuilder bld;
	if (point.size() != 0)
	{
		bld.addOctets(OSSL_PKEY_PARAM_PUB_KEY, point);
	}
	if (d.size() != 0)
	{
		bld.addBN(OSSL_PKEY_PARAM_PRIV_KEY, d);
	}
	if (point.size() == 0)
	{
		// Encode the private key without the public point
		bld.addInt(OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC, 0);
	}

	EVP_PKEY* pkey = bld.newKey("EC", d.size() != 0 ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, curve);
	EVP_PKEY_free(curve);

	return pkey;
}

ByteString OSSL::getECParams(const EVP_PKEY* pkey)
{
	ByteString ec;

	int len = i2d_KeyParams(pkey, NULL);
	if (len > 0)
	{
		ec.resize(len);
		unsigned char* p = &ec[0];
		if (i2d_KeyParams(pkey, &p) != len) ec.wipe();
	}

	return ec;
}

ByteString OSSL::getECPoint(const EVP_PKEY* pkey)
{
	ByteString point;

	// The encoded public key is always the uncompressed point
	unsigned char* raw = NULL;
	size_t len = EVP_PKEY_get1_encoded_public_key(const_cast<EVP_PKEY*>(pkey), &raw);
	if (len > 0 && raw != NULL)
	{
		point = DERUTIL::raw2Octet(ByteString(raw, len));
	}
	OPENSSL_free(raw);

	return point;
}
#endif
