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
 OSSLRSAPrivateKey.cpp

 OpenSSL RSA private key class
 *****************************************************************************/

#include "config.h"
#include "log.h"
#include "OSSLComp.h"
#include "OSSLRSAPrivateKey.h"
#include "OSSLUtil.h"
#include <openssl/bn.h>
#include <openssl/rsa.h>
#include <string.h>

// Constructors
OSSLRSAPrivateKey::OSSLRSAPrivateKey()
{
	rsa = NULL;
}

OSSLRSAPrivateKey::OSSLRSAPrivateKey(const EVP_PKEY* inRSA)
{
	rsa = NULL;

	setFromOSSL(inRSA);
}

// Destructor
OSSLRSAPrivateKey::~OSSLRSAPrivateKey()
{
	EVP_PKEY_free(rsa);
}

// The type
/*static*/ const char *OSSLRSAPrivateKey::type = "OpenSSL RSA Private Key";

// Set from OpenSSL representation
void OSSLRSAPrivateKey::setFromOSSL(const EVP_PKEY* inRSA)
{
	if (inRSA == NULL)
	{
		ERROR_MSG("Null RSA key");
		return;
	}
	const BIGNUM* bn_p = NULL;
	const BIGNUM* bn_q = NULL;
	const BIGNUM* bn_dmp1 = NULL;
	const BIGNUM* bn_dmq1 = NULL;
	const BIGNUM* bn_iqmp = NULL;
	const BIGNUM* bn_n = NULL;
	const BIGNUM* bn_e = NULL;
	const BIGNUM* bn_d = NULL;
	const RSA* inRSA1 = EVP_PKEY_get0_RSA(const_cast<EVP_PKEY *>(inRSA));
	if (inRSA1 != NULL)
	{
		RSA_get0_factors(inRSA1, &bn_p, &bn_q);
		RSA_get0_crt_params(inRSA1, &bn_dmp1, &bn_dmq1, &bn_iqmp);
		RSA_get0_key(inRSA1, &bn_n, &bn_e, &bn_d);
	}
	if (bn_p)
	{
		setP(OSSL::bn2ByteString(bn_p));
	}
	if (bn_q)
	{
		setQ(OSSL::bn2ByteString(bn_q));
	}
	if (bn_dmp1)
	{
		setDP1(OSSL::bn2ByteString(bn_dmp1));
	}
	if (bn_dmq1)
	{
		setDQ1(OSSL::bn2ByteString(bn_dmq1));
	}
	if (bn_iqmp)
	{
		setPQ(OSSL::bn2ByteString(bn_iqmp));
	}
	if (bn_n)
	{
		setN(OSSL::bn2ByteString(bn_n));
	}
	if (bn_e)
	{
		setE(OSSL::bn2ByteString(bn_e));
	}
	if (bn_d)
	{
		setD(OSSL::bn2ByteString(bn_d));
	}
}

// Check if the key is of the given type
bool OSSLRSAPrivateKey::isOfType(const char* inType)
{
	return !strcmp(type, inType);
}

// Setters for the RSA private key components
void OSSLRSAPrivateKey::setP(const ByteString& inP)
{
	RSAPrivateKey::setP(inP);

	if (rsa)
	{
		EVP_PKEY_free(rsa);
		rsa = NULL;
	}
}

void OSSLRSAPrivateKey::setQ(const ByteString& inQ)
{
	RSAPrivateKey::setQ(inQ);

	if (rsa)
	{
		EVP_PKEY_free(rsa);
		rsa = NULL;
	}
}

void OSSLRSAPrivateKey::setPQ(const ByteString& inPQ)
{
	RSAPrivateKey::setPQ(inPQ);

	if (rsa)
	{
		EVP_PKEY_free(rsa);
		rsa = NULL;
	}
}

void OSSLRSAPrivateKey::setDP1(const ByteString& inDP1)
{
	RSAPrivateKey::setDP1(inDP1);

	if (rsa)
	{
		EVP_PKEY_free(rsa);
		rsa = NULL;
	}
}

void OSSLRSAPrivateKey::setDQ1(const ByteString& inDQ1)
{
	RSAPrivateKey::setDQ1(inDQ1);

	if (rsa)
	{
		EVP_PKEY_free(rsa);
		rsa = NULL;
	}
}

void OSSLRSAPrivateKey::setD(const ByteString& inD)
{
	RSAPrivateKey::setD(inD);

	if (rsa)
	{
		EVP_PKEY_free(rsa);
		rsa = NULL;
	}
}

// Setters for the RSA public key components
void OSSLRSAPrivateKey::setN(const ByteString& inN)
{
	RSAPrivateKey::setN(inN);

	if (rsa)
	{
		EVP_PKEY_free(rsa);
		rsa = NULL;
	}
}

void OSSLRSAPrivateKey::setE(const ByteString& inE)
{
	RSAPrivateKey::setE(inE);

	if (rsa)
	{
		EVP_PKEY_free(rsa);
		rsa = NULL;
	}
}
// Encode into PKCS#8 DER
ByteString OSSLRSAPrivateKey::PKCS8Encode()
{
	return OSSL::pkcs8Encode(getOSSLKey());
}

// Decode from PKCS#8 BER
bool OSSLRSAPrivateKey::PKCS8Decode(const ByteString& ber)
{
	EVP_PKEY* pkey = OSSL::pkcs8Decode(ber);
	if (pkey == NULL) return false;
	setFromOSSL(pkey);
	EVP_PKEY_free(pkey);
	return true;
}

// Retrieve the OpenSSL representation of the key
EVP_PKEY *OSSLRSAPrivateKey::getOSSLKey()
{
	if (rsa == NULL)
		createOSSLKey();

	return rsa;
}

// Create the OpenSSL representation of the key
void OSSLRSAPrivateKey::createOSSLKey()
{
	if (rsa != NULL)
		return;

	BIGNUM* bn_p = OSSL::byteString2bn(p);
	BIGNUM* bn_q = OSSL::byteString2bn(q);
	BIGNUM* bn_dmp1 = OSSL::byteString2bn(dp1);
	BIGNUM* bn_dmq1 = OSSL::byteString2bn(dq1);
	BIGNUM* bn_iqmp = OSSL::byteString2bn(pq);
	BIGNUM* bn_n = OSSL::byteString2bn(n);
	BIGNUM* bn_d = OSSL::byteString2bn(d);
	BIGNUM* bn_e = OSSL::byteString2bn(e);

	// The private exponent can only be left out with all the other values
	bool crt = bn_p != NULL && bn_q != NULL &&
		   bn_dmp1 != NULL && bn_dmq1 != NULL && bn_iqmp != NULL;

	RSA* rsa1 = RSA_new();
	if (rsa1 == NULL || bn_n == NULL || bn_e == NULL || (bn_d == NULL && !crt))
	{
		BN_free(bn_n);
		BN_free(bn_e);
		BN_clear_free(bn_d);
		BN_clear_free(bn_p);
		BN_clear_free(bn_q);
		BN_clear_free(bn_dmp1);
		BN_clear_free(bn_dmq1);
		BN_clear_free(bn_iqmp);
		RSA_free(rsa1);
		ERROR_MSG("Could not build RSA object");
		return;
	}
	// Use the OpenSSL implementation and not any engine
	OSSL::useBuiltinMethod(rsa1);
	RSA_set0_key(rsa1, bn_n, bn_e, bn_d);

	// The factors and the CRT values are only taken as complete sets
	if (!RSA_set0_factors(rsa1, bn_p, bn_q))
	{
		BN_clear_free(bn_p);
		BN_clear_free(bn_q);
	}
	if (!RSA_set0_crt_params(rsa1, bn_dmp1, bn_dmq1, bn_iqmp))
	{
		BN_clear_free(bn_dmp1);
		BN_clear_free(bn_dmq1);
		BN_clear_free(bn_iqmp);
	}
	rsa = OSSL::newPKey(rsa1);
	if (rsa == NULL)
	{
		ERROR_MSG("Could not build RSA PKEY");
	}
}
