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
 OSSLUtil.h

 OpenSSL convenience functions
 *****************************************************************************/

#ifndef _SOFTHSM_V2_OSSLUTIL_H
#define _SOFTHSM_V2_OSSLUTIL_H

#include "config.h"
#include "ByteString.h"
#include <openssl/bn.h>
#include <openssl/evp.h>
#ifdef WITH_ECC
#include <openssl/ec.h>
#endif
#ifdef WITH_EDDSA
#include <openssl/objects.h>
#endif

namespace OSSL
{
	// Convert an OpenSSL BIGNUM to a ByteString
	ByteString bn2ByteString(const BIGNUM* bn);

	// Convert a ByteString to an OpenSSL BIGNUM
	BIGNUM* byteString2bn(const ByteString& byteString);

	// Encode a private key into PKCS#8 DER, empty on failure
	ByteString pkcs8Encode(EVP_PKEY* pkey);

	// Decode a private key from PKCS#8 BER, NULL on failure
	EVP_PKEY* pkcs8Decode(const ByteString& ber);

	// Sign a hash with a DSA or ECDSA key, the signature is the two values
	// padded to partLen bytes each
	bool signHash(EVP_PKEY* pkey, const ByteString& hash, size_t partLen, ByteString& signature);

	// Verify such a signature of a hash
	bool verifyHash(EVP_PKEY* pkey, const ByteString& hash, const ByteString& signature);

	// Derive the shared secret, with leading zeros or cut to size bytes.
	// With the size 0 it is a DH secret, which is as long as the prime.
	bool deriveSecret(EVP_PKEY* privateKey, EVP_PKEY* publicKey, size_t size, ByteString& secret);

#ifdef WITH_ECC
	// Convert an OpenSSL EC GROUP to a ByteString
	ByteString grp2ByteString(const EC_GROUP* grp);

	// Convert a ByteString to an OpenSSL EC GROUP
	EC_GROUP* byteString2grp(const ByteString& byteString);

	// Convert an OpenSSL EC POINT in the given EC GROUP to a ByteString
	ByteString pt2ByteString(const EC_POINT* pt, const EC_GROUP* grp);

	// Convert a ByteString to an OpenSSL EC POINT in the given EC GROUP
	EC_POINT* byteString2pt(const ByteString& byteString, const EC_GROUP* grp);

	// Get the length of the order of the DER encoded curve in bytes
	unsigned long getECOrderLength(const ByteString& ec);
#endif

#ifdef WITH_EDDSA
	// Convert an OpenSSL NID to a ByteString
	ByteString oid2ByteString(int nid);

	// Convert a ByteString to an OpenSSL NID
	int byteString2oid(const ByteString& byteString);
#endif

#ifdef WITH_ML_DSA
	const char* mldsaParameterSet2Name(unsigned long parameterSet);
#endif
#ifdef WITH_SLH_DSA
	const char* slhdsaParameterSet2Name(unsigned long parameterSet);
	unsigned long pkey2slhdsaParameterSet(const EVP_PKEY* key);
#endif
#ifdef WITH_ML_KEM
	const char* mlkemParameterSet2Name(unsigned long parameterSet);
#endif
#if defined(WITH_ML_DSA) || defined(WITH_ML_KEM)
	// Derive an ML-DSA or ML-KEM key from its seed, NULL on failure
	EVP_PKEY* seed2pkey(const char* name, const char* seedParam, const ByteString& seed);
#endif
}

#endif // !_SOFTHSM_V2_OSSLUTIL_H

