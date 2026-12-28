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

#include "config.h"
#include "log.h"
#include "DerUtil.h"
#include "OSSLComp.h"
#include "OSSLUtil.h"
#if defined(WITH_ML_DSA) || defined(WITH_ML_KEM) || defined(WITH_SLH_DSA)
#include <map>
#endif
#ifdef WITH_ML_DSA
#include "MLDSAParameters.h"
#endif
#ifdef WITH_SLH_DSA
#include "SLHDSAParameters.h"
#endif
#ifdef WITH_ML_KEM
#include "MLKEMParameters.h"
#endif
#if defined(WITH_ML_DSA) || defined(WITH_ML_KEM)
#include <openssl/core_dispatch.h>
#include <openssl/params.h>
#endif

#include <openssl/asn1.h>
#include <openssl/dsa.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <string.h>


#ifdef WITH_SLH_DSA
static const std::map<unsigned long, const char*> slhdsaAlgNameFromParameterSet {
	{SLHDSAParameters::SLH_DSA_SHA2_128S_PARAMETER_SET, "SLH-DSA-SHA2-128s"},
	{SLHDSAParameters::SLH_DSA_SHAKE_128S_PARAMETER_SET, "SLH-DSA-SHAKE-128s"},
	{SLHDSAParameters::SLH_DSA_SHA2_128F_PARAMETER_SET, "SLH-DSA-SHA2-128f"},
	{SLHDSAParameters::SLH_DSA_SHAKE_128F_PARAMETER_SET, "SLH-DSA-SHAKE-128f"},
	{SLHDSAParameters::SLH_DSA_SHA2_192S_PARAMETER_SET, "SLH-DSA-SHA2-192s"},
	{SLHDSAParameters::SLH_DSA_SHAKE_192S_PARAMETER_SET, "SLH-DSA-SHAKE-192s"},
	{SLHDSAParameters::SLH_DSA_SHA2_192F_PARAMETER_SET, "SLH-DSA-SHA2-192f"},
	{SLHDSAParameters::SLH_DSA_SHAKE_192F_PARAMETER_SET, "SLH-DSA-SHAKE-192f"},
	{SLHDSAParameters::SLH_DSA_SHA2_256S_PARAMETER_SET, "SLH-DSA-SHA2-256s"},
	{SLHDSAParameters::SLH_DSA_SHAKE_256S_PARAMETER_SET, "SLH-DSA-SHAKE-256s"},
	{SLHDSAParameters::SLH_DSA_SHA2_256F_PARAMETER_SET, "SLH-DSA-SHA2-256f"},
	{SLHDSAParameters::SLH_DSA_SHAKE_256F_PARAMETER_SET, "SLH-DSA-SHAKE-256f"},
};
#endif
#ifdef WITH_ML_DSA
static const std::map<unsigned long, const char*> mldsaAlgNameFromParameterSet {
	{MLDSAParameters::ML_DSA_44_PARAMETER_SET, "ML-DSA-44"},
	{MLDSAParameters::ML_DSA_65_PARAMETER_SET, "ML-DSA-65"},
	{MLDSAParameters::ML_DSA_87_PARAMETER_SET, "ML-DSA-87"}
};
#endif

#ifdef WITH_ML_KEM
static const std::map<unsigned long, const char*> mlkemAlgNameFromParameterSet {
	{MLKEMParameters::ML_KEM_512_PARAMETER_SET, "ML-KEM-512"},
	{MLKEMParameters::ML_KEM_768_PARAMETER_SET, "ML-KEM-768"},
	{MLKEMParameters::ML_KEM_1024_PARAMETER_SET, "ML-KEM-1024"}
};
#endif

// Convert an OpenSSL BIGNUM to a ByteString
ByteString OSSL::bn2ByteString(const BIGNUM* bn)
{
	ByteString rv;

	if (bn != NULL)
	{
		rv.resize(BN_num_bytes(bn));
		BN_bn2bin(bn, &rv[0]);
	}

	return rv;
}

// Convert a ByteString to an OpenSSL BIGNUM
BIGNUM* OSSL::byteString2bn(const ByteString& byteString)
{
	if (byteString.size() == 0) return NULL;

	return BN_bin2bn(byteString.const_byte_str(), byteString.size(), NULL);
}

// Encode a private key into PKCS#8 DER
ByteString OSSL::pkcs8Encode(EVP_PKEY* pkey)
{
	ByteString der;

	if (pkey == NULL) return der;

	PKCS8_PRIV_KEY_INFO* p8inf = EVP_PKEY2PKCS8(pkey);
	if (p8inf == NULL) return der;

	int len = i2d_PKCS8_PRIV_KEY_INFO(p8inf, NULL);
	if (len > 0)
	{
		der.resize(len);
		unsigned char* priv = &der[0];
		if (i2d_PKCS8_PRIV_KEY_INFO(p8inf, &priv) != len) der.wipe();
	}
	PKCS8_PRIV_KEY_INFO_free(p8inf);

	return der;
}

// Decode a private key from PKCS#8 BER
EVP_PKEY* OSSL::pkcs8Decode(const ByteString& ber)
{
	if (ber.size() == 0) return NULL;

	const unsigned char* priv = ber.const_byte_str();
	PKCS8_PRIV_KEY_INFO* p8inf = d2i_PKCS8_PRIV_KEY_INFO(NULL, &priv, ber.size());
	if (p8inf == NULL) return NULL;

	EVP_PKEY* pkey = EVP_PKCS82PKEY(p8inf);
	PKCS8_PRIV_KEY_INFO_free(p8inf);

	return pkey;
}

// Sign a hash with a DSA or ECDSA key
bool OSSL::signHash(EVP_PKEY* pkey, const ByteString& hash, size_t partLen, ByteString& signature)
{
	if (pkey == NULL || partLen == 0) return false;

	ByteString der;
	size_t derLen = 0;
	EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pkey, NULL);
	if (ctx == NULL ||
	    EVP_PKEY_sign_init(ctx) <= 0 ||
	    EVP_PKEY_sign(ctx, NULL, &derLen, hash.const_byte_str(), hash.size()) <= 0)
	{
		EVP_PKEY_CTX_free(ctx);
		return false;
	}
	der.resize(derLen);
	if (EVP_PKEY_sign(ctx, &der[0], &derLen, hash.const_byte_str(), hash.size()) <= 0)
	{
		EVP_PKEY_CTX_free(ctx);
		return false;
	}
	EVP_PKEY_CTX_free(ctx);

	// DSA and ECDSA signatures have the same encoding
	const unsigned char* p = der.const_byte_str();
	DSA_SIG* sig = d2i_DSA_SIG(NULL, &p, derLen);
	if (sig == NULL) return false;

	// Store the 2 values with padding
	const BIGNUM* bn_r = NULL;
	const BIGNUM* bn_s = NULL;
	DSA_SIG_get0(sig, &bn_r, &bn_s);
	signature.resize(2 * partLen);
	bool rv = BN_bn2binpad(bn_r, &signature[0], partLen) > 0 &&
		  BN_bn2binpad(bn_s, &signature[partLen], partLen) > 0;
	DSA_SIG_free(sig);

	return rv;
}

// Verify the DSA or ECDSA signature of a hash
bool OSSL::verifyHash(EVP_PKEY* pkey, const ByteString& hash, const ByteString& signature)
{
	size_t partLen = signature.size() / 2;
	if (pkey == NULL || partLen == 0) return false;

	// DSA and ECDSA signatures have the same encoding
	DSA_SIG* sig = DSA_SIG_new();
	if (sig == NULL) return false;

	const unsigned char* s = signature.const_byte_str();
	BIGNUM* bn_r = BN_bin2bn(s, partLen, NULL);
	BIGNUM* bn_s = BN_bin2bn(s + partLen, partLen, NULL);
	if (bn_r == NULL || bn_s == NULL ||
	    !DSA_SIG_set0(sig, bn_r, bn_s))
	{
		BN_free(bn_r);
		BN_free(bn_s);
		DSA_SIG_free(sig);
		return false;
	}

	unsigned char* der = NULL;
	int derLen = i2d_DSA_SIG(sig, &der);
	DSA_SIG_free(sig);
	if (derLen <= 0) return false;

	int ret = -1;
	ERR_set_mark();
	EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pkey, NULL);
	if (ctx != NULL && EVP_PKEY_verify_init(ctx) > 0)
	{
		ret = EVP_PKEY_verify(ctx, der, derLen, hash.const_byte_str(), hash.size());
	}
	EVP_PKEY_CTX_free(ctx);
	OPENSSL_free(der);

	if (ret < 0)
	{
		ERROR_MSG("Signature verification failed (0x%08X)", ERR_peek_last_error());
	}

	// Leave no error behind for a wrong signature
	ERR_pop_to_mark();

	return ret == 1;
}

// Derive the shared secret of the two keys
bool OSSL::deriveSecret(EVP_PKEY* privateKey, EVP_PKEY* publicKey, size_t size, ByteString& secret)
{
	if (privateKey == NULL || publicKey == NULL) return false;

	ByteString derived;
	size_t derivedLen = 0;
	EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(privateKey, NULL);
	if (ctx == NULL ||
	    EVP_PKEY_derive_init(ctx) <= 0 ||
	    (size == 0 && !OSSL::padDHSecret(ctx)) ||
	    EVP_PKEY_derive_set_peer(ctx, publicKey) <= 0 ||
	    EVP_PKEY_derive(ctx, NULL, &derivedLen) <= 0 ||
	    derivedLen == 0)
	{
		EVP_PKEY_CTX_free(ctx);
		return false;
	}
	if (size == 0) size = derivedLen;
	derived.wipe(derivedLen);
	if (EVP_PKEY_derive(ctx, &derived[0], &derivedLen) <= 0 ||
	    derivedLen == 0)
	{
		EVP_PKEY_CTX_free(ctx);
		return false;
	}
	EVP_PKEY_CTX_free(ctx);

	// The library can leave out the leading zeros
	size_t len = derivedLen < size ? derivedLen : size;
	secret.wipe(size);
	memcpy(&secret[0] + size - len, &derived[0], len);

	return true;
}

#ifdef WITH_ECC
// Convert an OpenSSL EC GROUP to a ByteString
ByteString OSSL::grp2ByteString(const EC_GROUP* grp)
{
	ByteString rv;

	if (grp != NULL)
	{
		rv.resize(i2d_ECPKParameters(grp, NULL));
		unsigned char *p = &rv[0];
		i2d_ECPKParameters(grp, &p);
	}

	return rv;
}

// Convert a ByteString to an OpenSSL EC GROUP
EC_GROUP* OSSL::byteString2grp(const ByteString& byteString)
{
	const unsigned char *p = byteString.const_byte_str();
	return d2i_ECPKParameters(NULL, &p, byteString.size());
}

// POINT_CONVERSION_UNCOMPRESSED		0x04

// Convert an OpenSSL EC POINT in the given EC GROUP to a ByteString
ByteString OSSL::pt2ByteString(const EC_POINT* pt, const EC_GROUP* grp)
{
	ByteString raw;

	if (pt == NULL || grp == NULL)
		return raw;

	size_t len = EC_POINT_point2oct(grp, pt, POINT_CONVERSION_UNCOMPRESSED, NULL, 0, NULL);
	raw.resize(len);
	EC_POINT_point2oct(grp, pt, POINT_CONVERSION_UNCOMPRESSED, &raw[0], len, NULL);

	return DERUTIL::raw2Octet(raw);
}

// Convert a ByteString to an OpenSSL EC POINT in the given EC GROUP
EC_POINT* OSSL::byteString2pt(const ByteString& byteString, const EC_GROUP* grp)
{
	ByteString raw = DERUTIL::octet2Raw(byteString);
	size_t len = raw.size();
	if (len == 0) return NULL;

	EC_POINT* pt = EC_POINT_new(grp);
	if (!EC_POINT_oct2point(grp, pt, &raw[0], len, NULL))
	{
		ERROR_MSG("EC_POINT_oct2point failed: %s", ERR_error_string(ERR_get_error(), NULL));
		EC_POINT_free(pt);
		return NULL;
	}
	return pt;
}

// Get the length of the order of the DER encoded curve in bytes
unsigned long OSSL::getECOrderLength(const ByteString& ec)
{
	unsigned long len = 0;

	EC_GROUP* grp = OSSL::byteString2grp(ec);
	BIGNUM* order = BN_new();
	if (grp != NULL && order != NULL && EC_GROUP_get_order(grp, order, NULL))
	{
		len = BN_num_bytes(order);
	}
	BN_free(order);
	EC_GROUP_free(grp);

	return len;
}
#endif

#ifdef WITH_EDDSA
// Convert an OpenSSL NID to a ByteString
ByteString OSSL::oid2ByteString(int nid)
{
	ByteString rv;
	std::string name;

	switch (nid)
	{
		case EVP_PKEY_ED25519:
			name = "edwards25519";
			break;

		case EVP_PKEY_X25519:
			name = "curve25519";
			break;

		case EVP_PKEY_ED448:
			name = "edwards448";
			break;

		case EVP_PKEY_X448:
			name = "curve448";
			break;

		default:
			return rv;
	}

	ASN1_PRINTABLESTRING *str = ASN1_PRINTABLESTRING_new();
	ASN1_STRING_set(str, name.c_str(), name.length());
	rv.resize(i2d_ASN1_PRINTABLESTRING(str, NULL));
	unsigned char *p = &rv[0];
	i2d_ASN1_PRINTABLESTRING(str, &p);
	ASN1_PRINTABLESTRING_free(str);

	return rv;
}

// Convert a ByteString to an OpenSSL EVP_PKEY id
int OSSL::byteString2oid(const ByteString& byteString)
{
	ASN1_OBJECT *oid;
	ASN1_PRINTABLESTRING *curve_name;
	const unsigned char *p = byteString.const_byte_str();
	const unsigned char *pp = p;
	const unsigned char *data;
	long length;
	int tag, pclass, data_len;
	int nid = NID_undef;

	ASN1_get_object(&pp, &length, &tag, &pclass, byteString.size());
	if (pclass == V_ASN1_UNIVERSAL && tag == V_ASN1_OBJECT)
	{
		/* The initial release of SoftHSM was expecting just OID value */
		oid = d2i_ASN1_OBJECT(NULL, &p, byteString.size());

		if (oid == NULL)
		{
			return NID_undef;
		}

		nid = OBJ_obj2nid(oid);
		ASN1_OBJECT_free(oid);
	}
	else if (pclass == V_ASN1_UNIVERSAL && tag == V_ASN1_PRINTABLESTRING)
	{
		/* The final PKCS#11 3.0 expects curve name encoded as PrintableString */
		curve_name = d2i_ASN1_PRINTABLESTRING(NULL, &p, byteString.size());

		if (curve_name == NULL)
		{
			return NID_undef;
		}

		data = ASN1_STRING_get0_data(curve_name);
		data_len = ASN1_STRING_length(curve_name);

		if (data_len == 12 && memcmp(data, "edwards25519", data_len) == 0)
		{
			ASN1_PRINTABLESTRING_free(curve_name);
			return EVP_PKEY_ED25519;
		}

		if (data_len == 10 && memcmp(data, "curve25519", 10) == 0)
		{
			ASN1_PRINTABLESTRING_free(curve_name);
			return EVP_PKEY_X25519;
		}

		if (data_len == 10 && memcmp(data, "edwards448", 10) == 0)
		{
			ASN1_PRINTABLESTRING_free(curve_name);
			return EVP_PKEY_ED448;
		}

		if (data_len == 8 && memcmp(data, "curve448", 8) == 0)
		{
			ASN1_PRINTABLESTRING_free(curve_name);
			return EVP_PKEY_X448;
		}

		ASN1_PRINTABLESTRING_free(curve_name);
	}

	return nid;
}
#endif

#ifdef WITH_ML_DSA
const char* OSSL::mldsaParameterSet2Name(unsigned long parameterSet) {

	std::map<unsigned long, const char*>::const_iterator it = mldsaAlgNameFromParameterSet.find(parameterSet);

	if (it != mldsaAlgNameFromParameterSet.end()) {
		return it->second;
	}

	return NULL;
}
#endif

#ifdef WITH_SLH_DSA
/** Return the OpenSSL algorithm name for an SLH-DSA parameter identifier, or NULL. */
const char* OSSL::slhdsaParameterSet2Name(unsigned long parameterSet) {
	std::map<unsigned long, const char*>::const_iterator it = slhdsaAlgNameFromParameterSet.find(parameterSet);
	if (it != slhdsaAlgNameFromParameterSet.end()) {
		return it->second;
	}
	return NULL;
}

/** Identify an SLH-DSA key through provider aliases; return zero for other key types. */
unsigned long OSSL::pkey2slhdsaParameterSet(const EVP_PKEY* key) {
	if (!key) return 0;
	for (std::map<unsigned long, const char*>::const_iterator it = slhdsaAlgNameFromParameterSet.begin(); it != slhdsaAlgNameFromParameterSet.end(); ++it) {
		if (EVP_PKEY_is_a(key, it->second)) return it->first;
	}
	return 0;
}
#endif
#ifdef WITH_ML_KEM
const char* OSSL::mlkemParameterSet2Name(unsigned long parameterSet) {

	std::map<unsigned long, const char*>::const_iterator it = mlkemAlgNameFromParameterSet.find(parameterSet);

	if (it != mlkemAlgNameFromParameterSet.end()) {
		return it->second;
	}

	return NULL;
}
#endif

#if defined(WITH_ML_DSA) || defined(WITH_ML_KEM)
// Derive an ML-DSA or ML-KEM key from its seed, NULL on failure
EVP_PKEY* OSSL::seed2pkey(const char* name, const char* seedParam, const ByteString& seed)
{
	if (name == NULL) return NULL;

	OSSL_PARAM params[2];
	params[0] = OSSL_PARAM_construct_octet_string(seedParam, (void*) seed.const_byte_str(), seed.size());
	params[1] = OSSL_PARAM_construct_end();

	EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
	EVP_PKEY* pkey = NULL;
	if (ctx == NULL ||
	    EVP_PKEY_fromdata_init(ctx) <= 0 ||
	    EVP_PKEY_fromdata(ctx, &pkey, OSSL_KEYMGMT_SELECT_PRIVATE_KEY, params) <= 0)
	{
		ERROR_MSG("Could not derive the %s key from its seed", name);
		pkey = NULL;
	}
	EVP_PKEY_CTX_free(ctx);

	return pkey;
}
#endif
