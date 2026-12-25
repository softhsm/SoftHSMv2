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
 OSSLECDSA.cpp

 OpenSSL ECDSA asymmetric algorithm implementation
 *****************************************************************************/

#include "config.h"
#ifdef WITH_ECC
#include "log.h"
#include "OSSLECDSA.h"
#include "CryptoFactory.h"
#include "ECParameters.h"
#include "OSSLECKeyPair.h"
#include "OSSLComp.h"
#include "OSSLUtil.h"
#include <algorithm>
#include <openssl/ecdsa.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#ifdef WITH_FIPS
#include <openssl/fips.h>
#endif
#include <string.h>

// Constructor
OSSLECDSA::OSSLECDSA()
{
	pCurrentHash = NULL;
}

// Destructor
OSSLECDSA::~OSSLECDSA()
{
	if (pCurrentHash != NULL)
	{
		delete pCurrentHash;
	}
}

// Signing functions
bool OSSLECDSA::sign(PrivateKey* privateKey, const ByteString& dataToSign,
		     ByteString& signature, const AsymMech::Type mechanism,
		     const MechanismParam* /* mechanismParam */)
{

	HashAlgo::Type hash = HashAlgo::Unknown;

	if (mechanism != AsymMech::ECDSA)
	{
		switch (mechanism)
		{
			case AsymMech::ECDSA_SHA1:
				hash = HashAlgo::SHA1;
				break;
			case AsymMech::ECDSA_SHA224:
				hash = HashAlgo::SHA224;
				break;
			case AsymMech::ECDSA_SHA256:
				hash = HashAlgo::SHA256;
				break;
			case AsymMech::ECDSA_SHA384:
				hash = HashAlgo::SHA384;
				break;
			case AsymMech::ECDSA_SHA512:
				hash = HashAlgo::SHA512;
				break;
			case AsymMech::ECDSA_SHA3_224:
				hash = HashAlgo::SHA3_224;
				break;
			case AsymMech::ECDSA_SHA3_256:
				hash = HashAlgo::SHA3_256;
				break;
			case AsymMech::ECDSA_SHA3_384:
				hash = HashAlgo::SHA3_384;
				break;
			case AsymMech::ECDSA_SHA3_512:
				hash = HashAlgo::SHA3_512;
				break;
			default:
				ERROR_MSG("Invalid mechanism supplied (%i)", mechanism);
				return false;
		}
	}

	// Check if the private key is the right type
	if (!privateKey->isOfType(OSSLECPrivateKey::type))
	{
		ERROR_MSG("Invalid key type supplied");

		return false;
	}

	OSSLECPrivateKey* pk = (OSSLECPrivateKey*) privateKey;
	EC_KEY* eckey = pk->getOSSLKey();

	if (eckey == NULL)
	{
		ERROR_MSG("Could not get the OpenSSL private key");

		return false;
	}

	// Use the OpenSSL implementation and not any engine
#if OPENSSL_VERSION_NUMBER < 0x10100000L || defined(LIBRESSL_VERSION_NUMBER)

#ifdef WITH_FIPS
	if (FIPS_mode())
		ECDSA_set_method(eckey, FIPS_ecdsa_openssl());
	else
		ECDSA_set_method(eckey, ECDSA_OpenSSL());
#else
	ECDSA_set_method(eckey, ECDSA_OpenSSL());
#endif

#else
	EC_KEY_set_method(eckey, EC_KEY_OpenSSL());
#endif

	// Pre-hash the data if necessary
	ByteString prepDataToSign;
	if (hash == HashAlgo::Unknown) {
		prepDataToSign = dataToSign;
	} else {
		HashAlgorithm* digest = CryptoFactory::i()->getHashAlgorithm(hash);

		if (!digest->hashInit()
				|| !digest->hashUpdate(dataToSign)
				|| !digest->hashFinal(prepDataToSign))
		{
			delete digest;
			return false;
		}
		delete digest;
	}


	// Perform the signature operation
	size_t len = pk->getOrderLength();
	if (len == 0)
	{
		ERROR_MSG("Could not get the order length");
		return false;
	}
	signature.resize(2 * len);
	memset(&signature[0], 0, 2 * len);
	ECDSA_SIG *sig = ECDSA_do_sign(prepDataToSign.const_byte_str(), prepDataToSign.size(), eckey);
	if (sig == NULL)
	{
		ERROR_MSG("ECDSA sign failed (0x%08X)", ERR_get_error());
		return false;
	}
	// Store the 2 values with padding
	const BIGNUM* bn_r = NULL;
	const BIGNUM* bn_s = NULL;
	ECDSA_SIG_get0(sig, &bn_r, &bn_s);
	BN_bn2bin(bn_r, &signature[len - BN_num_bytes(bn_r)]);
	BN_bn2bin(bn_s, &signature[2 * len - BN_num_bytes(bn_s)]);
	ECDSA_SIG_free(sig);
	return true;
}

bool OSSLECDSA::signInit(PrivateKey* privateKey, const AsymMech::Type mechanism,
			 const MechanismParam* mechanismParam /* = NULL */)
{
	if (!AsymmetricAlgorithm::signInit(privateKey, mechanism, mechanismParam))
	{
		return false;
	}

	// Check if the private key is the right type
	if (!privateKey->isOfType(OSSLECPrivateKey::type))
	{
		ERROR_MSG("Invalid key type supplied");

		ByteString dummy;
		AsymmetricAlgorithm::signFinal(dummy);

		return false;
	}

	HashAlgo::Type hash = HashAlgo::Unknown;

	switch (mechanism)
	{
		case AsymMech::ECDSA_SHA1:
			hash = HashAlgo::SHA1;
			break;
		case AsymMech::ECDSA_SHA224:
			hash = HashAlgo::SHA224;
			break;
		case AsymMech::ECDSA_SHA256:
			hash = HashAlgo::SHA256;
			break;
		case AsymMech::ECDSA_SHA384:
			hash = HashAlgo::SHA384;
			break;
		case AsymMech::ECDSA_SHA512:
			hash = HashAlgo::SHA512;
			break;
		case AsymMech::ECDSA_SHA3_224:
			hash = HashAlgo::SHA3_224;
			break;
		case AsymMech::ECDSA_SHA3_256:
			hash = HashAlgo::SHA3_256;
			break;
		case AsymMech::ECDSA_SHA3_384:
			hash = HashAlgo::SHA3_384;
			break;
		case AsymMech::ECDSA_SHA3_512:
			hash = HashAlgo::SHA3_512;
			break;
		default:
			ERROR_MSG("Invalid mechanism supplied (%i)", mechanism);

			ByteString dummy;
			AsymmetricAlgorithm::signFinal(dummy);

			return false;
	}

	pCurrentHash = CryptoFactory::i()->getHashAlgorithm(hash);

	if (pCurrentHash == NULL || !pCurrentHash->hashInit())
	{
		if (pCurrentHash != NULL)
		{
			delete pCurrentHash;
			pCurrentHash = NULL;
		}

		ByteString dummy;
		AsymmetricAlgorithm::signFinal(dummy);

		return false;
	}

	return true;
}

bool OSSLECDSA::signUpdate(const ByteString& dataToSign)
{
	if (!AsymmetricAlgorithm::signUpdate(dataToSign))
	{
		return false;
	}

	if (!pCurrentHash->hashUpdate(dataToSign))
	{
		delete pCurrentHash;
		pCurrentHash = NULL;

		ByteString dummy;
		AsymmetricAlgorithm::signFinal(dummy);

		return false;
	}

	return true;
}

bool OSSLECDSA::signFinal(ByteString& signature)
{
	// Save necessary state before calling super class signFinal
	OSSLECPrivateKey* pk = (OSSLECPrivateKey*) currentPrivateKey;

	if (!AsymmetricAlgorithm::signFinal(signature))
	{
		return false;
	}

	ByteString hash;

	bool bResult = pCurrentHash->hashFinal(hash);

	delete pCurrentHash;
	pCurrentHash = NULL;

	if (!bResult)
	{
		return false;
	}

	// Get the OpenSSL key
	EC_KEY* eckey = pk->getOSSLKey();

	if (eckey == NULL)
	{
		ERROR_MSG("Could not get the OpenSSL private key");

		return false;
	}

	// Use the OpenSSL implementation and not any engine
#if OPENSSL_VERSION_NUMBER < 0x10100000L || defined(LIBRESSL_VERSION_NUMBER)

#ifdef WITH_FIPS
	if (FIPS_mode())
		ECDSA_set_method(eckey, FIPS_ecdsa_openssl());
	else
		ECDSA_set_method(eckey, ECDSA_OpenSSL());
#else
	ECDSA_set_method(eckey, ECDSA_OpenSSL());
#endif

#else
	EC_KEY_set_method(eckey, EC_KEY_OpenSSL());
#endif

	// Perform the signature operation
	size_t len = pk->getOrderLength();
	if (len == 0)
	{
		ERROR_MSG("Could not get the order length");
		return false;
	}

	signature.resize(2 * len);
	memset(&signature[0], 0, 2 * len);

	ECDSA_SIG* sig = ECDSA_do_sign(hash.const_byte_str(), hash.size(), eckey);
	if (sig == NULL)
	{
		ERROR_MSG("ECDSA sign failed (0x%08X)", ERR_get_error());
		return false;
	}

	// Store the 2 values with padding
	const BIGNUM* bn_r = NULL;
	const BIGNUM* bn_s = NULL;
	ECDSA_SIG_get0(sig, &bn_r, &bn_s);
	BN_bn2bin(bn_r, &signature[len - BN_num_bytes(bn_r)]);
	BN_bn2bin(bn_s, &signature[2 * len - BN_num_bytes(bn_s)]);
	ECDSA_SIG_free(sig);

	return true;
}

// Verification functions
bool OSSLECDSA::verify(PublicKey* publicKey, const ByteString& originalData,
		       const ByteString& signature, const AsymMech::Type mechanism,
		       const MechanismParam* /* mechanismParam */)
{

	HashAlgo::Type hash = HashAlgo::Unknown;

	if (mechanism != AsymMech::ECDSA)
    {
        switch (mechanism)
        {
            case AsymMech::ECDSA_SHA1:
                hash = HashAlgo::SHA1;
                break;
            case AsymMech::ECDSA_SHA224:
                hash = HashAlgo::SHA224;
                break;
            case AsymMech::ECDSA_SHA256:
                hash = HashAlgo::SHA256;
                break;
            case AsymMech::ECDSA_SHA384:
                hash = HashAlgo::SHA384;
                break;
            case AsymMech::ECDSA_SHA512:
                hash = HashAlgo::SHA512;
                break;
            case AsymMech::ECDSA_SHA3_224:
                hash = HashAlgo::SHA3_224;
                break;
            case AsymMech::ECDSA_SHA3_256:
                hash = HashAlgo::SHA3_256;
                break;
            case AsymMech::ECDSA_SHA3_384:
                hash = HashAlgo::SHA3_384;
                break;
            case AsymMech::ECDSA_SHA3_512:
                hash = HashAlgo::SHA3_512;
                break;
            default:
                ERROR_MSG("Invalid mechanism supplied (%i)", mechanism);
                return false;
        }
    }

	// Check if the private key is the right type
	if (!publicKey->isOfType(OSSLECPublicKey::type))
	{
		ERROR_MSG("Invalid key type supplied");

		return false;
	}

	OSSLECPublicKey* pk = (OSSLECPublicKey*) publicKey;
	EVP_PKEY* pkey = pk->getOSSLKey();

	if (pkey == NULL)
	{
		ERROR_MSG("Could not get the OpenSSL public key");

		return false;
	}

	// Perform the verify operation
	size_t len = pk->getOrderLength();
	if (len == 0)
	{
		ERROR_MSG("Could not get the order length");
		return false;
	}
	if (signature.size() != 2 * len)
	{
		ERROR_MSG("Invalid buffer length");
		return false;
	}
	ECDSA_SIG* sig = ECDSA_SIG_new();
	if (sig == NULL)
	{
		ERROR_MSG("Could not create an ECDSA_SIG object");
		return false;
	}
	const unsigned char *s = signature.const_byte_str();
	BIGNUM* bn_r = BN_bin2bn(s, len, NULL);
	BIGNUM* bn_s = BN_bin2bn(s + len, len, NULL);
	if (bn_r == NULL || bn_s == NULL ||
	    !ECDSA_SIG_set0(sig, bn_r, bn_s))
	{
		ERROR_MSG("Could not add data to the ECDSA_SIG object");
		BN_free(bn_r);
		BN_free(bn_s);
		ECDSA_SIG_free(sig);
		return false;
	}

	// Pre-hash the data if necessary
    ByteString prepDataToSign;
    if (hash == HashAlgo::Unknown) {
        prepDataToSign = originalData;
    } else {
        HashAlgorithm* digest = CryptoFactory::i()->getHashAlgorithm(hash);

        if (!digest->hashInit()
                || !digest->hashUpdate(originalData)
                || !digest->hashFinal(prepDataToSign))
        {
            delete digest;
			ECDSA_SIG_free(sig);
            return false;
        }
        delete digest;
    }

	int derLen = i2d_ECDSA_SIG(sig, NULL);
	ByteString derSig;
	derSig.resize(derLen > 0 ? derLen : 0);
	unsigned char* derPtr = derLen > 0 ? &derSig[0] : NULL;
	EVP_PKEY_CTX* verifyCtx = EVP_PKEY_CTX_new(pkey, NULL);
	int ret = -1;
	if (derLen > 0 && i2d_ECDSA_SIG(sig, &derPtr) == derLen &&
	    verifyCtx != NULL && EVP_PKEY_verify_init(verifyCtx) > 0)
	{
		ret = EVP_PKEY_verify(verifyCtx, derSig.const_byte_str(), derSig.size(),
				      prepDataToSign.const_byte_str(), prepDataToSign.size());
	}
	EVP_PKEY_CTX_free(verifyCtx);
	if (ret != 1)
	{
		if (ret < 0)
			ERROR_MSG("ECDSA verify failed (0x%08X)", ERR_get_error());

		ECDSA_SIG_free(sig);
		return false;
	}

	ECDSA_SIG_free(sig);
	return true;
}

bool OSSLECDSA::verifyInit(PublicKey* publicKey, const AsymMech::Type mechanism,
			   const MechanismParam* mechanismParam /* = NULL */)
{
	if (!AsymmetricAlgorithm::verifyInit(publicKey, mechanism, mechanismParam))
	{
		return false;
	}

	// Check if the public key is the right type
	if (!publicKey->isOfType(OSSLECPublicKey::type))
	{
		ERROR_MSG("Invalid key type supplied");

		ByteString dummy;
		AsymmetricAlgorithm::verifyFinal(dummy);

		return false;
	}

	HashAlgo::Type hash = HashAlgo::Unknown;

	switch (mechanism)
	{
		case AsymMech::ECDSA_SHA1:
			hash = HashAlgo::SHA1;
			break;
		case AsymMech::ECDSA_SHA224:
			hash = HashAlgo::SHA224;
			break;
		case AsymMech::ECDSA_SHA256:
			hash = HashAlgo::SHA256;
			break;
		case AsymMech::ECDSA_SHA384:
			hash = HashAlgo::SHA384;
			break;
		case AsymMech::ECDSA_SHA512:
			hash = HashAlgo::SHA512;
			break;
		case AsymMech::ECDSA_SHA3_224:
			hash = HashAlgo::SHA3_224;
			break;
		case AsymMech::ECDSA_SHA3_256:
			hash = HashAlgo::SHA3_256;
			break;
		case AsymMech::ECDSA_SHA3_384:
			hash = HashAlgo::SHA3_384;
			break;
		case AsymMech::ECDSA_SHA3_512:
			hash = HashAlgo::SHA3_512;
			break;
		default:
			ERROR_MSG("Invalid mechanism supplied (%i)", mechanism);

			ByteString dummy;
			AsymmetricAlgorithm::verifyFinal(dummy);

			return false;
	}

	pCurrentHash = CryptoFactory::i()->getHashAlgorithm(hash);

	if (pCurrentHash == NULL || !pCurrentHash->hashInit())
	{
		if (pCurrentHash != NULL)
		{
			delete pCurrentHash;
			pCurrentHash = NULL;
		}

		ByteString dummy;
		AsymmetricAlgorithm::verifyFinal(dummy);

		return false;
	}

	return true;
}

bool OSSLECDSA::verifyUpdate(const ByteString& originalData)
{
	if (!AsymmetricAlgorithm::verifyUpdate(originalData))
	{
		return false;
	}

	if (!pCurrentHash->hashUpdate(originalData))
	{
		delete pCurrentHash;
		pCurrentHash = NULL;

		ByteString dummy;
		AsymmetricAlgorithm::verifyFinal(dummy);

		return false;
	}

	return true;
}

bool OSSLECDSA::verifyFinal(const ByteString& signature)
{
	// Save necessary state before calling super class verifyFinal
	OSSLECPublicKey* pk = (OSSLECPublicKey*) currentPublicKey;

	if (!AsymmetricAlgorithm::verifyFinal(signature))
	{
		return false;
	}

	ByteString hash;

	bool bResult = pCurrentHash->hashFinal(hash);

	delete pCurrentHash;
	pCurrentHash = NULL;

	if (!bResult)
	{
		return false;
	}

	// Get the OpenSSL key
	EVP_PKEY* pkey = pk->getOSSLKey();

	if (pkey == NULL)
	{
		ERROR_MSG("Could not get the OpenSSL public key");

		return false;
	}

	// Perform the verify operation
	size_t len = pk->getOrderLength();
	if (len == 0)
	{
		ERROR_MSG("Could not get the order length");
		return false;
	}
	if (signature.size() != 2 * len)
	{
		ERROR_MSG("Invalid buffer length");
		return false;
	}

	ECDSA_SIG* sig = ECDSA_SIG_new();
	if (sig == NULL)
	{
		ERROR_MSG("Could not create an ECDSA_SIG object");
		return false;
	}

	const unsigned char *s = signature.const_byte_str();
	BIGNUM* bn_r = BN_bin2bn(s, len, NULL);
	BIGNUM* bn_s = BN_bin2bn(s + len, len, NULL);
	if (bn_r == NULL || bn_s == NULL ||
	    !ECDSA_SIG_set0(sig, bn_r, bn_s))
	{
		ERROR_MSG("Could not add data to the ECDSA_SIG object");
		BN_free(bn_r);
		BN_free(bn_s);
		ECDSA_SIG_free(sig);
		return false;
	}

	int derLen = i2d_ECDSA_SIG(sig, NULL);
	ByteString derSig;
	derSig.resize(derLen > 0 ? derLen : 0);
	unsigned char* derPtr = derLen > 0 ? &derSig[0] : NULL;
	EVP_PKEY_CTX* verifyCtx = EVP_PKEY_CTX_new(pkey, NULL);
	int ret = -1;
	if (derLen > 0 && i2d_ECDSA_SIG(sig, &derPtr) == derLen &&
	    verifyCtx != NULL && EVP_PKEY_verify_init(verifyCtx) > 0)
	{
		ret = EVP_PKEY_verify(verifyCtx, derSig.const_byte_str(), derSig.size(),
				      hash.const_byte_str(), hash.size());
	}
	EVP_PKEY_CTX_free(verifyCtx);
	if (ret != 1)
	{
		if (ret < 0)
			ERROR_MSG("ECDSA verify failed (0x%08X)", ERR_get_error());

		ECDSA_SIG_free(sig);
		return false;
	}

	ECDSA_SIG_free(sig);
	return true;
}

// Encryption functions
bool OSSLECDSA::encrypt(PublicKey* /*publicKey*/, const ByteString& /*data*/,
			ByteString& /*encryptedData*/, const AsymMech::Type /*padding*/, const MechanismParam* /*mechanismParam*/ )
{
	ERROR_MSG("ECDSA does not support encryption");

	return false;
}

// Decryption functions
bool OSSLECDSA::decrypt(PrivateKey* /*privateKey*/, const ByteString& /*encryptedData*/,
			ByteString& /*data*/, const AsymMech::Type /*padding*/, const MechanismParam* /*mechanismParam*/)  
{
	ERROR_MSG("ECDSA does not support decryption");

	return false;
}

// Key factory
bool OSSLECDSA::generateKeyPair(AsymmetricKeyPair** ppKeyPair, AsymmetricParameters* parameters, RNG* /*rng = NULL */)
{
	// Check parameters
	if ((ppKeyPair == NULL) ||
	    (parameters == NULL))
	{
		return false;
	}

	if (!parameters->areOfType(ECParameters::type))
	{
		ERROR_MSG("Invalid parameters supplied for ECDSA key generation");

		return false;
	}

	ECParameters* params = (ECParameters*) parameters;

	// Generate the key-pair
	EC_KEY* eckey = EC_KEY_new();
	if (eckey == NULL)
	{
		ERROR_MSG("Failed to instantiate OpenSSL ECDSA object");

		return false;
	}

	EC_GROUP* grp = OSSL::byteString2grp(params->getEC());
	EC_KEY_set_group(eckey, grp);
	EC_GROUP_free(grp);

	if (!EC_KEY_generate_key(eckey))
	{
		ERROR_MSG("ECDSA key generation failed (0x%08X)", ERR_get_error());

		EC_KEY_free(eckey);

		return false;
	}

	// Create an asymmetric key-pair object to return
	OSSLECKeyPair* kp = new OSSLECKeyPair();

	EVP_PKEY* pkey = EVP_PKEY_new();
	if (pkey == NULL || !EVP_PKEY_assign_EC_KEY(pkey, EC_KEY_dup(eckey)))
	{
		ERROR_MSG("Failed to wrap ECDSA public key");
		EVP_PKEY_free(pkey);
		EC_KEY_free(eckey);
		delete kp;
		return false;
	}
	((OSSLECPublicKey*) kp->getPublicKey())->setFromOSSL(pkey);
	EVP_PKEY_free(pkey);
	((OSSLECPrivateKey*) kp->getPrivateKey())->setFromOSSL(eckey);

	*ppKeyPair = kp;

	// Release the key
	EC_KEY_free(eckey);

	return true;
}

unsigned long OSSLECDSA::getMinKeySize()
{
	// Smallest EC group is secp112r1
	return 112;
}

unsigned long OSSLECDSA::getMaxKeySize()
{
	// Biggest EC group is secp521r1
	return 521;
}

bool OSSLECDSA::reconstructKeyPair(AsymmetricKeyPair** ppKeyPair, ByteString& serialisedData)
{
	// Check input
	if ((ppKeyPair == NULL) ||
	    (serialisedData.size() == 0))
	{
		return false;
	}

	ByteString dPub = ByteString::chainDeserialise(serialisedData);
	ByteString dPriv = ByteString::chainDeserialise(serialisedData);

	OSSLECKeyPair* kp = new OSSLECKeyPair();

	bool rv = true;

	if (!((ECPublicKey*) kp->getPublicKey())->deserialise(dPub))
	{
		rv = false;
	}

	if (!((ECPrivateKey*) kp->getPrivateKey())->deserialise(dPriv))
	{
		rv = false;
	}

	if (!rv)
	{
		delete kp;

		return false;
	}

	*ppKeyPair = kp;

	return true;
}

bool OSSLECDSA::reconstructPublicKey(PublicKey** ppPublicKey, ByteString& serialisedData)
{
	// Check input
	if ((ppPublicKey == NULL) ||
	    (serialisedData.size() == 0))
	{
		return false;
	}

	OSSLECPublicKey* pub = new OSSLECPublicKey();

	if (!pub->deserialise(serialisedData))
	{
		delete pub;

		return false;
	}

	*ppPublicKey = pub;

	return true;
}

bool OSSLECDSA::reconstructPrivateKey(PrivateKey** ppPrivateKey, ByteString& serialisedData)
{
	// Check input
	if ((ppPrivateKey == NULL) ||
	    (serialisedData.size() == 0))
	{
		return false;
	}

	OSSLECPrivateKey* priv = new OSSLECPrivateKey();

	if (!priv->deserialise(serialisedData))
	{
		delete priv;

		return false;
	}

	*ppPrivateKey = priv;

	return true;
}

PublicKey* OSSLECDSA::newPublicKey()
{
	return (PublicKey*) new OSSLECPublicKey();
}

PrivateKey* OSSLECDSA::newPrivateKey()
{
	return (PrivateKey*) new OSSLECPrivateKey();
}

AsymmetricParameters* OSSLECDSA::newParameters()
{
	return (AsymmetricParameters*) new ECParameters();
}

bool OSSLECDSA::reconstructParameters(AsymmetricParameters** ppParams, ByteString& serialisedData)
{
	// Check input parameters
	if ((ppParams == NULL) || (serialisedData.size() == 0))
	{
		return false;
	}

	ECParameters* params = new ECParameters();

	if (!params->deserialise(serialisedData))
	{
		delete params;

		return false;
	}

	*ppParams = params;

	return true;
}
#endif
