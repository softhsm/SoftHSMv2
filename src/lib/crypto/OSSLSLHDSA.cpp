/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLSLHDSA.cpp

 OpenSSL SLH-DSA asymmetric algorithm implementation
 *****************************************************************************/

#include "config.h"
#ifdef WITH_SLH_DSA
#include "log.h"
#include "OSSLSLHDSA.h"
#include "CryptoFactory.h"
#include "SLHDSAParameters.h"
#include "SLHDSAMechanismParam.h"
#include "OSSLSLHDSAKeyPair.h"
#include "OSSLComp.h"
#include "OSSLUtil.h"
#include <algorithm>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/evperr.h>
#include <string.h>

// With the OpenSSL "message-encoding" parameter set to 0, OpenSSL signs the message as
// given instead of applying the pure SLH-DSA encoding, which is documented as a way to
// implement HashSLH-DSA, with the caller building the encoded message.
static const int MESSAGE_ENCODING_RAW = 0;

static const unsigned char SLH_DSA_PRE_HASH_DOMAIN_SEPARATOR = 0x01;

// Build the HashSLH-DSA message encoding:
//     M' = 01 || ctx.len || ctx || ph.oid || digest
// where 01 is the pre-hash domain separator, ctx is the (default empty) context string,
// ph.oid is the DER-encoded OID of the pre-hash function, and digest is the pre-hashed
// message.
static bool encodeHashSlhDsaMessage(const SLHDSAMechanismParam *param, const ByteString &digest, ByteString &encoded)
{
	const ByteString& context = param->additionalContext;
	if (context.size() > 255)
	{
		ERROR_MSG("Invalid parameters, context length > 255");
		return false;
	}
	if (param->hashDigestLen == 0)
	{
		ERROR_MSG("Invalid parameters, the pre-hash digest length is 0");
		return false;
	}
	if (digest.size() != param->hashDigestLen)
	{
		ERROR_MSG("Invalid parameters, digest length %zu does not match the pre-hash function (%zu)", digest.size(), param->hashDigestLen);
		return false;
	}

	encoded.resize(0);
	encoded += SLH_DSA_PRE_HASH_DOMAIN_SEPARATOR;
	encoded += (unsigned char) context.size();
	encoded += context;
	encoded += param->hashOid;
	encoded += digest;

	return true;
}


// Signing functions
/** Sign a complete message with the requested context and hedge policy; reject incompatible keys or parameters. */
bool OSSLSLHDSA::sign(PrivateKey *privateKey, const ByteString &dataToSign,
                      ByteString &signature, const AsymMech::Type mechanism,
                      const MechanismParam* mechanismParam)
{
	if (mechanism != AsymMech::SLHDSA)
	{
		ERROR_MSG("Invalid mechanism supplied (%i)", mechanism);
		return false;
	}

	if (privateKey == NULL)
	{
		ERROR_MSG("No private key supplied");
		return false;
	}

	// Check if the private key is the right type
	if (!privateKey->isOfType(OSSLSLHDSAPrivateKey::type))
	{
		ERROR_MSG("Invalid key type supplied");

		return false;
	}

	OSSLSLHDSAPrivateKey *pk = (OSSLSLHDSAPrivateKey *)privateKey;

	EVP_PKEY *pkey = pk->getOSSLKey();

	if (pkey == NULL)
	{
		ERROR_MSG("Could not get the OpenSSL private key");

		return false;
	}

	if (mechanismParam != NULL && !mechanismParam->isOfType(SLHDSAMechanismParam::type))
	{
		ERROR_MSG("Invalid mechanism parameter type supplied");

		return false;
	}

	// Perform the signature operation
	size_t len = 0;

	OSSL_PARAM params[5], *p = params;

	int local_deterministic = 1;
	int local_random = 0;
	int local_encode_raw = MESSAGE_ENCODING_RAW;
	const SLHDSAMechanismParam* slhdsaSignatureParam = dynamic_cast<const SLHDSAMechanismParam*>(mechanismParam);
	ByteString context;
	ByteString encodedMessage;
	// Default (Pure SLH-DSA operation) just passes the message directly.
	const ByteString* message = &dataToSign;
	if (slhdsaSignatureParam != NULL)
	{
		// If using Pure SLH-DSA, OpenSSL handles the message encoding, so we pass it the
		// context string. If using HashSLH-DSA, the message encoding is instead built here
		// to prepend the pre-hash OID along with the domain separator and context string.
		if (slhdsaSignatureParam->hashOid.size() > 0)
		{
			if (!encodeHashSlhDsaMessage(slhdsaSignatureParam, dataToSign, encodedMessage))
			{
				return false;
			}
			message = &encodedMessage;
			*p++ = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, &local_encode_raw);
		}
		else if (slhdsaSignatureParam->additionalContext.size() > 0)
		{
			context = slhdsaSignatureParam->additionalContext;
			size_t contextSize = context.size();
			if (contextSize > 255)
			{
				ERROR_MSG("Invalid parameters, context length > 255");
				return false;
			}
			*p++ = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context.byte_str(), contextSize);
		}

		Hedge::Type type = slhdsaSignatureParam->hedgeType;
		switch (type)
		{
		case Hedge::Type::DETERMINISTIC_REQUIRED:
			*p++ = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &local_deterministic);
			break;
		case Hedge::Type::HEDGE_REQUIRED:
		default:
			*p++ = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &local_random);
			break;
		}
		*p = OSSL_PARAM_construct_end();
	}

	EVP_PKEY_CTX *sctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
	if (sctx == NULL)
	{
		ERROR_MSG("SLH-DSA sign sctx alloc failed");
		return false;
	}

	unsigned long parameterSet = pk->getParameterSet();
	const char* name = OSSL::slhdsaParameterSet2Name(parameterSet);
	if (name == NULL)
	{
		ERROR_MSG("Unknown SLH-DSA parameter set (%lu)", parameterSet);
		EVP_PKEY_CTX_free(sctx);
		return false;
	}

	EVP_SIGNATURE *sig_alg = EVP_SIGNATURE_fetch(NULL, name, NULL);
	if (sig_alg == NULL)
	{
		ERROR_MSG("SLH-DSA EVP_SIGNATURE_fetch failed (0x%08lX)", ERR_get_error());
		EVP_PKEY_CTX_free(sctx);
		return false;
	}
	int initRv;
	if (slhdsaSignatureParam != NULL)
	{
		initRv = EVP_PKEY_sign_message_init(sctx, sig_alg, params);
	}
	else
	{
		initRv = EVP_PKEY_sign_message_init(sctx, sig_alg, NULL);
	}
	if (initRv <= 0)
	{
		ERROR_MSG("SLH-DSA sign_message_init failed (0x%08lX)", ERR_get_error());
		EVP_SIGNATURE_free(sig_alg);
		EVP_PKEY_CTX_free(sctx);
		return false;
	}
	/* Calculate the required size for the signature by passing a NULL buffer. */
	if (EVP_PKEY_sign(sctx, NULL, &len, message->const_byte_str(), message->size()) <= 0)
	{
		ERROR_MSG("SLH-DSA sign size query failed (0x%08lX)", ERR_get_error());
		EVP_SIGNATURE_free(sig_alg);
		EVP_PKEY_CTX_free(sctx);
		return false;
	}
	signature.resize(len);
	ERR_clear_error();
	int signRv = EVP_PKEY_sign(sctx, &signature[0], &len, message->const_byte_str(), message->size());
	unsigned long error = 0;
	bool rngFailure = false;
	bool hedgePreferred = slhdsaSignatureParam == NULL ||
		slhdsaSignatureParam->hedgeType == Hedge::HEDGE_PREFERRED;
	if (signRv <= 0 && hedgePreferred)
	{
		// EVP adds a generic signature error after the underlying RNG error.
		unsigned long cause;
		while ((cause = ERR_get_error()) != 0)
		{
			if (error == 0) error = cause;
			rngFailure |= ERR_GET_LIB(cause) == ERR_LIB_RAND ||
				(ERR_GET_LIB(cause) == ERR_LIB_EVP && ERR_GET_REASON(cause) == EVP_R_GENERATE_ERROR);
		}
	}
	if (signRv <= 0 && hedgePreferred && rngFailure)
	{
		// Retry only RNG failures; required hedging must never fall back.
		WARNING_MSG("SLH-DSA hedged signing failed in the RNG (0x%08lX), falling back to deterministic signing", error);
		ERR_clear_error();
		local_random = 1;
		OSSL_PARAM deterministicParams[] = {
			OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &local_deterministic),
			OSSL_PARAM_construct_end()
		};
		if (EVP_PKEY_sign_message_init(sctx, sig_alg,
		        slhdsaSignatureParam ? params : deterministicParams) > 0)
		{
			len = signature.size();
			signRv = EVP_PKEY_sign(sctx, &signature[0], &len, message->const_byte_str(), message->size());
		}
	}
	if (signRv <= 0)
	{
		unsigned long signError = ERR_get_error();
		ERROR_MSG("SLH-DSA sign failed (0x%08lX)", signError ? signError : error);
		EVP_SIGNATURE_free(sig_alg);
		EVP_PKEY_CTX_free(sctx);
		return false;
	}
	signature.resize(len);

	EVP_SIGNATURE_free(sig_alg);
	EVP_PKEY_CTX_free(sctx);

	return true;
}

/** Initialize multipart signing and retain a private copy of the validated mechanism parameters. */
bool OSSLSLHDSA::signInit(PrivateKey* privateKey, const AsymMech::Type mechanism,
                          const MechanismParam* mechanismParam)
{
	message.resize(0);
	mechanismParameters.reset();

	if (!AsymmetricAlgorithm::signInit(privateKey, mechanism, mechanismParam))
	{
		return false;
	}

	// Check if the private key is the right type
	if (!privateKey->isOfType(OSSLSLHDSAPrivateKey::type))
	{
		ERROR_MSG("Invalid key type supplied");

		ByteString dummy;
		AsymmetricAlgorithm::signFinal(dummy);

		return false;
	}

	if (mechanismParam != NULL && !mechanismParam->isOfType(SLHDSAMechanismParam::type))
	{
		ERROR_MSG("Invalid mechanism parameter type supplied");

		ByteString dummy;
		AsymmetricAlgorithm::signFinal(dummy);

		return false;
	}

	if (mechanismParam != NULL) {
		mechanismParameters.reset(mechanismParam->clone());
	}

	return true;
}

/** Append a message chunk only while multipart signing is active. */
bool OSSLSLHDSA::signUpdate(const ByteString &dataToSign)
{
	if (!AsymmetricAlgorithm::signUpdate(dataToSign))
	{
		return false;
	}

	message += dataToSign;

	return true;
}

/** Sign the accumulated message and release multipart state and owned parameters. */
bool OSSLSLHDSA::signFinal(ByteString &signature)
{
	bool rv = OSSLSLHDSA::sign(currentPrivateKey, message, signature, currentMechanism, mechanismParameters.get());

	mechanismParameters.reset();

	message.resize(0);

	if (!AsymmetricAlgorithm::signFinal(signature))
	{
		return false;
	}

	return rv;
}

// Verification functions
/** Verify a complete SLH-DSA signature using the supplied context and public key. */
bool OSSLSLHDSA::verify(PublicKey *publicKey, const ByteString &originalData,
                        const ByteString &signature, const AsymMech::Type mechanism,
                        const MechanismParam* mechanismParam)
{
	if (mechanism != AsymMech::SLHDSA)
	{
		ERROR_MSG("Invalid mechanism supplied (%i)", mechanism);
		return false;
	}

	if (publicKey == NULL)
	{
		ERROR_MSG("No public key supplied");
		return false;
	}

	// Check if the public key is the right type
	if (!publicKey->isOfType(OSSLSLHDSAPublicKey::type))
	{
		ERROR_MSG("Invalid key type supplied");

		return false;
	}

	OSSLSLHDSAPublicKey *pk = (OSSLSLHDSAPublicKey *)publicKey;
	EVP_PKEY *pkey = pk->getOSSLKey();

	if (pkey == NULL)
	{
		ERROR_MSG("Could not get the OpenSSL public key");

		return false;
	}

	// Perform the verify operation
	size_t len = pk->getOutputLength();
	if (len == 0)
	{
		ERROR_MSG("Could not get the signature length");
		return false;
	}
	if (signature.size() != len)
	{
		ERROR_MSG("Invalid buffer length");
		return false;
	}

	if (mechanismParam != NULL && !mechanismParam->isOfType(SLHDSAMechanismParam::type))
	{
		ERROR_MSG("Invalid mechanism parameter type supplied");

		return false;
	}

	OSSL_PARAM params[3], *p = params;

	int local_encode_raw = MESSAGE_ENCODING_RAW;
	const SLHDSAMechanismParam* slhdsaSignatureParam = dynamic_cast<const SLHDSAMechanismParam*>(mechanismParam);
	ByteString context;
	ByteString encodedMessage;
	// Default (Pure SLH-DSA operation) just passes the message directly.
	const ByteString* message = &originalData;
	if (slhdsaSignatureParam != NULL)
	{
		// If using Pure SLH-DSA, OpenSSL handles the message encoding, so we pass it the
		// context string. If using HashSLH-DSA, the message encoding is instead built here
		// to prepend the pre-hash OID along with the domain separator and context string.
		if (slhdsaSignatureParam->hashOid.size() > 0)
		{
			if (!encodeHashSlhDsaMessage(slhdsaSignatureParam, originalData, encodedMessage))
			{
				return false;
			}
			message = &encodedMessage;
			*p++ = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, &local_encode_raw);
		}
		else if (slhdsaSignatureParam->additionalContext.size() > 0)
		{
			context = slhdsaSignatureParam->additionalContext;
			size_t contextSize = context.size();
			if (contextSize > 255)
			{
				ERROR_MSG("Invalid parameters, context length > 255");
				return false;
			}
			*p++ = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context.byte_str(), contextSize);
		}
		*p = OSSL_PARAM_construct_end();
	}

	EVP_PKEY_CTX *vctx = NULL;
	EVP_SIGNATURE *sig_alg = NULL;

	vctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
	if (vctx == NULL)
	{
		ERROR_MSG("SLH-DSA EVP_PKEY_CTX_new_from_pkey failed (0x%08lX)", ERR_get_error());
		return false;
	}

	unsigned long parameterSet = pk->getParameterSet();
	const char* name = OSSL::slhdsaParameterSet2Name(parameterSet);

	if (name == NULL)
	{
		ERROR_MSG("Unknown SLH-DSA parameter set (%lu)", parameterSet);
		EVP_PKEY_CTX_free(vctx);
		return false;
	}

	sig_alg = EVP_SIGNATURE_fetch(NULL, name, NULL);
	if (sig_alg == NULL)
	{
		ERROR_MSG("SLH-DSA EVP_SIGNATURE_fetch failed (0x%08lX)", ERR_get_error());
		EVP_PKEY_CTX_free(vctx);
		return false;
	}

	int initRv;
	if (slhdsaSignatureParam != NULL)
	{
		initRv = EVP_PKEY_verify_message_init(vctx, sig_alg, params);
	}
	else
	{
		initRv = EVP_PKEY_verify_message_init(vctx, sig_alg, NULL);
	}

	if (initRv <= 0)
	{
		ERROR_MSG("SLH-DSA verify init failed (0x%08lX)", ERR_get_error());
		EVP_PKEY_CTX_free(vctx);
		EVP_SIGNATURE_free(sig_alg);
		return false;
	}
	int verifyRV = EVP_PKEY_verify(vctx, signature.const_byte_str(), signature.size(),
	                               message->const_byte_str(), message->size());
	EVP_PKEY_CTX_free(vctx);
	EVP_SIGNATURE_free(sig_alg);
	if (verifyRV != 1)
	{
		if (verifyRV != 0)
		{
			ERROR_MSG("SLH-DSA verify error (0x%08lX)", ERR_get_error());
		}
		return false;
	}
	return true;
}

/** Initialize multipart verification and retain a private copy of the validated mechanism parameters. */
bool OSSLSLHDSA::verifyInit(PublicKey* publicKey, const AsymMech::Type mechanism,
                            const MechanismParam* mechanismParam)
{
	message.resize(0);
	mechanismParameters.reset();

	if (!AsymmetricAlgorithm::verifyInit(publicKey, mechanism, mechanismParam))
	{
		return false;
	}

	// Check if the public key is the right type
	if (!publicKey->isOfType(OSSLSLHDSAPublicKey::type))
	{
		ERROR_MSG("Invalid key type supplied");

		ByteString dummy;
		AsymmetricAlgorithm::verifyFinal(dummy);

		return false;
	}

	if (mechanismParam != NULL && !mechanismParam->isOfType(SLHDSAMechanismParam::type))
	{
		ERROR_MSG("Invalid mechanism parameter type supplied");

		ByteString dummy;
		AsymmetricAlgorithm::verifyFinal(dummy);

		return false;
	}

	if (mechanismParam != NULL) {
		mechanismParameters.reset(mechanismParam->clone());
	}

	return true;
}

/** Append a message chunk only while multipart verification is active. */
bool OSSLSLHDSA::verifyUpdate(const ByteString &originalData)
{
	if (!AsymmetricAlgorithm::verifyUpdate(originalData))
	{
		return false;
	}

	message += originalData;

	return true;
}

/** Verify the accumulated message and release multipart state and owned parameters. */
bool OSSLSLHDSA::verifyFinal(const ByteString &signature)
{
	bool rv = OSSLSLHDSA::verify(currentPublicKey, message, signature, currentMechanism, mechanismParameters.get());

	mechanismParameters.reset();

	message.resize(0);

	if (!AsymmetricAlgorithm::verifyFinal(signature))
	{
		return false;
	}

	return rv;
}

// Encryption functions
/** \brief encrypt */
bool OSSLSLHDSA::encrypt(PublicKey * /*publicKey*/, const ByteString & /*data*/,
                         ByteString & /*encryptedData*/, const AsymMech::Type /*padding*/,
                         const MechanismParam* /*mechanismParam*/)
{
	ERROR_MSG("SLH-DSA does not support encryption");

	return false;
}

// Decryption functions
/** \brief decrypt */
bool OSSLSLHDSA::decrypt(PrivateKey * /*privateKey*/, const ByteString & /*encryptedData*/,
                         ByteString & /*data*/, const AsymMech::Type /*padding*/,
                         const MechanismParam* /*mechanismParam*/)
{
	ERROR_MSG("SLH-DSA does not support decryption");

	return false;
}

/** \brief getMinKeySize */
unsigned long OSSLSLHDSA::getMinKeySize()
{
	return SLHDSAParameters::SLH_DSA_SHA2_128S_PUB_LENGTH;
}

/** \brief getMaxKeySize */
unsigned long OSSLSLHDSA::getMaxKeySize()
{
	return SLHDSAParameters::SLH_DSA_SHA2_256F_PUB_LENGTH;
}

/** \brief checkEncryptedDataSize */
bool OSSLSLHDSA::checkEncryptedDataSize(PrivateKey * /* privateKey*/, const ByteString & /*encryptedData*/, int * /* errorCode*/)
{
	ERROR_MSG("SLH-DSA does not support encryption");

	return false;
}

// Key factory
/** Generate an OpenSSL SLH-DSA pair for the requested parameter set and transfer ownership on success. */
bool OSSLSLHDSA::generateKeyPair(AsymmetricKeyPair **ppKeyPair, AsymmetricParameters *parameters, RNG * /*rng = NULL */)
{
	// Check parameters
	if ((ppKeyPair == NULL) ||
	        (parameters == NULL))
	{
		return false;
	}

	if (!parameters->areOfType(SLHDSAParameters::type))
	{
		ERROR_MSG("Invalid parameters supplied for SLH-DSA key generation");

		return false;
	}

	SLHDSAParameters *params = (SLHDSAParameters *)parameters;
	unsigned long parameterSet = params->getParameterSet();
	const char* name = OSSL::slhdsaParameterSet2Name(parameterSet);

	if (name == NULL)
	{
		ERROR_MSG("Unknown SLH-DSA parameter set (%lu)", parameterSet);
		return false;
	}

	EVP_PKEY_CTX *ctx = NULL;
	EVP_PKEY *pkey = NULL;
	ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
	if (ctx == NULL)
	{
		ERROR_MSG("SLH-DSA keygen context failed (0x%08lX)", ERR_get_error());
		return false;
	}
	int initRV = EVP_PKEY_keygen_init(ctx);
	if (initRV <= 0)
	{
		ERROR_MSG("SLH-DSA keygen init failed (0x%08lX)", ERR_get_error());
		EVP_PKEY_CTX_free(ctx);
		return false;
	}

	int keygenRV = EVP_PKEY_generate(ctx, &pkey);
	if (keygenRV <= 0)
	{
		ERROR_MSG("SLH-DSA keygen failed (0x%08lX)", ERR_get_error());
		EVP_PKEY_CTX_free(ctx);
		return false;
	}
	// Create an asymmetric key-pair object to return
	OSSLSLHDSAKeyPair *kp = new OSSLSLHDSAKeyPair();

	if (!((OSSLSLHDSAPrivateKey*)kp->getPrivateKey())->setFromOSSL(pkey) ||
	    !((OSSLSLHDSAPublicKey*) kp->getPublicKey())->setFromOSSL(pkey))
	{
		delete kp;
		EVP_PKEY_free(pkey);
		EVP_PKEY_CTX_free(ctx);
		return false;
	}

	*ppKeyPair = kp;

	// Release the context
	EVP_PKEY_CTX_free(ctx);
	// Release the key
	EVP_PKEY_free(pkey);

	return true;
}

/** Deserialize both keys, deleting the partial pair if either key is invalid. */
bool OSSLSLHDSA::reconstructKeyPair(AsymmetricKeyPair **ppKeyPair, ByteString &serialisedData)
{
	// Check input
	if ((ppKeyPair == NULL) ||
	        (serialisedData.size() == 0))
	{
		return false;
	}

	ByteString dPub = ByteString::chainDeserialise(serialisedData);
	ByteString dPriv = ByteString::chainDeserialise(serialisedData);

	OSSLSLHDSAKeyPair *kp = new OSSLSLHDSAKeyPair();

	bool rv = true;

	if (!((SLHDSAPublicKey *)kp->getPublicKey())->deserialise(dPub))
	{
		rv = false;
	}

	if (!((SLHDSAPrivateKey *)kp->getPrivateKey())->deserialise(dPriv))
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

/** Deserialize a public key and transfer ownership only after validation succeeds. */
bool OSSLSLHDSA::reconstructPublicKey(PublicKey **ppPublicKey, ByteString &serialisedData)
{
	// Check input
	if ((ppPublicKey == NULL) ||
	        (serialisedData.size() == 0))
	{
		return false;
	}

	OSSLSLHDSAPublicKey *pub = new OSSLSLHDSAPublicKey();

	if (!pub->deserialise(serialisedData))
	{
		delete pub;

		return false;
	}

	*ppPublicKey = pub;

	return true;
}

/** Deserialize a private key and transfer ownership only after validation succeeds. */
bool OSSLSLHDSA::reconstructPrivateKey(PrivateKey **ppPrivateKey, ByteString &serialisedData)
{
	// Check input
	if ((ppPrivateKey == NULL) ||
	        (serialisedData.size() == 0))
	{
		return false;
	}

	OSSLSLHDSAPrivateKey *priv = new OSSLSLHDSAPrivateKey();

	if (!priv->deserialise(serialisedData))
	{
		delete priv;

		return false;
	}

	*ppPrivateKey = priv;

	return true;
}

/** \brief newPublicKey */
PublicKey *OSSLSLHDSA::newPublicKey()
{
	return (PublicKey *)new OSSLSLHDSAPublicKey();
}

/** \brief newPrivateKey */
PrivateKey *OSSLSLHDSA::newPrivateKey()
{
	return (PrivateKey *)new OSSLSLHDSAPrivateKey();
}

/** \brief newParameters */
AsymmetricParameters *OSSLSLHDSA::newParameters()
{
	return (AsymmetricParameters *)new SLHDSAParameters();
}

/** Deserialize SLH-DSA parameters and transfer ownership only after validation succeeds. */
bool OSSLSLHDSA::reconstructParameters(AsymmetricParameters **ppParams, ByteString &serialisedData)
{
	// Check input parameters
	if ((ppParams == NULL) || (serialisedData.size() == 0))
	{
		return false;
	}

	SLHDSAParameters *params = new SLHDSAParameters();

	if (!params->deserialise(serialisedData))
	{
		delete params;

		return false;
	}

	*ppParams = params;

	return true;
}
#endif
