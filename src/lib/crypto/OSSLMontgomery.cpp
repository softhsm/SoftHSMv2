/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLMontgomery.cpp

 OpenSSL Montgomery (X25519/X448) asymmetric algorithm implementation
 *****************************************************************************/

#include "config.h"
#ifdef WITH_EDDSA
#include "log.h"
#include "OSSLMontgomery.h"
#include "MontgomeryParameters.h"
#include "OSSLMontgomeryKeyPair.h"
#include "OSSLComp.h"
#include "OSSLUtil.h"
#include <openssl/evp.h>
#include <openssl/err.h>

// Signing functions
bool OSSLMontgomery::sign(PrivateKey* /*privateKey*/, const ByteString& /*dataToSign*/,
		   ByteString& /*signature*/, const AsymMech::Type /*mechanism*/,
		   const MechanismParam* /*mechanismParam*/)
{
	ERROR_MSG("X25519/X448 do not support signing");

	return false;
}

bool OSSLMontgomery::signInit(PrivateKey* /*privateKey*/, const AsymMech::Type /*mechanism*/,
		       const MechanismParam* /*mechanismParam = NULL */)
{
	ERROR_MSG("X25519/X448 do not support signing");

	return false;
}

bool OSSLMontgomery::signUpdate(const ByteString& /*dataToSign*/)
{
	ERROR_MSG("X25519/X448 do not support signing");

	return false;
}

bool OSSLMontgomery::signFinal(ByteString& /*signature*/)
{
	ERROR_MSG("X25519/X448 do not support signing");

	return false;
}

// Verification functions
bool OSSLMontgomery::verify(PublicKey* /*publicKey*/, const ByteString& /*originalData*/,
		     const ByteString& /*signature*/, const AsymMech::Type /*mechanism*/,
		     const MechanismParam* /*mechanismParam*/)
{
	ERROR_MSG("X25519/X448 do not support verifying");

	return false;
}

bool OSSLMontgomery::verifyInit(PublicKey* /*publicKey*/, const AsymMech::Type /*mechanism*/,
			 const MechanismParam* /*mechanismParam = NULL */)
{
	ERROR_MSG("X25519/X448 do not support verifying");

	return false;
}

bool OSSLMontgomery::verifyUpdate(const ByteString& /*originalData*/)
{
	ERROR_MSG("X25519/X448 do not support verifying");

	return false;
}

bool OSSLMontgomery::verifyFinal(const ByteString& /*signature*/)
{
	ERROR_MSG("X25519/X448 do not support verifying");

	return false;
}

// Encryption functions
bool OSSLMontgomery::encrypt(PublicKey* /*publicKey*/, const ByteString& /*data*/,
		      ByteString& /*encryptedData*/, const AsymMech::Type /*padding*/, const MechanismParam* /*mechanismParam*/)
{
	ERROR_MSG("X25519/X448 do not support encryption");

	return false;
}

// Decryption functions
bool OSSLMontgomery::decrypt(PrivateKey* /*privateKey*/, const ByteString& /*encryptedData*/,
		      ByteString& /*data*/, const AsymMech::Type /*padding*/, const MechanismParam* /*mechanismParam*/)
{
	ERROR_MSG("X25519/X448 do not support decryption");

	return false;
}

// Key factory
bool OSSLMontgomery::generateKeyPair(AsymmetricKeyPair** ppKeyPair, AsymmetricParameters* parameters, RNG* /*rng = NULL */)
{
	// Check parameters
	if ((ppKeyPair == NULL) ||
	    (parameters == NULL))
	{
		return false;
	}

	if (!parameters->areOfType(MontgomeryParameters::type))
	{
		ERROR_MSG("Invalid parameters supplied for Montgomery key generation");

		return false;
	}

	MontgomeryParameters* params = (MontgomeryParameters*) parameters;
	int nid = OSSL::byteString2oid(params->getEC());
	// X448 comes with Ed448, not every library has them
#ifdef WITH_ED448
	if (nid != NID_X25519 && nid != NID_X448)
#else
	if (nid != NID_X25519)
#endif
	{
		ERROR_MSG("The curve is not a supported one of X25519 and X448");

		return false;
	}

	// Generate the key-pair
	EVP_PKEY* pkey = NULL;
	EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(nid, NULL);
	if (ctx == NULL)
	{
		ERROR_MSG("Failed to instantiate OpenSSL Montgomery context");

		return false;
	}
	if (EVP_PKEY_keygen_init(ctx) != 1)
	{
		long err = ERR_get_error();
		ERROR_MSG("Montgomery key generation init failed (0x%08lX): %s", err, ERR_error_string(err, NULL));
		EVP_PKEY_CTX_free(ctx);
		return false;
	}
	if (EVP_PKEY_keygen(ctx, &pkey) != 1)
	{
		long err = ERR_get_error();
		ERROR_MSG("Montgomery key generation failed (0x%08lX): %s", err, ERR_error_string(err, NULL));
		EVP_PKEY_CTX_free(ctx);
		return false;
	}
	EVP_PKEY_CTX_free(ctx);

	// Create an asymmetric key-pair object to return
	OSSLMontgomeryKeyPair* kp = new OSSLMontgomeryKeyPair();

	((OSSLMontgomeryPublicKey*) kp->getPublicKey())->setFromOSSL(pkey);
	((OSSLMontgomeryPrivateKey*) kp->getPrivateKey())->setFromOSSL(pkey);

	*ppKeyPair = kp;

	// Release the key
	EVP_PKEY_free(pkey);

	return true;
}

bool OSSLMontgomery::deriveKey(SymmetricKey **ppSymmetricKey, PublicKey* publicKey, PrivateKey* privateKey)
{
	// Check parameters
	if ((ppSymmetricKey == NULL) ||
	    (publicKey == NULL) ||
	    (privateKey == NULL))
	{
		return false;
	}

	if (!publicKey->isOfType(OSSLMontgomeryPublicKey::type) ||
	    !privateKey->isOfType(OSSLMontgomeryPrivateKey::type))
	{
		ERROR_MSG("Invalid key type supplied");

		return false;
	}

	// Get keys
	EVP_PKEY *pub = ((OSSLMontgomeryPublicKey *)publicKey)->getOSSLKey();
	EVP_PKEY *priv = ((OSSLMontgomeryPrivateKey *)privateKey)->getOSSLKey();
	if (pub == NULL || priv == NULL)
	{
		ERROR_MSG("Failed to get OpenSSL Montgomery keys");

		return false;
	}

	// Get and set context
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv, NULL);
	if (ctx == NULL)
	{
		ERROR_MSG("Failed to get OpenSSL Montgomery context");

		return false;
	}
	if (EVP_PKEY_derive_init(ctx) <= 0)
	{
		ERROR_MSG("Failed to init OpenSSL key derive");

		EVP_PKEY_CTX_free(ctx);
		return false;
	}
	if (EVP_PKEY_derive_set_peer(ctx, pub) <= 0)
	{
		ERROR_MSG("Failed to set OpenSSL Montgomery public key");

		EVP_PKEY_CTX_free(ctx);
		return false;
	}

	// Derive the secret
	size_t len;
	if (EVP_PKEY_derive(ctx, NULL, &len) <= 0)
	{
		ERROR_MSG("Failed to get OpenSSL Montgomery secret length");

		EVP_PKEY_CTX_free(ctx);
		return false;
	}
	ByteString secret;
	secret.resize(len);
	if (EVP_PKEY_derive(ctx, &secret[0], &len) <= 0)
	{
		ERROR_MSG("Failed to derive OpenSSL Montgomery secret");

		EVP_PKEY_CTX_free(ctx);
		return false;
	}
	EVP_PKEY_CTX_free(ctx);
	secret.resize(len);

	// Create derived key
	*ppSymmetricKey = new SymmetricKey(secret.size() * 8);
	if (!(*ppSymmetricKey)->setKeyBits(secret))
	{
		delete *ppSymmetricKey;
		*ppSymmetricKey = NULL;
		return false;
	}

	return true;
}

unsigned long OSSLMontgomery::getMinKeySize()
{
	// X25519 is supported
	return 255;
}

unsigned long OSSLMontgomery::getMaxKeySize()
{
#ifdef WITH_ED448
	// X448 is supported
	return 448;
#else
	// Only X25519 is supported
	return 255;
#endif
}

bool OSSLMontgomery::reconstructKeyPair(AsymmetricKeyPair** ppKeyPair, ByteString& serialisedData)
{
	// Check input
	if ((ppKeyPair == NULL) ||
	    (serialisedData.size() == 0))
	{
		return false;
	}

	ByteString dPub = ByteString::chainDeserialise(serialisedData);
	ByteString dPriv = ByteString::chainDeserialise(serialisedData);

	OSSLMontgomeryKeyPair* kp = new OSSLMontgomeryKeyPair();

	bool rv = true;

	if (!((MontgomeryPublicKey*) kp->getPublicKey())->deserialise(dPub))
	{
		rv = false;
	}

	if (!((MontgomeryPrivateKey*) kp->getPrivateKey())->deserialise(dPriv))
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

bool OSSLMontgomery::reconstructPublicKey(PublicKey** ppPublicKey, ByteString& serialisedData)
{
	// Check input
	if ((ppPublicKey == NULL) ||
	    (serialisedData.size() == 0))
	{
		return false;
	}

	OSSLMontgomeryPublicKey* pub = new OSSLMontgomeryPublicKey();

	if (!pub->deserialise(serialisedData))
	{
		delete pub;

		return false;
	}

	*ppPublicKey = pub;

	return true;
}

bool OSSLMontgomery::reconstructPrivateKey(PrivateKey** ppPrivateKey, ByteString& serialisedData)
{
	// Check input
	if ((ppPrivateKey == NULL) ||
	    (serialisedData.size() == 0))
	{
		return false;
	}

	OSSLMontgomeryPrivateKey* priv = new OSSLMontgomeryPrivateKey();

	if (!priv->deserialise(serialisedData))
	{
		delete priv;

		return false;
	}

	*ppPrivateKey = priv;

	return true;
}

PublicKey* OSSLMontgomery::newPublicKey()
{
	return (PublicKey*) new OSSLMontgomeryPublicKey();
}

PrivateKey* OSSLMontgomery::newPrivateKey()
{
	return (PrivateKey*) new OSSLMontgomeryPrivateKey();
}

AsymmetricParameters* OSSLMontgomery::newParameters()
{
	return (AsymmetricParameters*) new MontgomeryParameters();
}

bool OSSLMontgomery::reconstructParameters(AsymmetricParameters** ppParams, ByteString& serialisedData)
{
	// Check input parameters
	if ((ppParams == NULL) || (serialisedData.size() == 0))
	{
		return false;
	}

	MontgomeryParameters* params = new MontgomeryParameters();

	if (!params->deserialise(serialisedData))
	{
		delete params;

		return false;
	}

	*ppParams = params;

	return true;
}
#endif
