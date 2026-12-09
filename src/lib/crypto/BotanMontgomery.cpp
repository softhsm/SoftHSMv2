/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 BotanMontgomery.cpp

 Botan Montgomery (X25519) asymmetric algorithm implementation
 *****************************************************************************/

#include "config.h"
#ifdef WITH_EDDSA
#include "log.h"
#include "BotanMontgomery.h"
#include "MontgomeryParameters.h"
#include "BotanMontgomeryKeyPair.h"
#include "BotanCryptoFactory.h"
#include "BotanRNG.h"
#include "BotanUtil.h"
#include <botan/curve25519.h>
#include <botan/pubkey.h>

// Signing functions
bool BotanMontgomery::sign(PrivateKey* /*privateKey*/, const ByteString& /*dataToSign*/,
		   ByteString& /*signature*/, const AsymMech::Type /*mechanism*/,
		   const MechanismParam* /*mechanismParam*/)
{
	ERROR_MSG("X25519 does not support signing");

	return false;
}

bool BotanMontgomery::signInit(PrivateKey* /*privateKey*/, const AsymMech::Type /*mechanism*/,
		       const MechanismParam* /*mechanismParam = NULL */)
{
	ERROR_MSG("X25519 does not support signing");

	return false;
}

bool BotanMontgomery::signUpdate(const ByteString& /*dataToSign*/)
{
	ERROR_MSG("X25519 does not support signing");

	return false;
}

bool BotanMontgomery::signFinal(ByteString& /*signature*/)
{
	ERROR_MSG("X25519 does not support signing");

	return false;
}

// Verification functions
bool BotanMontgomery::verify(PublicKey* /*publicKey*/, const ByteString& /*originalData*/,
		     const ByteString& /*signature*/, const AsymMech::Type /*mechanism*/,
		     const MechanismParam* /*mechanismParam*/)
{
	ERROR_MSG("X25519 does not support verifying");

	return false;
}

bool BotanMontgomery::verifyInit(PublicKey* /*publicKey*/, const AsymMech::Type /*mechanism*/,
			 const MechanismParam* /*mechanismParam = NULL */)
{
	ERROR_MSG("X25519 does not support verifying");

	return false;
}

bool BotanMontgomery::verifyUpdate(const ByteString& /*originalData*/)
{
	ERROR_MSG("X25519 does not support verifying");

	return false;
}

bool BotanMontgomery::verifyFinal(const ByteString& /*signature*/)
{
	ERROR_MSG("X25519 does not support verifying");

	return false;
}

// Encryption functions
bool BotanMontgomery::encrypt(PublicKey* /*publicKey*/, const ByteString& /*data*/,
		      ByteString& /*encryptedData*/, const AsymMech::Type /*padding*/, const MechanismParam* /*mechanismParam*/)
{
	ERROR_MSG("X25519 does not support encryption");

	return false;
}

// Decryption functions
bool BotanMontgomery::decrypt(PrivateKey* /*privateKey*/, const ByteString& /*encryptedData*/,
		      ByteString& /*data*/, const AsymMech::Type /*padding*/, const MechanismParam* /*mechanismParam*/)
{
	ERROR_MSG("X25519 does not support decryption");

	return false;
}

// Key factory
bool BotanMontgomery::generateKeyPair(AsymmetricKeyPair** ppKeyPair, AsymmetricParameters* parameters, RNG* /*rng = NULL */)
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
	Botan::OID oid;
	try
	{
		oid = BotanUtil::byteString2Oid(params->getEC());
	}
	catch (...)
	{
		ERROR_MSG("Could not decode the curve");

		return false;
	}
	if (oid != BotanUtil::x25519_oid)
	{
		ERROR_MSG("The curve is not X25519");

		return false;
	}

	// Generate the key-pair
	Botan::Curve25519_PrivateKey* eckp = NULL;
	try
	{
		BotanRNG* rng = (BotanRNG*)BotanCryptoFactory::i()->getRNG();
		eckp = new Botan::Curve25519_PrivateKey(*rng->getRNG());
	}
	catch (...)
	{
		ERROR_MSG("Montgomery key generation failed");

		return false;
	}

	// Create an asymmetric key-pair object to return
	BotanMontgomeryKeyPair* kp = new BotanMontgomeryKeyPair();

	((BotanMontgomeryPublicKey*) kp->getPublicKey())->setFromBotan(eckp);
	((BotanMontgomeryPrivateKey*) kp->getPrivateKey())->setFromBotan(eckp);

	*ppKeyPair = kp;

	// Release the key
	delete eckp;

	return true;
}

bool BotanMontgomery::deriveKey(SymmetricKey **ppSymmetricKey, PublicKey* publicKey, PrivateKey* privateKey)
{
	// Check parameters
	if ((ppSymmetricKey == NULL) ||
	    (publicKey == NULL) ||
	    (privateKey == NULL))
	{
		return false;
	}

	if (!publicKey->isOfType(BotanMontgomeryPublicKey::type) ||
	    !privateKey->isOfType(BotanMontgomeryPrivateKey::type))
	{
		ERROR_MSG("Invalid key type supplied");

		return false;
	}

	// Get keys
	BotanMontgomeryPublicKey* pubk = (BotanMontgomeryPublicKey*) publicKey;
	Botan::Curve25519_PublicKey* pub = dynamic_cast<Botan::Curve25519_PublicKey*>(pubk->getBotanKey());
	BotanMontgomeryPrivateKey* privk = (BotanMontgomeryPrivateKey*) privateKey;
	Botan::Curve25519_PrivateKey* priv = dynamic_cast<Botan::Curve25519_PrivateKey*>(privk->getBotanKey());
	if (pub == NULL || priv == NULL)
	{
		ERROR_MSG("Failed to get Botan Montgomery keys");

		return false;
	}

	// Derive the secret
	Botan::SymmetricKey sk;
	try
	{
		BotanRNG* rng = (BotanRNG*)BotanCryptoFactory::i()->getRNG();
		Botan::PK_Key_Agreement ka(*priv, *rng->getRNG(), "Raw");
		sk = ka.derive_key(0, pub->public_value());
	}
	catch (...)
	{
		ERROR_MSG("Botan Montgomery key agreement failed");

		return false;
	}

	// We compensate that Botan removes leading zeros
	ByteString secret;
	size_t size = pubk->getOutputLength();
	size_t keySize = sk.length();
	if (keySize > size)
	{
		return false;
	}
	secret.wipe(size);
	memcpy(&secret[0] + size - keySize, sk.begin(), keySize);

	// A peer of small order gives an all zero secret (RFC 7748, section 6.1),
	// refuse it. The whole secret is looked at, no early exit.
	unsigned char nonZero = 0;
	for (size_t i = 0; i < size; i++)
	{
		nonZero |= secret[i];
	}
	if (nonZero == 0)
	{
		ERROR_MSG("Botan Montgomery key agreement gave an all zero secret");

		return false;
	}

	*ppSymmetricKey = new SymmetricKey(secret.size() * 8);
	if (!(*ppSymmetricKey)->setKeyBits(secret))
	{
		delete *ppSymmetricKey;
		*ppSymmetricKey = NULL;
		return false;
	}

	return true;
}

unsigned long BotanMontgomery::getMinKeySize()
{
	// Only X25519 is supported
	return 255;
}

unsigned long BotanMontgomery::getMaxKeySize()
{
	// Only X25519 is supported
	return 255;
}

bool BotanMontgomery::reconstructKeyPair(AsymmetricKeyPair** ppKeyPair, ByteString& serialisedData)
{
	// Check input
	if ((ppKeyPair == NULL) ||
	    (serialisedData.size() == 0))
	{
		return false;
	}

	ByteString dPub = ByteString::chainDeserialise(serialisedData);
	ByteString dPriv = ByteString::chainDeserialise(serialisedData);

	BotanMontgomeryKeyPair* kp = new BotanMontgomeryKeyPair();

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

bool BotanMontgomery::reconstructPublicKey(PublicKey** ppPublicKey, ByteString& serialisedData)
{
	// Check input
	if ((ppPublicKey == NULL) ||
	    (serialisedData.size() == 0))
	{
		return false;
	}

	BotanMontgomeryPublicKey* pub = new BotanMontgomeryPublicKey();

	if (!pub->deserialise(serialisedData))
	{
		delete pub;

		return false;
	}

	*ppPublicKey = pub;

	return true;
}

bool BotanMontgomery::reconstructPrivateKey(PrivateKey** ppPrivateKey, ByteString& serialisedData)
{
	// Check input
	if ((ppPrivateKey == NULL) ||
	    (serialisedData.size() == 0))
	{
		return false;
	}

	BotanMontgomeryPrivateKey* priv = new BotanMontgomeryPrivateKey();

	if (!priv->deserialise(serialisedData))
	{
		delete priv;

		return false;
	}

	*ppPrivateKey = priv;

	return true;
}

PublicKey* BotanMontgomery::newPublicKey()
{
	return (PublicKey*) new BotanMontgomeryPublicKey();
}

PrivateKey* BotanMontgomery::newPrivateKey()
{
	return (PrivateKey*) new BotanMontgomeryPrivateKey();
}

AsymmetricParameters* BotanMontgomery::newParameters()
{
	return (AsymmetricParameters*) new MontgomeryParameters();
}

bool BotanMontgomery::reconstructParameters(AsymmetricParameters** ppParams, ByteString& serialisedData)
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
