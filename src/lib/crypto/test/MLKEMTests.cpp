/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 MLKEMTests.cpp

 Contains test cases to test the MLKEM class
 *****************************************************************************/

#include <stdlib.h>
#include <utility>
#include <vector>
#include <cppunit/extensions/HelperMacros.h>
#include "MLKEMTests.h"
#include "CryptoFactory.h"
#include "RNG.h"
#include "SymmetricKey.h"
#include "AsymmetricKeyPair.h"
#include "AsymmetricAlgorithm.h"
#ifdef WITH_ML_KEM
#include "MLKEMParameters.h"
#include "MLKEMPublicKey.h"
#include "MLKEMPrivateKey.h"

CPPUNIT_TEST_SUITE_REGISTRATION(MLKEMTests);

static const std::vector<unsigned long> allParameterSets = {
	1UL, 2UL, 3UL
};

void MLKEMTests::setUp()
{
	mlKEM = CryptoFactory::i()->getAsymmetricAlgorithm(AsymAlgo::MLKEM);

	// Check the ML-KEM object
	CPPUNIT_ASSERT(mlKEM != NULL);
}

void MLKEMTests::tearDown()
{
	if (mlKEM != NULL)
	{
		CryptoFactory::i()->recycleAsymmetricAlgorithm(mlKEM);
	}

	fflush(stdout);
}

void MLKEMTests::testKeyGeneration()
{
	for (const unsigned long parameterSet : allParameterSets)
	{
		// Set domain parameters
		MLKEMParameters* p = new MLKEMParameters();
		p->setParameterSet(parameterSet);

		// Generate key-pair
		AsymmetricKeyPair* kp;
		CPPUNIT_ASSERT(mlKEM->generateKeyPair(&kp, p));

		MLKEMPublicKey* pub = (MLKEMPublicKey*) kp->getPublicKey();
		MLKEMPrivateKey* priv = (MLKEMPrivateKey*) kp->getPrivateKey();

		CPPUNIT_ASSERT(pub->getParameterSet() == parameterSet);
		CPPUNIT_ASSERT(priv->getParameterSet() == parameterSet);

		mlKEM->recycleParameters(p);
		mlKEM->recycleKeyPair(kp);
	}
}

void MLKEMTests::testSerialisation()
{
	for (const unsigned long parameterSet : allParameterSets)
	{
		// Get domain parameters
		MLKEMParameters* p = new MLKEMParameters();
		p->setParameterSet(parameterSet);

		// Serialise the parameters
		ByteString serialisedParams = p->serialise();

		// Deserialise the parameters
		AsymmetricParameters* dMLKEM;

		CPPUNIT_ASSERT(mlKEM->reconstructParameters(&dMLKEM, serialisedParams));

		CPPUNIT_ASSERT(dMLKEM->areOfType(MLKEMParameters::type));

		MLKEMParameters* ddMLKEM = (MLKEMParameters*) dMLKEM;

		CPPUNIT_ASSERT(p->getParameterSet() == ddMLKEM->getParameterSet());

		// Generate a key-pair
		AsymmetricKeyPair* kp;

		CPPUNIT_ASSERT(mlKEM->generateKeyPair(&kp, dMLKEM));

		// Serialise the key-pair
		ByteString serialisedKP = kp->serialise();

		CPPUNIT_ASSERT_GREATER((size_t) 0, serialisedKP.size());

		// Deserialise the key-pair
		AsymmetricKeyPair* dKP;

		CPPUNIT_ASSERT(mlKEM->reconstructKeyPair(&dKP, serialisedKP));

		// Check the deserialised key-pair
		MLKEMPrivateKey* privKey = (MLKEMPrivateKey*) kp->getPrivateKey();
		MLKEMPublicKey* pubKey = (MLKEMPublicKey*) kp->getPublicKey();

		MLKEMPrivateKey* dPrivKey = (MLKEMPrivateKey*) dKP->getPrivateKey();
		MLKEMPublicKey* dPubKey = (MLKEMPublicKey*) dKP->getPublicKey();

		CPPUNIT_ASSERT(privKey->getParameterSet() == dPrivKey->getParameterSet());
		CPPUNIT_ASSERT(privKey->getValue() == dPrivKey->getValue());
		CPPUNIT_ASSERT(privKey->getSeed() == dPrivKey->getSeed());

		CPPUNIT_ASSERT(pubKey->getParameterSet() == dPubKey->getParameterSet());
		CPPUNIT_ASSERT(pubKey->getValue() == dPubKey->getValue());

		mlKEM->recycleParameters(p);
		mlKEM->recycleParameters(dMLKEM);
		mlKEM->recycleKeyPair(kp);
		mlKEM->recycleKeyPair(dKP);
	}
}

static ByteString filledBytes(size_t len, unsigned char fill)
{
	ByteString b;
	b.resize(len);
	for (size_t i = 0; i < len; i++)
	{
		b[i] = fill;
	}
	return b;
}

void MLKEMTests::testDeserialisationLengths()
{
	const size_t valueLengths[] = { MLKEMParameters::ML_KEM_512_PRIV_LENGTH, MLKEMParameters::ML_KEM_768_PRIV_LENGTH, MLKEMParameters::ML_KEM_1024_PRIV_LENGTH };
	const size_t seedLen = MLKEMParameters::ML_KEM_SEED_LENGTH;
	const size_t seedLengths[] = { 0, 1, seedLen - 1, seedLen, seedLen + 1 };

	for (size_t valueLen : valueLengths)
	{
		for (size_t len : seedLengths)
		{
			ByteString serialised = filledBytes(len, 0x5a).serialise() + filledBytes(valueLen, 0xa5).serialise();
			MLKEMPrivateKey* priv = (MLKEMPrivateKey*) mlKEM->newPrivateKey();
			CPPUNIT_ASSERT(priv != NULL);
			CPPUNIT_ASSERT(priv->deserialise(serialised) == (len == seedLen));
			mlKEM->recyclePrivateKey(priv);
		}
	}

	// A valid seed with an unsupported value length is rejected
	ByteString goodSeed = filledBytes(seedLen, 0x5a);
	std::vector<size_t> badValueLengths = { 0, 1 };
	for (size_t valueLen : valueLengths)
	{
		badValueLengths.push_back(valueLen - 1);
		badValueLengths.push_back(valueLen + 1);
	}
	for (size_t len : badValueLengths)
	{
		ByteString serialised = goodSeed.serialise() + filledBytes(len, 0xa5).serialise();
		MLKEMPrivateKey* badValueKey = (MLKEMPrivateKey*) mlKEM->newPrivateKey();
		CPPUNIT_ASSERT(!badValueKey->deserialise(serialised));
		mlKEM->recyclePrivateKey(badValueKey);
	}

	// One-byte components are rejected
	ByteString tiny = filledBytes(1, 0x01).serialise() + filledBytes(1, 0x02).serialise();
	MLKEMPrivateKey* priv = (MLKEMPrivateKey*) mlKEM->newPrivateKey();
	CPPUNIT_ASSERT(!priv->deserialise(tiny));

	// A failed deserialisation leaves a previously valid key unchanged
	ByteString seed = filledBytes(seedLen, 0x11);
	ByteString value = filledBytes(valueLengths[0], 0x22);
	ByteString valid = seed.serialise() + value.serialise();
	CPPUNIT_ASSERT(priv->deserialise(valid));
	ByteString invalid = filledBytes(seedLen - 1, 0x33).serialise() + filledBytes(valueLengths[1], 0x44).serialise();
	CPPUNIT_ASSERT(!priv->deserialise(invalid));
	CPPUNIT_ASSERT(priv->getSeed() == seed);
	CPPUNIT_ASSERT(priv->getValue() == value);
	ByteString badValue = goodSeed.serialise() + filledBytes(valueLengths[1] + 1, 0x55).serialise();
	CPPUNIT_ASSERT(!priv->deserialise(badValue));
	CPPUNIT_ASSERT(priv->getSeed() == seed);
	CPPUNIT_ASSERT(priv->getValue() == value);
	mlKEM->recyclePrivateKey(priv);
}

void MLKEMTests::testPKCS8()
{
	for (const unsigned long parameterSet : allParameterSets)
	{
		// Get domain parameters
		MLKEMParameters* p = new MLKEMParameters();
		p->setParameterSet(parameterSet);

		// Generate a key-pair
		AsymmetricKeyPair* kp;

		CPPUNIT_ASSERT(mlKEM->generateKeyPair(&kp, p));
		CPPUNIT_ASSERT(kp != NULL);

		MLKEMPrivateKey* priv = (MLKEMPrivateKey*) kp->getPrivateKey();
		CPPUNIT_ASSERT(priv != NULL);

		MLKEMPublicKey* pub = (MLKEMPublicKey*) kp->getPublicKey();
		CPPUNIT_ASSERT(pub != NULL);

		// Encode and decode the private key
		ByteString pkcs8 = priv->PKCS8Encode();
		CPPUNIT_ASSERT(pkcs8.size() != 0);

		MLKEMPrivateKey* dPriv = (MLKEMPrivateKey*) mlKEM->newPrivateKey();
		CPPUNIT_ASSERT(dPriv != NULL);

		CPPUNIT_ASSERT(dPriv->PKCS8Decode(pkcs8));

		CPPUNIT_ASSERT(priv->getParameterSet() == dPriv->getParameterSet());
		CPPUNIT_ASSERT(priv->getValue() == dPriv->getValue());

		mlKEM->recycleParameters(p);
		mlKEM->recyclePrivateKey(dPriv);
		mlKEM->recycleKeyPair(kp);
	}
}

void MLKEMTests::testEncapsulation()
{
	CPPUNIT_ASSERT(true);
	// Get domain parameters
	MLKEMParameters* p = new MLKEMParameters();
	CPPUNIT_ASSERT(p != NULL);
	p->setParameterSet(1UL);


	// Generate key-pair
	AsymmetricKeyPair* kp;
	CPPUNIT_ASSERT(mlKEM->generateKeyPair(&kp, p));

	ByteString cipherText;

	SymmetricKey* secretKey;
	CPPUNIT_ASSERT(mlKEM->encapsulate(kp->getPublicKey(), cipherText, &secretKey, (CK_KEY_TYPE) CKK_AES, AsymMech::MLKEM));

	mlKEM->recycleKeyPair(kp);
	mlKEM->recycleParameters(p);
	mlKEM->recycleSymmetricKey(secretKey);
}

void MLKEMTests::testEncapsulationDecapsulation()
{
	CPPUNIT_ASSERT(true);
	// Get domain parameters
	MLKEMParameters* p = new MLKEMParameters();
	CPPUNIT_ASSERT(p != NULL);
	p->setParameterSet(1UL);


	// Generate key-pair
	AsymmetricKeyPair* kp;
	CPPUNIT_ASSERT(mlKEM->generateKeyPair(&kp, p));

	ByteString cipherText;

	SymmetricKey* secretKeyEncap;
	SymmetricKey* secretKeyDecap;
	CPPUNIT_ASSERT(mlKEM->encapsulate(kp->getPublicKey(), cipherText, &secretKeyEncap, (CK_KEY_TYPE) CKK_AES, AsymMech::MLKEM));
	CPPUNIT_ASSERT(secretKeyEncap->getBitLen() > 0);
	CPPUNIT_ASSERT(cipherText.size() > 0);
	CPPUNIT_ASSERT(mlKEM->decapsulate(kp->getPrivateKey(), cipherText, &secretKeyDecap, (CK_KEY_TYPE) CKK_AES, AsymMech::MLKEM));
	CPPUNIT_ASSERT(secretKeyDecap->getBitLen() > 0);
	CPPUNIT_ASSERT_EQUAL(secretKeyEncap->getKeyCheckValue().hex_str(), secretKeyDecap->getKeyCheckValue().hex_str());

	mlKEM->recycleKeyPair(kp);
	mlKEM->recycleParameters(p);
	mlKEM->recycleSymmetricKey(secretKeyEncap);
	mlKEM->recycleSymmetricKey(secretKeyDecap);
}

#endif
