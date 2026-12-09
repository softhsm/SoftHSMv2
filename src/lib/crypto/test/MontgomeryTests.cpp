/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 MontgomeryTests.cpp

 Contains test cases to test the Montgomery (X25519/X448) key agreement class
 *****************************************************************************/

#include <stdlib.h>
#include <vector>
#include <cppunit/extensions/HelperMacros.h>
#include "MontgomeryTests.h"
#include "CryptoFactory.h"
#include "RNG.h"
#include "AsymmetricKeyPair.h"
#include "AsymmetricAlgorithm.h"
#ifdef WITH_EDDSA
#include "DerUtil.h"
#include "ECParameters.h"
#include "EDPrivateKey.h"
#include "MontgomeryParameters.h"
#include "MontgomeryPublicKey.h"
#include "MontgomeryPrivateKey.h"

// Botan 2.X only supports X25519
#ifdef WITH_BOTAN
	#define Montgomery_HAVE_X448	0
#else
	#define Montgomery_HAVE_X448	1
#endif

CPPUNIT_TEST_SUITE_REGISTRATION(MontgomeryTests);

namespace
{
	struct Curve
	{
		ByteString name;	// curve25519/curve448 as PrintableString, per PKCS#11 3.0
		ByteString oid;		// id-X25519/id-X448, RFC 8410
		size_t keyLen;
	};

	const std::vector<Curve> curves = {
		{ ByteString("130a63757276653235353139"), ByteString("06032b656e"), 32 },
#if Montgomery_HAVE_X448
		{ ByteString("13086375727665343438"), ByteString("06032b656f"), 56 },
#endif
	};

	// ed25519 and ed448, per PKCS#11 3.0 and RFC 8410
	const std::vector<ByteString> edwardsCurves = {
		ByteString("130c656477617264733235353139"),
		ByteString("06032b6570"),
		ByteString("130a65647761726473343438"),
		ByteString("06032b6571"),
	};
}

void MontgomeryTests::setUp()
{
	montgomery = CryptoFactory::i()->getAsymmetricAlgorithm(AsymAlgo::Montgomery);

	// Check the Montgomery object
	CPPUNIT_ASSERT(montgomery != NULL);
}

void MontgomeryTests::tearDown()
{
	if (montgomery != NULL)
	{
		CryptoFactory::i()->recycleAsymmetricAlgorithm(montgomery);
	}

	fflush(stdout);
}

void MontgomeryTests::testKeyGeneration()
{
	for (const Curve& c : curves)
	{
		MontgomeryParameters* p = new MontgomeryParameters;
		p->setEC(c.name);

		AsymmetricKeyPair* kp;
		CPPUNIT_ASSERT(montgomery->generateKeyPair(&kp, p));

		MontgomeryPublicKey* pub = (MontgomeryPublicKey*) kp->getPublicKey();
		MontgomeryPrivateKey* priv = (MontgomeryPrivateKey*) kp->getPrivateKey();

		CPPUNIT_ASSERT(pub->isOfType(MontgomeryPublicKey::type));
		CPPUNIT_ASSERT(priv->isOfType(MontgomeryPrivateKey::type));
		CPPUNIT_ASSERT(pub->getEC() == c.name);
		CPPUNIT_ASSERT(priv->getEC() == c.name);
		CPPUNIT_ASSERT(priv->getK().size() == c.keyLen);
		CPPUNIT_ASSERT(DERUTIL::octet2Raw(pub->getA()).size() == c.keyLen);
		CPPUNIT_ASSERT(pub->getBitLength() == c.keyLen * 8);
		CPPUNIT_ASSERT(priv->getBitLength() == c.keyLen * 8);
		CPPUNIT_ASSERT(pub->getOutputLength() == c.keyLen);

		montgomery->recycleKeyPair(kp);

		// The OID form is accepted on input, the curve name is what comes out
		p->setEC(c.oid);

		CPPUNIT_ASSERT(montgomery->generateKeyPair(&kp, p));
		CPPUNIT_ASSERT(((MontgomeryPublicKey*) kp->getPublicKey())->getEC() == c.name);
		CPPUNIT_ASSERT(((MontgomeryPrivateKey*) kp->getPrivateKey())->getEC() == c.name);

		montgomery->recycleParameters(p);
		montgomery->recycleKeyPair(kp);
	}

	// Two keys are not the same
	MontgomeryParameters* p = new MontgomeryParameters;
	p->setEC(curves[0].name);
	AsymmetricKeyPair* kp1;
	AsymmetricKeyPair* kp2;
	CPPUNIT_ASSERT(montgomery->generateKeyPair(&kp1, p));
	CPPUNIT_ASSERT(montgomery->generateKeyPair(&kp2, p));
	CPPUNIT_ASSERT(((MontgomeryPrivateKey*) kp1->getPrivateKey())->getK() != ((MontgomeryPrivateKey*) kp2->getPrivateKey())->getK());
	montgomery->recycleParameters(p);
	montgomery->recycleKeyPair(kp1);
	montgomery->recycleKeyPair(kp2);
}

void MontgomeryTests::testCurveChecks()
{
	AsymmetricKeyPair* kp = NULL;

	// Edwards curves, unknown curves and garbage are not Montgomery curves
	std::vector<ByteString> bad = edwardsCurves;
	bad.push_back(ByteString("06082a8648ce3d030107"));	// prime256v1
	bad.push_back(ByteString("0102"));
	bad.push_back(ByteString(""));

	for (const ByteString& c : bad)
	{
		MontgomeryParameters* p = new MontgomeryParameters;
		p->setEC(c);

		CPPUNIT_ASSERT(!montgomery->generateKeyPair(&kp, p));
		CPPUNIT_ASSERT(kp == NULL);

		montgomery->recycleParameters(p);
	}

	// Parameters of another type are refused
	ECParameters* ecp = new ECParameters;
	ecp->setEC(curves[0].name);
	CPPUNIT_ASSERT(!montgomery->generateKeyPair(&kp, ecp));
	delete ecp;

	CPPUNIT_ASSERT(!montgomery->generateKeyPair(&kp, NULL));

	// Key sizes
	CPPUNIT_ASSERT(montgomery->getMinKeySize() == 255);
#if Montgomery_HAVE_X448
	CPPUNIT_ASSERT(montgomery->getMaxKeySize() == 448);
#else
	CPPUNIT_ASSERT(montgomery->getMaxKeySize() == 255);
#endif
}

void MontgomeryTests::testSerialisation()
{
	for (const Curve& c : curves)
	{
		MontgomeryParameters* p = new MontgomeryParameters;
		p->setEC(c.name);

		// Parameters
		ByteString serialisedParams = p->serialise();
		AsymmetricParameters* dEC;
		CPPUNIT_ASSERT(montgomery->reconstructParameters(&dEC, serialisedParams));
		CPPUNIT_ASSERT(dEC->areOfType(MontgomeryParameters::type));
		CPPUNIT_ASSERT(((MontgomeryParameters*) dEC)->getEC() == c.name);
		montgomery->recycleParameters(dEC);

		// Key pair
		AsymmetricKeyPair* kp;
		CPPUNIT_ASSERT(montgomery->generateKeyPair(&kp, p));
		montgomery->recycleParameters(p);

		ByteString serialisedKP = kp->serialise();
		AsymmetricKeyPair* dKP;
		CPPUNIT_ASSERT(montgomery->reconstructKeyPair(&dKP, serialisedKP));

		MontgomeryPublicKey* pub = (MontgomeryPublicKey*) kp->getPublicKey();
		MontgomeryPrivateKey* priv = (MontgomeryPrivateKey*) kp->getPrivateKey();
		MontgomeryPublicKey* dPub = (MontgomeryPublicKey*) dKP->getPublicKey();
		MontgomeryPrivateKey* dPriv = (MontgomeryPrivateKey*) dKP->getPrivateKey();

		CPPUNIT_ASSERT(pub->getEC() == dPub->getEC());
		CPPUNIT_ASSERT(pub->getA() == dPub->getA());
		CPPUNIT_ASSERT(priv->getEC() == dPriv->getEC());
		CPPUNIT_ASSERT(priv->getK() == dPriv->getK());

		// Single keys
		ByteString serialisedPub = pub->serialise();
		PublicKey* rPub;
		CPPUNIT_ASSERT(montgomery->reconstructPublicKey(&rPub, serialisedPub));
		CPPUNIT_ASSERT(((MontgomeryPublicKey*) rPub)->getA() == pub->getA());
		montgomery->recyclePublicKey(rPub);

		ByteString serialisedPriv = priv->serialise();
		PrivateKey* rPriv;
		CPPUNIT_ASSERT(montgomery->reconstructPrivateKey(&rPriv, serialisedPriv));
		CPPUNIT_ASSERT(((MontgomeryPrivateKey*) rPriv)->getK() == priv->getK());
		montgomery->recyclePrivateKey(rPriv);

		// Incomplete input is refused
		ByteString empty;
		PublicKey* nPub;
		PrivateKey* nPriv;
		CPPUNIT_ASSERT(!montgomery->reconstructPublicKey(&nPub, empty));
		CPPUNIT_ASSERT(!montgomery->reconstructPrivateKey(&nPriv, empty));
		ByteString onlyEC = c.name.serialise();
		CPPUNIT_ASSERT(!montgomery->reconstructPublicKey(&nPub, onlyEC));
		onlyEC = c.name.serialise();
		CPPUNIT_ASSERT(!montgomery->reconstructPrivateKey(&nPriv, onlyEC));

		montgomery->recycleKeyPair(kp);
		montgomery->recycleKeyPair(dKP);
	}
}

void MontgomeryTests::testPKCS8()
{
	for (const Curve& c : curves)
	{
		MontgomeryParameters* p = new MontgomeryParameters;
		p->setEC(c.name);

		AsymmetricKeyPair* kp;
		CPPUNIT_ASSERT(montgomery->generateKeyPair(&kp, p));
		montgomery->recycleParameters(p);

		MontgomeryPrivateKey* priv = (MontgomeryPrivateKey*) kp->getPrivateKey();
		ByteString pkcs8 = priv->PKCS8Encode();
		CPPUNIT_ASSERT(pkcs8.size() != 0);

		MontgomeryPrivateKey* dPriv = (MontgomeryPrivateKey*) montgomery->newPrivateKey();
		CPPUNIT_ASSERT(dPriv->PKCS8Decode(pkcs8));
		CPPUNIT_ASSERT(dPriv->getEC() == c.name);
		CPPUNIT_ASSERT(dPriv->getK() == priv->getK());
		montgomery->recyclePrivateKey(dPriv);

		// Garbage is refused
		ByteString garbage("0102030405");
		MontgomeryPrivateKey* gPriv = (MontgomeryPrivateKey*) montgomery->newPrivateKey();
		CPPUNIT_ASSERT(!gPriv->PKCS8Decode(garbage));
		montgomery->recyclePrivateKey(gPriv);

		montgomery->recycleKeyPair(kp);
	}

	// An Ed25519 key is not a Montgomery key
	AsymmetricAlgorithm* eddsa = CryptoFactory::i()->getAsymmetricAlgorithm(AsymAlgo::EDDSA);
	CPPUNIT_ASSERT(eddsa != NULL);
	ECParameters* ep = new ECParameters;
	ep->setEC(edwardsCurves[0]);
	AsymmetricKeyPair* ekp;
	CPPUNIT_ASSERT(eddsa->generateKeyPair(&ekp, ep));
	ByteString edPkcs8 = ekp->getPrivateKey()->PKCS8Encode();
	CPPUNIT_ASSERT(edPkcs8.size() != 0);
	MontgomeryPrivateKey* xPriv = (MontgomeryPrivateKey*) montgomery->newPrivateKey();
	CPPUNIT_ASSERT(!xPriv->PKCS8Decode(edPkcs8));
	montgomery->recyclePrivateKey(xPriv);
	eddsa->recycleParameters(ep);
	eddsa->recycleKeyPair(ekp);
	CryptoFactory::i()->recycleAsymmetricAlgorithm(eddsa);
}

void MontgomeryTests::testDerivation()
{
	for (const Curve& c : curves)
	{
		MontgomeryParameters* p = new MontgomeryParameters;
		p->setEC(c.name);

		AsymmetricKeyPair* kp1;
		AsymmetricKeyPair* kp2;
		AsymmetricKeyPair* kp3;
		CPPUNIT_ASSERT(montgomery->generateKeyPair(&kp1, p));
		CPPUNIT_ASSERT(montgomery->generateKeyPair(&kp2, p));
		CPPUNIT_ASSERT(montgomery->generateKeyPair(&kp3, p));
		montgomery->recycleParameters(p);

		SymmetricKey* s12 = NULL;
		SymmetricKey* s21 = NULL;
		SymmetricKey* s13 = NULL;
		CPPUNIT_ASSERT(montgomery->deriveKey(&s12, kp2->getPublicKey(), kp1->getPrivateKey()));
		CPPUNIT_ASSERT(montgomery->deriveKey(&s21, kp1->getPublicKey(), kp2->getPrivateKey()));
		CPPUNIT_ASSERT(montgomery->deriveKey(&s13, kp3->getPublicKey(), kp1->getPrivateKey()));

		CPPUNIT_ASSERT(s12->getKeyBits().size() == c.keyLen);
		CPPUNIT_ASSERT(s12->getKeyBits() == s21->getKeyBits());
		CPPUNIT_ASSERT(s12->getKeyBits() != s13->getKeyBits());

		// The keys survive serialisation
		ByteString serialisedPriv = kp1->getPrivateKey()->serialise();
		ByteString serialisedPub = kp2->getPublicKey()->serialise();
		PrivateKey* rPriv;
		PublicKey* rPub;
		CPPUNIT_ASSERT(montgomery->reconstructPrivateKey(&rPriv, serialisedPriv));
		CPPUNIT_ASSERT(montgomery->reconstructPublicKey(&rPub, serialisedPub));
		SymmetricKey* sr = NULL;
		CPPUNIT_ASSERT(montgomery->deriveKey(&sr, rPub, rPriv));
		CPPUNIT_ASSERT(sr->getKeyBits() == s12->getKeyBits());

		// Missing keys
		SymmetricKey* sn = NULL;
		CPPUNIT_ASSERT(!montgomery->deriveKey(&sn, NULL, kp1->getPrivateKey()));
		CPPUNIT_ASSERT(!montgomery->deriveKey(&sn, kp1->getPublicKey(), NULL));
		CPPUNIT_ASSERT(!montgomery->deriveKey(NULL, kp2->getPublicKey(), kp1->getPrivateKey()));

		montgomery->recyclePublicKey(rPub);
		montgomery->recyclePrivateKey(rPriv);
		montgomery->recycleSymmetricKey(sr);
		montgomery->recycleSymmetricKey(s12);
		montgomery->recycleSymmetricKey(s21);
		montgomery->recycleSymmetricKey(s13);
		montgomery->recycleKeyPair(kp1);
		montgomery->recycleKeyPair(kp2);
		montgomery->recycleKeyPair(kp3);
	}
}

void MontgomeryTests::checkKnownVector(const char* ec, const char* k, const char* peer, const char* secret)
{
	MontgomeryPrivateKey* priv = (MontgomeryPrivateKey*) montgomery->newPrivateKey();
	priv->setEC(ByteString(ec));
	priv->setK(ByteString(k));

	MontgomeryPublicKey* pub = (MontgomeryPublicKey*) montgomery->newPublicKey();
	pub->setEC(ByteString(ec));
	pub->setA(DERUTIL::raw2Octet(ByteString(peer)));

	SymmetricKey* derived = NULL;
	CPPUNIT_ASSERT(montgomery->deriveKey(&derived, pub, priv));
	CPPUNIT_ASSERT(derived->getKeyBits() == ByteString(secret));

	montgomery->recycleSymmetricKey(derived);
	montgomery->recyclePublicKey(pub);
	montgomery->recyclePrivateKey(priv);
}

// RFC 7748, section 6.1
void MontgomeryTests::testDeriveKnownVectorX25519()
{
	const char* ec = "130a63757276653235353139";
	const char* alicePriv = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
	const char* alicePub = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
	const char* bobPriv = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
	const char* bobPub = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
	const char* shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

	checkKnownVector(ec, alicePriv, bobPub, shared);
	checkKnownVector(ec, bobPriv, alicePub, shared);
}

// RFC 7748, section 6.2
void MontgomeryTests::testDeriveKnownVectorX448()
{
#if Montgomery_HAVE_X448
	const char* ec = "13086375727665343438";
	const char* alicePriv = "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b";
	const char* alicePub = "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0";
	const char* bobPriv = "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d";
	const char* bobPub = "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609";
	const char* shared = "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d";

	checkKnownVector(ec, alicePriv, bobPub, shared);
	checkKnownVector(ec, bobPriv, alicePub, shared);
#endif
}

void MontgomeryTests::testUnsupportedOperations()
{
	MontgomeryParameters* p = new MontgomeryParameters;
	p->setEC(curves[0].name);
	AsymmetricKeyPair* kp;
	CPPUNIT_ASSERT(montgomery->generateKeyPair(&kp, p));
	montgomery->recycleParameters(p);

	// Key agreement keys neither sign nor encrypt
	ByteString data("0102030405");
	ByteString out;
	CPPUNIT_ASSERT(!montgomery->sign(kp->getPrivateKey(), data, out, AsymMech::EDDSA));
	CPPUNIT_ASSERT(!montgomery->verify(kp->getPublicKey(), data, data, AsymMech::EDDSA));
	CPPUNIT_ASSERT(!montgomery->encrypt(kp->getPublicKey(), data, out, AsymMech::RSA_PKCS));
	CPPUNIT_ASSERT(!montgomery->decrypt(kp->getPrivateKey(), data, out, AsymMech::RSA_PKCS));

	// Keys of other algorithms are not accepted for derivation
	AsymmetricAlgorithm* eddsa = CryptoFactory::i()->getAsymmetricAlgorithm(AsymAlgo::EDDSA);
	CPPUNIT_ASSERT(eddsa != NULL);
	ECParameters* ep = new ECParameters;
	ep->setEC(edwardsCurves[0]);
	AsymmetricKeyPair* ekp;
	CPPUNIT_ASSERT(eddsa->generateKeyPair(&ekp, ep));
	SymmetricKey* s = NULL;
	CPPUNIT_ASSERT(!montgomery->deriveKey(&s, ekp->getPublicKey(), kp->getPrivateKey()));
	CPPUNIT_ASSERT(!montgomery->deriveKey(&s, kp->getPublicKey(), ekp->getPrivateKey()));
	eddsa->recycleParameters(ep);
	eddsa->recycleKeyPair(ekp);
	CryptoFactory::i()->recycleAsymmetricAlgorithm(eddsa);

	montgomery->recycleKeyPair(kp);
}
#endif
