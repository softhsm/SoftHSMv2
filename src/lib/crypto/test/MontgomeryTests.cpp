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
#include <string>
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

// X448 comes with Ed448, which Botan 2.X and some OpenSSL-like libraries do not have
#ifdef WITH_ED448
	#define MONTGOMERY_HAVE_X448	1
#else
	#define MONTGOMERY_HAVE_X448	0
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
#if MONTGOMERY_HAVE_X448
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
#if MONTGOMERY_HAVE_X448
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

// PKCS#11 v3.1+ gives the public point as the raw key, v3.0 as a DER octet string of it
void MontgomeryTests::testRawPublicKeyPoint()
{
	for (const Curve& c : curves)
	{
		MontgomeryParameters* p = new MontgomeryParameters;
		p->setEC(c.name);

		AsymmetricKeyPair* kp1;
		AsymmetricKeyPair* kp2;
		CPPUNIT_ASSERT(montgomery->generateKeyPair(&kp1, p));
		CPPUNIT_ASSERT(montgomery->generateKeyPair(&kp2, p));
		montgomery->recycleParameters(p);

		SymmetricKey* expected = NULL;
		CPPUNIT_ASSERT(montgomery->deriveKey(&expected, kp2->getPublicKey(), kp1->getPrivateKey()));

		ByteString raw = DERUTIL::octet2Raw(((MontgomeryPublicKey*) kp2->getPublicKey())->getA());
		CPPUNIT_ASSERT(raw.size() == c.keyLen);

		ByteString points[2] = { raw, DERUTIL::raw2Octet(raw) };
		for (const ByteString& point : points)
		{
			MontgomeryPublicKey* pub = (MontgomeryPublicKey*) montgomery->newPublicKey();
			CPPUNIT_ASSERT(pub != NULL);
			pub->setEC(c.name);
			pub->setA(point);
			CPPUNIT_ASSERT(pub->getOutputLength() == c.keyLen);
			CPPUNIT_ASSERT(pub->getBitLength() == c.keyLen * 8);

			SymmetricKey* secret = NULL;
			CPPUNIT_ASSERT(montgomery->deriveKey(&secret, pub, kp1->getPrivateKey()));
			CPPUNIT_ASSERT(secret->getKeyBits() == expected->getKeyBits());

			montgomery->recycleSymmetricKey(secret);
			montgomery->recyclePublicKey(pub);
		}

		// A point of another size is neither
		MontgomeryPublicKey* pub = (MontgomeryPublicKey*) montgomery->newPublicKey();
		pub->setEC(c.name);
		pub->setA(raw.substr(1));
		SymmetricKey* secret = NULL;
		CPPUNIT_ASSERT(!montgomery->deriveKey(&secret, pub, kp1->getPrivateKey()));
		montgomery->recyclePublicKey(pub);

		montgomery->recycleSymmetricKey(expected);
		montgomery->recycleKeyPair(kp1);
		montgomery->recycleKeyPair(kp2);
	}
}

namespace
{
	const char* const ecX25519 = "130a63757276653235353139";
	const char* const ecX448 = "13086375727665343438";

	// Base points of RFC 7748, section 4.1: u = 9 for X25519 and u = 5 for X448
	const char* const baseX25519 = "0900000000000000000000000000000000000000000000000000000000000000";
	const char* const baseX448 = "0500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

	// Alice's key of RFC 7748, section 6.1
	const char* const alice25519 = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
	const char* const alice25519Pub = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";

	// Alice's key of RFC 7748, section 6.2
	const char* const alice448 = "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b";

	ByteString hex(const std::string& s)
	{
		return ByteString(s.c_str());
	}
}

// Derive the secret of a private scalar and a peer public value. Returns false when refused.
bool MontgomeryTests::deriveSecret(const char* ec, const ByteString& k, const ByteString& peer, ByteString& secret)
{
	MontgomeryPrivateKey* priv = (MontgomeryPrivateKey*) montgomery->newPrivateKey();
	priv->setEC(ByteString(ec));
	priv->setK(k);

	MontgomeryPublicKey* pub = (MontgomeryPublicKey*) montgomery->newPublicKey();
	pub->setEC(ByteString(ec));
	pub->setA(DERUTIL::raw2Octet(peer));

	SymmetricKey* derived = NULL;
	bool ok = montgomery->deriveKey(&derived, pub, priv);
	if (derived != NULL)
	{
		secret = derived->getKeyBits();
		montgomery->recycleSymmetricKey(derived);
	}

	montgomery->recyclePublicKey(pub);
	montgomery->recyclePrivateKey(priv);
	return ok;
}

void MontgomeryTests::checkKnownVector(const char* ec, const char* k, const char* peer, const char* secret)
{
	ByteString derived;
	CPPUNIT_ASSERT(deriveSecret(ec, ByteString(k), ByteString(peer), derived));
	CPPUNIT_ASSERT(derived == ByteString(secret));
}

// RFC 7748, section 5.2: scalar multiplication test vectors. The scalars are
// not clamped by the caller, and the second X25519 u-coordinate has its most
// significant bit set, which has to be ignored.
// Cross-checked with OpenSSL 3.5: openssl pkeyutl -derive
void MontgomeryTests::testDeriveRFC7748Section52()
{
	checkKnownVector(ecX25519,
		"a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
		"e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
		"c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
	checkKnownVector(ecX25519,
		"4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
		"e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
		"95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
#if MONTGOMERY_HAVE_X448
	checkKnownVector(ecX448,
		"3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3",
		"06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086",
		"ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239fe14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f");
	checkKnownVector(ecX448,
		"203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c538345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f",
		"0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db",
		"884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d");
#endif
}

// RFC 7748, section 5.2: the iterated test, starting with k = u = base point
// and continuing with (k, u) = (X(k, u), k). The results after one and a
// thousand iterations are checked, the one million iteration result is left
// out for speed.
void MontgomeryTests::testDeriveRFC7748Iterated()
{
	struct Iterated
	{
		const char* ec;
		const char* base;
		const char* after1;
		const char* after1000;
	};
	const Iterated cases[] = {
		{ ecX25519, baseX25519,
		  "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079",
		  "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51" },
#if MONTGOMERY_HAVE_X448
		{ ecX448, baseX448,
		  "3f482c8a9f19b01e6c46ee9711d9dc14fd4bf67af30765c2ae2b846a4d23a8cd0db897086239492caf350b51f833868b9bc2b3bca9cf4113",
		  "aa3b4749d55b9daf1e5b00288826c467274ce3ebbdd5c17b975e09d4af6c67cf10d087202db88286e2b79fceea3ec353ef54faa26e219f38" },
#endif
	};

	for (const Iterated& c : cases)
	{
		ByteString k(c.base);
		ByteString u(c.base);
		for (int i = 1; i <= 1000; i++)
		{
			ByteString next;
			CPPUNIT_ASSERT(deriveSecret(c.ec, k, u, next));
			u = k;
			k = next;
			if (i == 1) CPPUNIT_ASSERT(k == ByteString(c.after1));
		}
		CPPUNIT_ASSERT(k == ByteString(c.after1000));
	}
}

// RFC 7748, sections 6.1 and 6.2: the public value is the product of the
// private scalar and the base point, so deriving against the base point gives
// the published public keys. Both sides of both exchanges are checked.
void MontgomeryTests::testPublicValueFromPrivate()
{
	struct Pair
	{
		const char* ec;
		const char* base;
		const char* priv;
		const char* pub;
	};
	const Pair pairs[] = {
		{ ecX25519, baseX25519, alice25519, alice25519Pub },
		{ ecX25519, baseX25519,
		  "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
		  "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f" },
#if MONTGOMERY_HAVE_X448
		{ ecX448, baseX448, alice448,
		  "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0" },
		{ ecX448, baseX448,
		  "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d",
		  "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609" },
#endif
	};

	for (const Pair& p : pairs)
	{
		ByteString pub;
		CPPUNIT_ASSERT(deriveSecret(p.ec, ByteString(p.priv), ByteString(p.base), pub));
		CPPUNIT_ASSERT(pub == ByteString(p.pub));
	}
}

// RFC 7748, section 5: u-coordinates that are not in canonical form are
// accepted and processed as if they were reduced. The most significant bit of
// an X25519 u-coordinate is ignored, and values of p and above wrap around:
// 9 + p = 2^255 - 10 has to give the same result as the base point u = 9.
// Cross-checked with OpenSSL 3.5.
void MontgomeryTests::testNonCanonicalUCoordinate()
{
	const char* u[] = {
		baseX25519,
		"0900000000000000000000000000000000000000000000000000000000000080",	// 9, bit 255 set
		"f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",	// 9 + p
		"f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",	// 9 + p, bit 255 set
	};

	for (const char* point : u)
	{
		ByteString secret;
		CPPUNIT_ASSERT(deriveSecret(ecX25519, ByteString(alice25519), ByteString(point), secret));
		CPPUNIT_ASSERT(secret == ByteString(alice25519Pub));
	}
}

// RFC 7748, section 6.1: a peer of small order makes the shared secret all
// zeros, such a secret is refused. u = 0 and u = 1 are of order 4 and 1,
// p - 1 and p reduce to -1 and 0.
void MontgomeryTests::testLowOrderPoints()
{
	struct Case
	{
		const char* ec;
		const char* priv;
		const char* point;
	};
	const Case cases[] = {
		{ ecX25519, alice25519, "0000000000000000000000000000000000000000000000000000000000000000" },
		{ ecX25519, alice25519, "0100000000000000000000000000000000000000000000000000000000000000" },
		{ ecX25519, alice25519, "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" },
		{ ecX25519, alice25519, "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" },
#if MONTGOMERY_HAVE_X448
		{ ecX448, alice448, "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" },
		{ ecX448, alice448, "0100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" },
		{ ecX448, alice448, "fefffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffff" },
		{ ecX448, alice448, "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffff" },
#endif
	};

	for (const Case& c : cases)
	{
		ByteString secret;
		CPPUNIT_ASSERT(!deriveSecret(c.ec, ByteString(c.priv), ByteString(c.point), secret));
		// Nothing is handed out
		CPPUNIT_ASSERT(secret.size() == 0);
	}
}

// RFC 8410, section 7 and RFC 7748, section 6: PrivateKeyInfo of X25519 and
// X448 with the private scalars of the RFC 7748 examples. The private value
// is an OCTET STRING inside an OCTET STRING, the structure is spelled out
// byte by byte. The X25519 one is the DER of
// "MC4CAQAwBQYDK2VuBCIEIHcHbQpzGKV9PBbBclGyZkXfTC+H68CZKrF3+6UduSwq".
void MontgomeryTests::testPKCS8Vectors()
{
	struct Vector
	{
		const char* ec;
		const char* prefix;
		const char* priv;
	};
	const Vector vectors[] = {
		{ ecX25519, "302e020100300506032b656e04220420", alice25519 },
#if MONTGOMERY_HAVE_X448
		{ ecX448, "3046020100300506032b656f043a0438", alice448 },
#endif
	};

	for (const Vector& v : vectors)
	{
		ByteString pkcs8 = hex(std::string(v.prefix) + v.priv);

		MontgomeryPrivateKey* priv = (MontgomeryPrivateKey*) montgomery->newPrivateKey();
		CPPUNIT_ASSERT(priv->PKCS8Decode(pkcs8));
		CPPUNIT_ASSERT(priv->getEC() == ByteString(v.ec));
		CPPUNIT_ASSERT(priv->getK() == ByteString(v.priv));

		// The encoding is byte for byte the one of the RFC
		CPPUNIT_ASSERT(priv->PKCS8Encode() == pkcs8);

		montgomery->recyclePrivateKey(priv);
	}
}

// Wrongly formed PKCS#8 must not decode into a Montgomery key
void MontgomeryTests::testPKCS8Malformed()
{
	const std::string k25519 = alice25519;
	const std::string k448 = alice448;

	std::vector<ByteString> bad;
	// Ed25519 and Ed448 where the X25519 and X448 OIDs belong, with sizes that fit
	bad.push_back(hex("302e020100300506032b657004220420" + k25519));
	bad.push_back(hex("3046020100300506032b6571043a0438" + k448));
	// X25519 and X448 OIDs with the key size of the other curve
	bad.push_back(hex("3046020100300506032b656e043a0438" + k448));
	bad.push_back(hex("302e020100300506032b656f04220420" + k25519));
	// One key byte too few and too many, with the lengths adjusted
	bad.push_back(hex("302d020100300506032b656e0421041f" + k25519.substr(0, 62)));
	bad.push_back(hex("302f020100300506032b656e04230421" + k25519 + "00"));
	// The OID of no key algorithm at all
	bad.push_back(hex("302e020100300506032b656204220420" + k25519));
	// Truncated encodings
	bad.push_back(hex("302e020100300506032b656e04220420" + k25519.substr(0, 60)));
	bad.push_back(hex("302e020100300506032b656e0422"));
	bad.push_back(hex("302e0201"));
	bad.push_back(hex("30"));
	// A complete key followed by more data
	bad.push_back(hex("302e020100300506032b656e04220420" + k25519 + "00"));

	for (const ByteString& b : bad)
	{
		MontgomeryPrivateKey* priv = (MontgomeryPrivateKey*) montgomery->newPrivateKey();
		CPPUNIT_ASSERT(!priv->PKCS8Decode(b));
		montgomery->recyclePrivateKey(priv);
	}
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
#if MONTGOMERY_HAVE_X448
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
