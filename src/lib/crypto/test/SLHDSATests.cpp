/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 SLHDSATests.cpp

 Contains test cases to test the SLH-DSA class
 *****************************************************************************/

#include <stdlib.h>
#include <string>
#include <utility>
#include <vector>
#include <cppunit/extensions/HelperMacros.h>
#include "SLHDSATests.h"
#include "CryptoFactory.h"
#include "RNG.h"
#include "AsymmetricKeyPair.h"
#include "AsymmetricAlgorithm.h"
#ifdef WITH_SLH_DSA
// testHedgeRngFailure makes the RNG fail with the deprecated RAND_METHOD
#define OPENSSL_SUPPRESS_DEPRECATED
#include "SLHDSAMechanismParam.h"
#include "SLHDSAParameters.h"
#include "SLHDSAPublicKey.h"
#include "SLHDSAPrivateKey.h"
#include "SLHDSAUtil.h"
#include "SessionObject.h"
#include "OSSLSLHDSAPublicKey.h"
#include "OSSLSLHDSAPrivateKey.h"
#include "OSSLUtil.h"
#include "SLHDSAKAT.h"
#include <openssl/rand.h>
#include <openssl/randerr.h>
#include <openssl/err.h>
#include <openssl/evperr.h>
#include <cstdint>

CPPUNIT_TEST_SUITE_REGISTRATION(SLHDSATests);

static const std::vector<unsigned long> allParameterSets =
{
	CKP_SLH_DSA_SHA2_128S, CKP_SLH_DSA_SHAKE_128S, CKP_SLH_DSA_SHA2_128F, CKP_SLH_DSA_SHAKE_128F, CKP_SLH_DSA_SHA2_192S, CKP_SLH_DSA_SHAKE_192S, CKP_SLH_DSA_SHA2_192F, CKP_SLH_DSA_SHAKE_192F, CKP_SLH_DSA_SHA2_256S, CKP_SLH_DSA_SHAKE_256S, CKP_SLH_DSA_SHA2_256F, CKP_SLH_DSA_SHAKE_256F
};

// Pre-hash functions that PKCS#11 supports for HashSLH-DSA.
static const std::vector<CK_MECHANISM_TYPE> allPreHashFunctions =
{
	CKM_SHA256, CKM_SHA384, CKM_SHA512, CKM_SHA224, CKM_SHA512_224, CKM_SHA512_256, CKM_SHA3_224, CKM_SHA3_256, CKM_SHA3_384, CKM_SHA3_512
};

/** Generate an SLH-DSA key pair for the given parameter set. */
static AsymmetricKeyPair* generateKeyPair(AsymmetricAlgorithm* slhdsa, unsigned long parameterSet)
{
	SLHDSAParameters parameters;
	parameters.setParameterSet(parameterSet);
	AsymmetricKeyPair* kp = NULL;
	CPPUNIT_ASSERT(slhdsa->generateKeyPair(&kp, &parameters));
	CPPUNIT_ASSERT(kp != NULL);
	return kp;
}

/** Generate random bytes for use as a message/digest/context. */
static ByteString getRandomData(size_t length)
{
	ByteString data;
	RNG* rng = CryptoFactory::i()->getRNG();
	CPPUNIT_ASSERT(rng != NULL);
	CPPUNIT_ASSERT(rng->generateRandom(data, length));
	return data;
}

/** Build the given HashSLH-DSA parameters for testing */
static SLHDSAMechanismParam getPreHashParam(Hedge::Type hedgeType, CK_MECHANISM_TYPE hashFunction,
	const ByteString& context = ByteString())
{
	SLHDSAMechanismParam params(hedgeType, context);
	CPPUNIT_ASSERT_EQUAL((CK_RV) CKR_OK,
		SLHDSAUtil::setHashOid(hashFunction, &params.hashOid, &params.hashDigestLen));
	return params;
}

/** Generate data to sign with for an SLH-DSA test case */
static ByteString getDataToSign(const SLHDSAMechanismParam* params)
{
	// For HashSLH-DSA, the digest to sign is of the pre-hash function's length.
	if (params != NULL && params->hashOid.size() > 0)
	{
		return getRandomData(params->hashDigestLen);
	}
	return getRandomData(567);
}

/** Construct a string representation of the SLH-DSA parameters used by a test, for use in assertions. */
static std::string getTestCaseName(const SLHDSAMechanismParam* params)
{
	if (params == NULL)
	{
		return "no parameters";
	}
	static const char* const hedgeNames[] = { "HEDGE_PREFERRED", "HEDGE_REQUIRED", "DETERMINISTIC_REQUIRED" };
	std::string description = std::string(hedgeNames[params->hedgeType]) + ", " +
		std::to_string(params->additionalContext.size()) + "-byte context";
	if (params->hashOid.size() > 0)
	{
		description += ", pre-hash OID " + params->hashOid.hex_str();
	}
	return description;
}

/** Sign random data with the given parameters and check that the signature verifies. */
static void checkSignVerify(AsymmetricAlgorithm* slhdsa, AsymmetricKeyPair* kp, const SLHDSAMechanismParam* params,
	const std::string& keyName)
{
	const std::string message = keyName + ", " + getTestCaseName(params);
	const ByteString data = getDataToSign(params);
	ByteString sig;
	CPPUNIT_ASSERT_MESSAGE(message, slhdsa->sign(kp->getPrivateKey(), data, sig, AsymMech::SLHDSA, params));
	CPPUNIT_ASSERT_MESSAGE(message, slhdsa->verify(kp->getPublicKey(), data, sig, AsymMech::SLHDSA, params));
}

/** Check that a corrupted signature, or a valid signature over corrupted data, fails verification. */
static void checkBadData(AsymmetricAlgorithm* slhdsa, const SLHDSAMechanismParam* params)
{
	AsymmetricKeyPair* kp = generateKeyPair(slhdsa, CKP_SLH_DSA_SHA2_128S);
	const std::string message = getTestCaseName(params);
	ByteString data = getDataToSign(params);
	ByteString sig;
	CPPUNIT_ASSERT_MESSAGE(message, slhdsa->sign(kp->getPrivateKey(), data, sig, AsymMech::SLHDSA, params));

	// Corrupt the signature, so verification should fail.
	sig[0] ^= 0xA5;
	CPPUNIT_ASSERT_MESSAGE(message, !slhdsa->verify(kp->getPublicKey(), data, sig, AsymMech::SLHDSA, params));

	// Restore the signature, and corrupt the data, so verification should fail.
	sig[0] ^= 0xA5;
	data[0] ^= 0xA5;
	CPPUNIT_ASSERT_MESSAGE(message, !slhdsa->verify(kp->getPublicKey(), data, sig, AsymMech::SLHDSA, params));

	slhdsa->recycleKeyPair(kp);
}

SLHDSATests::SLHDSATests() : slhdsa(NULL)
{
}

/** Create the SLH-DSA algorithm instance used by each test. */
void SLHDSATests::setUp()
{
	slhdsa = NULL;

	slhdsa = CryptoFactory::i()->getAsymmetricAlgorithm(AsymAlgo::SLHDSA);

	// Check the SLHDSA object
	CPPUNIT_ASSERT(slhdsa != NULL);
}

/** Recycle the SLH-DSA algorithm instance and flush test output. */
void SLHDSATests::tearDown()
{
	if (slhdsa != NULL)
	{
		CryptoFactory::i()->recycleAsymmetricAlgorithm(slhdsa);
	}

	fflush(stdout);
}

/** Recheck provider properties on every availability query without leaving fetch errors behind. */
void SLHDSATests::testParameterSetAvailability()
{
	CPPUNIT_ASSERT(!SLHDSAUtil::isParameterSetAvailable(0));
	for (const unsigned long parameterSet : allParameterSets)
		CPPUNIT_ASSERT(SLHDSAUtil::isParameterSetAvailable(parameterSet));

	char* properties = EVP_get1_default_properties(NULL);
	CPPUNIT_ASSERT(properties != NULL);
	ERR_clear_error();
	int configured = EVP_set_default_properties(NULL, "provider=softhsm-test-missing-provider");
	bool unavailable = !SLHDSAUtil::isParameterSetAvailable(CKP_SLH_DSA_SHA2_128F);
	unsigned long error = ERR_peek_error();
	int restored = EVP_set_default_properties(NULL, properties);
	OPENSSL_free(properties);
	bool availableAgain = SLHDSAUtil::isParameterSetAvailable(CKP_SLH_DSA_SHA2_128F);
	CPPUNIT_ASSERT_EQUAL(1, configured);
	CPPUNIT_ASSERT_EQUAL(1, restored);
	CPPUNIT_ASSERT(unavailable);
	CPPUNIT_ASSERT_EQUAL(0UL, error);
	CPPUNIT_ASSERT(availableAgain);
}

/** Generate keys for every supported SLH-DSA parameter set. */
void SLHDSATests::testKeyGeneration()
{
	for (const unsigned long parameterSet : allParameterSets)
	{
		// Set domain parameters
		SLHDSAParameters *p = new SLHDSAParameters();
		p->setParameterSet(parameterSet);

		// Generate key-pair
		AsymmetricKeyPair *kp;
		CPPUNIT_ASSERT(slhdsa->generateKeyPair(&kp, p));

		SLHDSAPublicKey *pub = (SLHDSAPublicKey *)kp->getPublicKey();
		SLHDSAPrivateKey *priv = (SLHDSAPrivateKey *)kp->getPrivateKey();

		CPPUNIT_ASSERT(pub->getParameterSet() == parameterSet);
		CPPUNIT_ASSERT(priv->getParameterSet() == parameterSet);

		slhdsa->recycleParameters(p);
		slhdsa->recycleKeyPair(kp);
	}
}

/** Round-trip SLH-DSA parameters and key pairs through their serialized representation. */
void SLHDSATests::testSerialisation()
{
	for (const unsigned long parameterSet : allParameterSets)
	{
		// Get domain parameters
		SLHDSAParameters *p = new SLHDSAParameters();
		p->setParameterSet(parameterSet);

		// Serialise the parameters
		ByteString serialisedParams = p->serialise();

		// Deserialise the parameters
		AsymmetricParameters *dSLHDSA;

		CPPUNIT_ASSERT(slhdsa->reconstructParameters(&dSLHDSA, serialisedParams));

		CPPUNIT_ASSERT(dSLHDSA->areOfType(SLHDSAParameters::type));

		SLHDSAParameters *ddSLHDSA = (SLHDSAParameters *)dSLHDSA;

		CPPUNIT_ASSERT(p->getParameterSet() == ddSLHDSA->getParameterSet());

		// Generate a key-pair
		AsymmetricKeyPair *kp;

		CPPUNIT_ASSERT(slhdsa->generateKeyPair(&kp, dSLHDSA));


		// Serialise the key-pair
		ByteString serialisedKP = kp->serialise();

		// Deserialise the key-pair

		AsymmetricKeyPair *dKP;

		CPPUNIT_ASSERT(slhdsa->reconstructKeyPair(&dKP, serialisedKP));

		// Check the deserialised key-pair
		SLHDSAPrivateKey *privKey = (SLHDSAPrivateKey *)kp->getPrivateKey();
		SLHDSAPublicKey *pubKey = (SLHDSAPublicKey *)kp->getPublicKey();

		SLHDSAPrivateKey *dPrivKey = (SLHDSAPrivateKey *)dKP->getPrivateKey();
		SLHDSAPublicKey *dPubKey = (SLHDSAPublicKey *)dKP->getPublicKey();

		CPPUNIT_ASSERT(privKey->getParameterSet() == dPrivKey->getParameterSet());
		CPPUNIT_ASSERT(privKey->getValue() == dPrivKey->getValue());

		CPPUNIT_ASSERT(pubKey->getParameterSet() == dPubKey->getParameterSet());
		CPPUNIT_ASSERT(pubKey->getValue() == dPubKey->getValue());

		slhdsa->recycleParameters(p);
		slhdsa->recycleParameters(dSLHDSA);
		slhdsa->recycleKeyPair(kp);
		slhdsa->recycleKeyPair(dKP);
	}
}

/** Round-trip SLH-DSA private keys through PKCS#8 encoding. */
void SLHDSATests::testPKCS8()
{
	for (const unsigned long parameterSet : allParameterSets)
	{
		// Get domain parameters
		SLHDSAParameters *p = new SLHDSAParameters();
		p->setParameterSet(parameterSet);

		// Generate a key-pair
		AsymmetricKeyPair *kp;

		CPPUNIT_ASSERT(slhdsa->generateKeyPair(&kp, p));
		CPPUNIT_ASSERT(kp != NULL);

		SLHDSAPrivateKey *priv = (SLHDSAPrivateKey *)kp->getPrivateKey();
		CPPUNIT_ASSERT(priv != NULL);

		SLHDSAPublicKey *pub = (SLHDSAPublicKey *)kp->getPublicKey();
		CPPUNIT_ASSERT(pub != NULL);

		// Encode and decode the private key
		ByteString pkcs8 = priv->PKCS8Encode();
		CPPUNIT_ASSERT(pkcs8.size() != 0);

		SLHDSAPrivateKey *dPriv = (SLHDSAPrivateKey *)slhdsa->newPrivateKey();
		CPPUNIT_ASSERT(dPriv != NULL);

		CPPUNIT_ASSERT(dPriv->PKCS8Decode(pkcs8));

		CPPUNIT_ASSERT(priv->getParameterSet() == dPriv->getParameterSet());
		CPPUNIT_ASSERT(priv->getValue() == dPriv->getValue());

		slhdsa->recycleParameters(p);
		slhdsa->recyclePrivateKey(dPriv);
		slhdsa->recycleKeyPair(kp);
	}
}

/** Match independent NIST signatures and verify them with their nonempty contexts. */
void SLHDSATests::testKnownAnswers()
{
	for (const SLHDSAKnownAnswer& vector : slhdsaKnownAnswers)
	{
		OSSLSLHDSAPrivateKey privateKey;
		OSSLSLHDSAPublicKey publicKey;
		privateKey.setParameterSet(vector.parameterSet);
		privateKey.setValue(ByteString(vector.privateKey));
		publicKey.setParameterSet(vector.parameterSet);
		publicKey.setValue(ByteString(vector.publicKey));
		SLHDSAMechanismParam parameters;
		parameters.hedgeType = Hedge::DETERMINISTIC_REQUIRED;
		parameters.additionalContext = ByteString(vector.context);
		ByteString message(vector.message), expected(vector.signature), actual;
		CPPUNIT_ASSERT(slhdsa->sign(&privateKey, message, actual, AsymMech::SLHDSA, &parameters));
		CPPUNIT_ASSERT(actual == expected);
		CPPUNIT_ASSERT(slhdsa->verify(&publicKey, message, expected, AsymMech::SLHDSA, &parameters));
		parameters.additionalContext[0] ^= 1;
		CPPUNIT_ASSERT(!slhdsa->verify(&publicKey, message, expected, AsymMech::SLHDSA, &parameters));
	}
}

/** Match independent NIST signatures, which also checks the pre-hash OIDs. */
void SLHDSATests::testPreHashKnownAnswers()
{
	for (const HashSLHDSAKnownAnswer& vector : hashSlhdsaKnownAnswers)
	{
		OSSLSLHDSAPrivateKey privateKey;
		OSSLSLHDSAPublicKey publicKey;
		privateKey.setParameterSet(vector.parameterSet);
		privateKey.setValue(ByteString(vector.privateKey));
		publicKey.setParameterSet(vector.parameterSet);
		publicKey.setValue(ByteString(vector.publicKey));

		HashAlgorithm* hash = CryptoFactory::i()->getHashAlgorithm(vector.preHashAlgorithm);
		CPPUNIT_ASSERT(hash != NULL);
		ByteString digest;
		CPPUNIT_ASSERT(hash->hashInit());
		CPPUNIT_ASSERT(hash->hashUpdate(ByteString(vector.message)));
		CPPUNIT_ASSERT(hash->hashFinal(digest));
		CryptoFactory::i()->recycleHashAlgorithm(hash);

		SLHDSAMechanismParam parameters = getPreHashParam(Hedge::DETERMINISTIC_REQUIRED,
			vector.preHashMechanism, ByteString(vector.context));
		CPPUNIT_ASSERT_EQUAL(parameters.hashDigestLen, digest.size());

		ByteString expected(vector.signature), actual;
		CPPUNIT_ASSERT(slhdsa->sign(&privateKey, digest, actual, AsymMech::SLHDSA, &parameters));
		CPPUNIT_ASSERT(actual == expected);
		CPPUNIT_ASSERT(slhdsa->verify(&publicKey, digest, expected, AsymMech::SLHDSA, &parameters));
		parameters.additionalContext[0] ^= 1;
		CPPUNIT_ASSERT(!slhdsa->verify(&publicKey, digest, expected, AsymMech::SLHDSA, &parameters));
	}
}

/** Sign and verify random data for every supported SLH-DSA parameter set. For HashSLH-DSA, every pre-hash function is tested with one fast parameter set. */
void SLHDSATests::testSigningVerifying()
{
	for (const unsigned long parameterSet : allParameterSets)
	{
		AsymmetricKeyPair* kp = generateKeyPair(slhdsa, parameterSet);
		const std::string keyName = OSSL::slhdsaParameterSet2Name(parameterSet);
		checkSignVerify(slhdsa, kp, NULL, keyName);
		// Test every pre-hash on just one fast set, since it only changes the encoded message.
		const std::vector<CK_MECHANISM_TYPE> preHashFunctionsForTesting = parameterSet == CKP_SLH_DSA_SHA2_128F ?
			allPreHashFunctions : std::vector<CK_MECHANISM_TYPE>{ CKM_SHA256 };
		for (const CK_MECHANISM_TYPE hashFunction : preHashFunctionsForTesting)
		{
			const SLHDSAMechanismParam params = getPreHashParam(Hedge::HEDGE_PREFERRED, hashFunction);
			checkSignVerify(slhdsa, kp, &params, keyName);
		}
		slhdsa->recycleKeyPair(kp);
	}
}

/** Check corrupted signatures & messages fail verification, for both pure SLH-DSA and HashSLH-DSA. */
void SLHDSATests::testSigningVerifyingBadData()
{
	checkBadData(slhdsa, NULL);
	const SLHDSAMechanismParam params = getPreHashParam(Hedge::HEDGE_PREFERRED, CKM_SHA256);
	checkBadData(slhdsa, &params);
}

/** Sign and verify with every hedge type and a mix of context lengths. Check that deterministic signatures repeat and contexts that are too long are rejected. */
void SLHDSATests::testSigningVerifyingHedgeAndContext()
{
	AsymmetricKeyPair* kp = generateKeyPair(slhdsa, CKP_SLH_DSA_SHA2_128S);
	const Hedge::Type hedgeTypes[] = { Hedge::HEDGE_PREFERRED, Hedge::HEDGE_REQUIRED, Hedge::DETERMINISTIC_REQUIRED };
	const size_t contextLengths[] = { 0, 16, 255, 256 };
	for (const bool preHashed : { false, true })
	{
		for (const Hedge::Type hedgeType : hedgeTypes)
		{
			for (const size_t contextLength : contextLengths)
			{
				const ByteString context = getRandomData(contextLength);
				const SLHDSAMechanismParam params = preHashed ?
					getPreHashParam(hedgeType, CKM_SHA256, context) : SLHDSAMechanismParam(hedgeType, context);
				const ByteString data = getDataToSign(&params);
				const std::string message = getTestCaseName(&params);
				ByteString sig;
				if (contextLength > 255)
				{
					CPPUNIT_ASSERT_MESSAGE(message, !slhdsa->sign(kp->getPrivateKey(), data, sig, AsymMech::SLHDSA, &params));
					continue;
				}
				CPPUNIT_ASSERT_MESSAGE(message, slhdsa->sign(kp->getPrivateKey(), data, sig, AsymMech::SLHDSA, &params));
				CPPUNIT_ASSERT_MESSAGE(message, slhdsa->verify(kp->getPublicKey(), data, sig, AsymMech::SLHDSA, &params));
				if (hedgeType == Hedge::DETERMINISTIC_REQUIRED)
				{
					ByteString second_sig;
					CPPUNIT_ASSERT_MESSAGE(message, slhdsa->sign(kp->getPrivateKey(), data, second_sig, AsymMech::SLHDSA, &params));
					CPPUNIT_ASSERT_MESSAGE(message, second_sig == sig);
				}
			}
		}
	}
	slhdsa->recycleKeyPair(kp);
}


/** Reject oversized parameter identifiers and malformed serialized raw-key lengths. */
void SLHDSATests::testInvalidSerialisation()
{
	for (unsigned long parameterSet : allParameterSets)
	{
		SLHDSAParameters parameters;
		SLHDSAPublicKey publicKey;
		OSSLSLHDSAPrivateKey privateKey;
		for (uint64_t id : {uint64_t(parameterSet), (uint64_t(1) << 32) | parameterSet, UINT64_MAX})
		{
			unsigned char bigEndian[8];
			for (size_t i = 0; i < 8; ++i) bigEndian[7-i] = (id >> (8*i)) & 0xff;
			ByteString encodedId(bigEndian, sizeof(bigEndian));
			CPPUNIT_ASSERT_EQUAL(id == parameterSet, parameters.deserialise(encodedId));
			for (int delta : {-1, 0, 1})
			{
				ByteString value;
				value.resize(SLHDSAParameters::publicKeyLength(parameterSet) + delta);
				ByteString serialised = value.serialise() + encodedId.serialise();
				CPPUNIT_ASSERT_EQUAL(id == parameterSet && delta == 0, publicKey.deserialise(serialised));
				value.resize(SLHDSAParameters::privateKeyLength(parameterSet) + delta);
				serialised = value.serialise() + encodedId.serialise();
				CPPUNIT_ASSERT_EQUAL(id == parameterSet && delta == 0, privateKey.deserialise(serialised));
			}
		}
	}
}

/** Check that both key readers enforce raw lengths for all SLH-DSA parameter sets. */
void SLHDSATests::testKeyReadersRejectLengths()
{
	Token token;
	SessionObject object(NULL, 0, 0);
	SLHDSAPublicKey publicKey;
	OSSLSLHDSAPrivateKey privateKey;
	CPPUNIT_ASSERT(object.setAttribute(CKA_PRIVATE, false));
	for (unsigned long parameterSet : allParameterSets)
	{
		CPPUNIT_ASSERT(object.setAttribute(CKA_PARAMETER_SET, parameterSet));
		for (int delta : {-1, 0, 1})
		{
			ByteString value;
			value.resize(SLHDSAParameters::publicKeyLength(parameterSet) + delta);
			CPPUNIT_ASSERT(object.setAttribute(CKA_VALUE, value));
			CPPUNIT_ASSERT_EQUAL(CK_RV(delta == 0 ? CKR_OK : CKR_ATTRIBUTE_VALUE_INVALID),
				SLHDSAUtil::getSLHDSAPublicKey(&publicKey, &token, &object));
			value.resize(SLHDSAParameters::privateKeyLength(parameterSet) + delta);
			CPPUNIT_ASSERT(object.setAttribute(CKA_VALUE, value));
			CPPUNIT_ASSERT_EQUAL(CK_RV(delta == 0 ? CKR_OK : CKR_ATTRIBUTE_VALUE_INVALID),
				SLHDSAUtil::getSLHDSAPrivateKey(&privateKey, &token, &object));
		}
	}
}

/** Accept provider OID aliases and reject available non-SLH-DSA key types. */
void SLHDSATests::testProviderAliases()
{
	OSSLSLHDSAPublicKey publicKey;
	OSSLSLHDSAPrivateKey privateKey;
	for (unsigned long parameterSet : allParameterSets)
	{
		// Use the provider's OID alias to create the key.
		const ASN1_OBJECT* oid = OBJ_nid2obj(OBJ_ln2nid(OSSL::slhdsaParameterSet2Name(parameterSet)));
		char alias[80];
		CPPUNIT_ASSERT(OBJ_obj2txt(alias, sizeof(alias), oid, 1) > 0);
		EVP_PKEY* key = EVP_PKEY_Q_keygen(NULL, NULL, alias);
		CPPUNIT_ASSERT(key != NULL);
		CPPUNIT_ASSERT(publicKey.setFromOSSL(key));
		CPPUNIT_ASSERT(privateKey.setFromOSSL(key));
		CPPUNIT_ASSERT_EQUAL(parameterSet, publicKey.getParameterSet());
		CPPUNIT_ASSERT_EQUAL(parameterSet, privateKey.getParameterSet());
		EVP_PKEY_free(key);
	}
	// RSA generation is optional in a provider configuration supporting SLH-DSA.
	EVP_PKEY_CTX* rsa = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
	if (rsa != NULL && EVP_PKEY_keygen_init(rsa) > 0)
	{
		EVP_PKEY* key = NULL;
		CPPUNIT_ASSERT(EVP_PKEY_generate(rsa, &key) > 0);
		CPPUNIT_ASSERT(key != NULL);
		CPPUNIT_ASSERT(!publicKey.setFromOSSL(key));
		CPPUNIT_ASSERT(!privateKey.setFromOSSL(key));
		EVP_PKEY_free(key);
	}
	EVP_PKEY_CTX_free(rsa);
	ERR_clear_error();
}

#ifndef OPENSSL_NO_DEPRECATED_3_0
namespace {
int rngFailureLibrary;
int rngFailureReason;
int rngFailureCalls;
int failSLHRandomBytes(unsigned char*, int)
{
	++rngFailureCalls;
	ERR_raise(rngFailureLibrary, rngFailureReason);
	return 0;
}
struct RestoreRandomMethod {
	const RAND_METHOD* method;
	RestoreRandomMethod() : method(RAND_get_rand_method()) {}
	~RestoreRandomMethod() { RAND_set_rand_method(method); ERR_clear_error(); }
};
}
#endif

/** Check deterministic fallback only for RNG failures under preferred hedging, for both pure SLH-DSA and HashSLH-DSA. */
void SLHDSATests::testHedgeRngFailure()
{
#ifndef OPENSSL_NO_DEPRECATED_3_0
	SLHDSAParameters parameters;
	parameters.setParameterSet(CKP_SLH_DSA_SHA2_128F);
	AsymmetricKeyPair* pair = NULL;
	CPPUNIT_ASSERT(slhdsa->generateKeyPair(&pair, &parameters));
	const SLHDSAMechanismParam pure(Hedge::HEDGE_PREFERRED, ByteString("aabbcc"));
	const SLHDSAMechanismParam preHash = getPreHashParam(Hedge::HEDGE_PREFERRED, CKM_SHA256, ByteString("aabbcc"));
	for (const SLHDSAMechanismParam* params : { &pure, &preHash })
	{
		const ByteString message = getDataToSign(params);
		SLHDSAMechanismParam preferred = *params;
		preferred.hedgeType = Hedge::HEDGE_PREFERRED;
		SLHDSAMechanismParam deterministic = preferred;
		deterministic.hedgeType = Hedge::DETERMINISTIC_REQUIRED;
		SLHDSAMechanismParam required = preferred;
		required.hedgeType = Hedge::HEDGE_REQUIRED;
		const std::string caseName = getTestCaseName(&preferred);
		ByteString expected, actual;
		CPPUNIT_ASSERT(slhdsa->sign(pair->getPrivateKey(), message, expected, AsymMech::SLHDSA, &deterministic));
		RestoreRandomMethod restore;
		RAND_METHOD failing = *restore.method;
		failing.bytes = failSLHRandomBytes;
		CPPUNIT_ASSERT_EQUAL(1, RAND_set_rand_method(&failing));
		for (int library : {ERR_LIB_RAND, ERR_LIB_EVP})
		{
			rngFailureLibrary = library;
			rngFailureReason = library == ERR_LIB_RAND ? RAND_R_ERROR_INSTANTIATING_DRBG : EVP_R_GENERATE_ERROR;
			rngFailureCalls = 0;
			const std::string libraryCaseName = caseName + ", " + (library == ERR_LIB_RAND ? "ERR_LIB_RAND" : "ERR_LIB_EVP");
			CPPUNIT_ASSERT_MESSAGE(libraryCaseName, slhdsa->sign(pair->getPrivateKey(), message, actual, AsymMech::SLHDSA, &preferred));
			CPPUNIT_ASSERT_MESSAGE(libraryCaseName, rngFailureCalls > 0);
			CPPUNIT_ASSERT_MESSAGE(libraryCaseName, actual == expected);
			CPPUNIT_ASSERT_MESSAGE(libraryCaseName, slhdsa->verify(pair->getPublicKey(), message, actual, AsymMech::SLHDSA, &preferred));
			CPPUNIT_ASSERT_MESSAGE(libraryCaseName, !slhdsa->sign(pair->getPrivateKey(), message, actual, AsymMech::SLHDSA, &required));
			// Signing without parameters is pure SLH-DSA with preferred hedging.
			if (preferred.hashOid.size() == 0)
			{
				CPPUNIT_ASSERT_MESSAGE(libraryCaseName, slhdsa->sign(pair->getPrivateKey(), message, actual, AsymMech::SLHDSA, NULL));
				CPPUNIT_ASSERT_MESSAGE(libraryCaseName, slhdsa->verify(pair->getPublicKey(), message, actual, AsymMech::SLHDSA, NULL));
			}
		}
		// Unrelated provider errors must keep following the signing error path.
		rngFailureLibrary = ERR_LIB_EVP;
		rngFailureReason = EVP_R_INVALID_OPERATION;
		CPPUNIT_ASSERT_MESSAGE(caseName, !slhdsa->sign(pair->getPrivateKey(), message, actual, AsymMech::SLHDSA, &preferred));
	}
	slhdsa->recycleKeyPair(pair);
#endif
}

/** Check that HashSLH-DSA digests with lengths that do not match the pre-hash function are rejected. */
void SLHDSATests::testSigningVerifyingPreHashedBadDigestLength()
{
	AsymmetricKeyPair* kp = generateKeyPair(slhdsa, CKP_SLH_DSA_SHA2_128S);
	const SLHDSAMechanismParam params = getPreHashParam(Hedge::HEDGE_PREFERRED, CKM_SHA256);
	const size_t digestLen = params.hashDigestLen;
	ByteString sig;
	CPPUNIT_ASSERT(!slhdsa->sign(kp->getPrivateKey(), getRandomData(digestLen - 1), sig, AsymMech::SLHDSA, &params));
	CPPUNIT_ASSERT(!slhdsa->sign(kp->getPrivateKey(), getRandomData(digestLen + 1), sig, AsymMech::SLHDSA, &params));

	const ByteString digest = getRandomData(digestLen);
	CPPUNIT_ASSERT(slhdsa->sign(kp->getPrivateKey(), digest, sig, AsymMech::SLHDSA, &params));
	const ByteString shortDigest(digest.const_byte_str(), digestLen - 1);
	ByteString longDigest = digest;
	longDigest += 0xA5;
	CPPUNIT_ASSERT(!slhdsa->verify(kp->getPublicKey(), shortDigest, sig, AsymMech::SLHDSA, &params));
	CPPUNIT_ASSERT(!slhdsa->verify(kp->getPublicKey(), longDigest, sig, AsymMech::SLHDSA, &params));
	CPPUNIT_ASSERT(slhdsa->verify(kp->getPublicKey(), digest, sig, AsymMech::SLHDSA, &params));

	slhdsa->recycleKeyPair(kp);
}

/** Check that pure SLH-DSA and HashSLH-DSA signatures do not verify under the other mode. */
void SLHDSATests::testSigningVerifyingPreHashedDomainMixing()
{
	AsymmetricKeyPair* kp = generateKeyPair(slhdsa, CKP_SLH_DSA_SHA2_128S);
	const SLHDSAMechanismParam pureParams(Hedge::HEDGE_PREFERRED);
	const SLHDSAMechanismParam hashParams = getPreHashParam(Hedge::HEDGE_PREFERRED, CKM_SHA256);
	const ByteString data = getRandomData(hashParams.hashDigestLen);
	ByteString sig;

	CPPUNIT_ASSERT(slhdsa->sign(kp->getPrivateKey(), data, sig, AsymMech::SLHDSA, &pureParams));
	CPPUNIT_ASSERT(!slhdsa->verify(kp->getPublicKey(), data, sig, AsymMech::SLHDSA, &hashParams));

	CPPUNIT_ASSERT(slhdsa->sign(kp->getPrivateKey(), data, sig, AsymMech::SLHDSA, &hashParams));
	CPPUNIT_ASSERT(!slhdsa->verify(kp->getPublicKey(), data, sig, AsymMech::SLHDSA, &pureParams));

	slhdsa->recycleKeyPair(kp);
}
#endif
