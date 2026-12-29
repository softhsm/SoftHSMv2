/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 MontgomeryTests.h

 Contains test cases to test the Montgomery (X25519/X448) key agreement class
 *****************************************************************************/

#ifndef _SOFTHSM_V2_MONTGOMERYTESTS_H
#define _SOFTHSM_V2_MONTGOMERYTESTS_H

#include <cppunit/extensions/HelperMacros.h>
#include "AsymmetricAlgorithm.h"

class MontgomeryTests : public CppUnit::TestFixture
{
	CPPUNIT_TEST_SUITE(MontgomeryTests);
	CPPUNIT_TEST(testKeyGeneration);
	CPPUNIT_TEST(testCurveChecks);
	CPPUNIT_TEST(testSerialisation);
	CPPUNIT_TEST(testPKCS8);
	CPPUNIT_TEST(testDerivation);
	CPPUNIT_TEST(testRawPublicKeyPoint);
	CPPUNIT_TEST(testDeriveKnownVectorX25519);
	CPPUNIT_TEST(testDeriveKnownVectorX448);
	CPPUNIT_TEST(testDeriveRFC7748Section52);
	CPPUNIT_TEST(testDeriveRFC7748Iterated);
	CPPUNIT_TEST(testPublicValueFromPrivate);
	CPPUNIT_TEST(testNonCanonicalUCoordinate);
	CPPUNIT_TEST(testLowOrderPoints);
	CPPUNIT_TEST(testPKCS8Vectors);
	CPPUNIT_TEST(testPKCS8Malformed);
	CPPUNIT_TEST(testUnsupportedOperations);
	CPPUNIT_TEST_SUITE_END();

public:
	void testKeyGeneration();
	void testCurveChecks();
	void testSerialisation();
	void testPKCS8();
	void testDerivation();
	void testRawPublicKeyPoint();
	void testDeriveKnownVectorX25519();
	void testDeriveKnownVectorX448();
	void testDeriveRFC7748Section52();
	void testDeriveRFC7748Iterated();
	void testPublicValueFromPrivate();
	void testNonCanonicalUCoordinate();
	void testLowOrderPoints();
	void testPKCS8Vectors();
	void testPKCS8Malformed();
	void testUnsupportedOperations();

	void setUp();
	void tearDown();

private:
	// Derive the secret of a private scalar and a peer public value. Returns false when refused.
	bool deriveSecret(const char* ec, const ByteString& k, const ByteString& peer, ByteString& secret);

	// Check the secret of a private scalar and a peer public value, all hex
	void checkKnownVector(const char* ec, const char* k, const char* peer, const char* secret);

	// Montgomery key agreement instance
	AsymmetricAlgorithm* montgomery;
};

#endif // !_SOFTHSM_V2_MONTGOMERYTESTS_H
