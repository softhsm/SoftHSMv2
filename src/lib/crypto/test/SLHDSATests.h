/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 SLHDSATests.h

 Contains test cases to test the SLH-DSA class
 *****************************************************************************/

#ifndef _SOFTHSM_V2_SLHDSATESTS_H
#define _SOFTHSM_V2_SLHDSATESTS_H

#include <cppunit/extensions/HelperMacros.h>
#include "AsymmetricAlgorithm.h"

class SLHDSATests : public CppUnit::TestFixture
{
	CPPUNIT_TEST_SUITE(SLHDSATests);
	CPPUNIT_TEST(testKeyGeneration);
	CPPUNIT_TEST(testSerialisation);
	CPPUNIT_TEST(testInvalidSerialisation);
	CPPUNIT_TEST(testKeyReadersRejectLengths);
	CPPUNIT_TEST(testProviderAliases);
	CPPUNIT_TEST(testParameterSetAvailability);
	CPPUNIT_TEST(testHedgeRngFailure);
	CPPUNIT_TEST(testPKCS8);
	CPPUNIT_TEST(testSigningVerifying);
	CPPUNIT_TEST(testKnownAnswers);
	CPPUNIT_TEST(testPreHashKnownAnswers);
	CPPUNIT_TEST(testSigningVerifyingBadData);

	CPPUNIT_TEST(testSigningVerifyingHedgeAndContext);
	CPPUNIT_TEST(testSigningVerifyingPreHashedBadDigestLength);
	CPPUNIT_TEST(testSigningVerifyingPreHashedDomainMixing);
	CPPUNIT_TEST_SUITE_END();

public:
	SLHDSATests();

	void testKeyGeneration();
	void testSerialisation();
	void testInvalidSerialisation();
	void testKeyReadersRejectLengths();
	void testProviderAliases();
	void testParameterSetAvailability();
	void testHedgeRngFailure();
	void testPKCS8();
	void testSigningVerifying();
	void testKnownAnswers();
	void testPreHashKnownAnswers();
	void testSigningVerifyingBadData();

	void testSigningVerifyingHedgeAndContext();
	void testSigningVerifyingPreHashedBadDigestLength();
	void testSigningVerifyingPreHashedDomainMixing();

	void setUp();
	void tearDown();

private:
	// SLHDSA instance
	AsymmetricAlgorithm* slhdsa;
};

#endif // !_SOFTHSM_V2_SLHDSATESTS_H

