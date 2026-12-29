/*
 * Copyright (c) 2014 SURFnet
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
 DeriveTests.h

 Contains test cases to C_DeriveKey
 *****************************************************************************/

#ifndef _SOFTHSM_V2_DERIVETESTS_H
#define _SOFTHSM_V2_DERIVETESTS_H

#include "TestsBase.h"
#include <cppunit/extensions/HelperMacros.h>
#include <vector>

class DeriveTests : public TestsBase
{
	CPPUNIT_TEST_SUITE(DeriveTests);
	CPPUNIT_TEST(testDhDerive);
#ifdef WITH_ECC
	CPPUNIT_TEST(testEcdsaDerive);
#endif
#ifdef WITH_EDDSA
	CPPUNIT_TEST_PARAMETERIZED(testMontgomeryKeyGen, {"X25519", "X448"});
	CPPUNIT_TEST_PARAMETERIZED(testMontgomeryDerive, {"X25519", "X448"});
	CPPUNIT_TEST_PARAMETERIZED(testMontgomeryDeriveKnownAnswer, {"X25519", "X448"});
	CPPUNIT_TEST_PARAMETERIZED(testMontgomeryCreateObjectValidation, {"X25519", "X448"});
	CPPUNIT_TEST_PARAMETERIZED(testMontgomeryUnsupportedUses, {"X25519", "X448"});
	CPPUNIT_TEST_PARAMETERIZED(testMontgomeryCurveChecks, {"X25519", "X448"});
	CPPUNIT_TEST_PARAMETERIZED(testMontgomeryTokenPersistence, {"X25519", "X448"});
	CPPUNIT_TEST_PARAMETERIZED(testMontgomeryDeriveValueLen, {"X25519", "X448"});
	CPPUNIT_TEST_PARAMETERIZED(testMontgomeryUnwrapPaddedPkcs8, {"X25519", "X448"});
	CPPUNIT_TEST(testMontgomeryX448Unsupported);
	CPPUNIT_TEST_PARAMETERIZED(testMontgomeryWrapUnwrap, {"X25519", "X448"});
	CPPUNIT_TEST_PARAMETERIZED(testMontgomeryDeriveRFC7748, {"X25519", "X448"});
	CPPUNIT_TEST_PARAMETERIZED(testMontgomeryWrapKnownAnswer, {"X25519", "X448"});
	CPPUNIT_TEST_PARAMETERIZED(testMontgomeryUnwrapAttributes, {"X25519", "X448"});
	CPPUNIT_TEST_PARAMETERIZED(testMontgomeryWrapUnwrapNegative, {"X25519", "X448"});
	CPPUNIT_TEST_PARAMETERIZED(testMontgomeryWrapRSA, {"X25519", "X448"});
	CPPUNIT_TEST_PARAMETERIZED(testLegacyEdwardsDerive, {"X25519", "X448"});
#endif
	CPPUNIT_TEST(testSymDerive);
	CPPUNIT_TEST(testMiscDerivations);
	CPPUNIT_TEST(testConcatenateBaseAndKeyChecks);
	CPPUNIT_TEST_SUITE_END();

public:
	void testDhDerive();
#ifdef WITH_ECC
	void testEcdsaDerive();
#endif
#ifdef WITH_EDDSA
	void testMontgomeryKeyGen(const char* alg);
	void testMontgomeryDerive(const char* alg);
	void testMontgomeryDeriveKnownAnswer(const char* alg);
	void testMontgomeryCreateObjectValidation(const char* alg);
	void testMontgomeryUnsupportedUses(const char* alg);
	void testMontgomeryCurveChecks(const char* alg);
	void testMontgomeryTokenPersistence(const char* alg);
	void testMontgomeryDeriveValueLen(const char* alg);
	void testMontgomeryUnwrapPaddedPkcs8(const char* alg);
	void testMontgomeryX448Unsupported();
	void testMontgomeryWrapUnwrap(const char* alg);
	void testMontgomeryDeriveRFC7748(const char* alg);
	void testMontgomeryWrapKnownAnswer(const char* alg);
	void testMontgomeryUnwrapAttributes(const char* alg);
	void testMontgomeryWrapUnwrapNegative(const char* alg);
	void testMontgomeryWrapRSA(const char* alg);
	void testLegacyEdwardsDerive(const char* alg);
#endif
	void testSymDerive();
    void testMiscDerivations();
	void testConcatenateBaseAndKeyChecks();

protected:
	CK_RV generateDhKeyPair(CK_SESSION_HANDLE hSession, CK_BBOOL bTokenPuk, CK_BBOOL bPrivatePuk, CK_BBOOL bTokenPrk, CK_BBOOL bPrivatePrk, CK_OBJECT_HANDLE &hPuk, CK_OBJECT_HANDLE &hPrk);
	CK_RV createAesKey(CK_SESSION_HANDLE hSession, CK_BBOOL bToken, CK_BBOOL bPrivate, CK_BBOOL bSensitive, CK_BBOOL bExtractable, CK_BBOOL bDerive, CK_OBJECT_HANDLE &hKey);
	CK_RV generateAesKey(CK_SESSION_HANDLE hSession, CK_BBOOL bToken, CK_BBOOL bPrivate, CK_OBJECT_HANDLE &hKey);
	CK_RV generateDesKey(CK_SESSION_HANDLE hSession, CK_BBOOL bToken, CK_BBOOL bPrivate, CK_OBJECT_HANDLE &hKey);
	CK_RV generateDes2Key(CK_SESSION_HANDLE hSession, CK_BBOOL bToken, CK_BBOOL bPrivate, CK_OBJECT_HANDLE &hKey);
	CK_RV generateDes3Key(CK_SESSION_HANDLE hSession, CK_BBOOL bToken, CK_BBOOL bPrivate, CK_OBJECT_HANDLE &hKey);
	void dhDerive(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hPublicKey, CK_OBJECT_HANDLE hPrivateKey, CK_OBJECT_HANDLE &hKey);
#ifdef WITH_ECC
	CK_RV generateEcKeyPair(const char* curve, CK_SESSION_HANDLE hSession, CK_BBOOL bTokenPuk, CK_BBOOL bPrivatePuk, CK_BBOOL bTokenPrk, CK_BBOOL bPrivatePrk, CK_OBJECT_HANDLE &hPuk, CK_OBJECT_HANDLE &hPrk);
#endif
#if defined(WITH_ECC) || defined(WITH_EDDSA)
	void ecdhDerive(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hPublicKey, CK_OBJECT_HANDLE hPrivateKey, CK_OBJECT_HANDLE &hKey, bool useRaw);
#endif
#ifdef WITH_EDDSA
	CK_RV generateMontgomeryKeyPair(const char* alg, CK_SESSION_HANDLE hSession, CK_BBOOL bTokenPuk, CK_BBOOL bPrivatePuk, CK_BBOOL bTokenPrk, CK_BBOOL bPrivatePrk, CK_OBJECT_HANDLE &hPuk, CK_OBJECT_HANDLE &hPrk);
	CK_RV generateMontgomeryKeyPairWith(CK_MECHANISM_TYPE mechType, CK_KEY_TYPE keyType, const std::vector<CK_BYTE>& ecParams, CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE &hPuk, CK_OBJECT_HANDLE &hPrk);
	CK_SESSION_HANDLE openMontgomerySession();
	std::vector<CK_BYTE> montgomeryOid(const char* alg);
	std::vector<CK_BYTE> getAttr(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hObject, CK_ATTRIBUTE_TYPE type);
	std::vector<CK_BYTE> deriveSecret(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hPrivateKey, const std::vector<CK_BYTE>& peerPoint);
	CK_RV tryDeriveSecret(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hPrivateKey, const std::vector<CK_BYTE>& peerPoint, std::vector<CK_BYTE>& secret);
	CK_OBJECT_HANDLE createMontgomeryPrivate(CK_SESSION_HANDLE hSession, const char* alg, const std::vector<CK_BYTE>& scalar, CK_BBOOL bSensitive, CK_BBOOL bExtractable, CK_BBOOL bDerive);
	CK_OBJECT_HANDLE createAesWrapKey(CK_SESSION_HANDLE hSession, const std::vector<CK_BYTE>& value, CK_BBOOL bWrap, CK_BBOOL bUnwrap);
	CK_RV unwrapMontgomeryKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hUnwrappingKey, const std::vector<CK_BYTE>& wrapped, CK_KEY_TYPE keyType, std::vector<CK_BYTE>* ecParams, CK_BBOOL bToken, CK_BBOOL bSensitive, CK_BBOOL bExtractable, CK_BBOOL bDerive, CK_OBJECT_HANDLE& hKey);
#endif
	bool compareSecret(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hKey1, CK_OBJECT_HANDLE hKey2);
	void symDerive(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hKey, CK_OBJECT_HANDLE &hDerive, CK_MECHANISM_TYPE mechType, CK_KEY_TYPE keyType);
};

#endif // !_SOFTHSM_V2_DERIVETESTS_H
