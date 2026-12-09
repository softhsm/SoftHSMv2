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
 DeriveTests.cpp

 Contains test cases for:
	 C_DeriveKey

 *****************************************************************************/

#include <config.h>
#include <stdlib.h>
#include <string.h>
#include "DeriveTests.h"

// CKA_TOKEN
const CK_BBOOL ON_TOKEN = CK_TRUE;
const CK_BBOOL IN_SESSION = CK_FALSE;

// CKA_PRIVATE
const CK_BBOOL IS_PRIVATE = CK_TRUE;
const CK_BBOOL IS_PUBLIC = CK_FALSE;


CPPUNIT_TEST_SUITE_REGISTRATION(DeriveTests);

CK_RV DeriveTests::generateDhKeyPair(CK_SESSION_HANDLE hSession, CK_BBOOL bTokenPuk, CK_BBOOL bPrivatePuk, CK_BBOOL bTokenPrk, CK_BBOOL bPrivatePrk, CK_OBJECT_HANDLE &hPuk, CK_OBJECT_HANDLE &hPrk)
{
	CK_MECHANISM mechanism = { CKM_DH_PKCS_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_BBOOL bTrue = CK_TRUE;
	CK_BYTE bn1024[] = {
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xc9, 0x0f, 0xda, 0xa2, 0x21, 0x68, 0xc2, 0x34,
		0xc4, 0xc6, 0x62, 0x8b, 0x80, 0xdc, 0x1c, 0xd1,
		0x29, 0x02, 0x4e, 0x08, 0x8a, 0x67, 0xcc, 0x74,
		0x02, 0x0b, 0xbe, 0xa6, 0x3b, 0x13, 0x9b, 0x22,
		0x51, 0x4a, 0x08, 0x79, 0x8e, 0x34, 0x04, 0xdd,
		0xef, 0x95, 0x19, 0xb3, 0xcd, 0x3a, 0x43, 0x1b,
		0x30, 0x2b, 0x0a, 0x6d, 0xf2, 0x5f, 0x14, 0x37,
		0x4f, 0xe1, 0x35, 0x6d, 0x6d, 0x51, 0xc2, 0x45,
		0xe4, 0x85, 0xb5, 0x76, 0x62, 0x5e, 0x7e, 0xc6,
		0xf4, 0x4c, 0x42, 0xe9, 0xa6, 0x37, 0xed, 0x6b,
		0x0b, 0xff, 0x5c, 0xb6, 0xf4, 0x06, 0xb7, 0xed,
		0xee, 0x38, 0x6b, 0xfb, 0x5a, 0x89, 0x9f, 0xa5,
		0xae, 0x9f, 0x24, 0x11, 0x7c, 0x4b, 0x1f, 0xe6,
		0x49, 0x28, 0x66, 0x51, 0xec, 0xe6, 0x53, 0x81,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
	};
	CK_BYTE bn2[] = { 2 };
	CK_ATTRIBUTE pukAttribs[] = {
		{ CKA_TOKEN, &bTokenPuk, sizeof(bTokenPuk) },
		{ CKA_PRIVATE, &bPrivatePuk, sizeof(bPrivatePuk) },
		{ CKA_PRIME, &bn1024, sizeof(bn1024) },
		{ CKA_BASE, &bn2, sizeof(bn2) }
	};
	CK_ATTRIBUTE prkAttribs[] = {
		{ CKA_TOKEN, &bTokenPrk, sizeof(bTokenPrk) },
		{ CKA_PRIVATE, &bPrivatePrk, sizeof(bPrivatePrk) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_DERIVE, &bTrue, sizeof(bTrue) }
	};

	hPuk = CK_INVALID_HANDLE;
	hPrk = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &mechanism,
			pukAttribs, sizeof(pukAttribs)/sizeof(CK_ATTRIBUTE),
			prkAttribs, sizeof(prkAttribs)/sizeof(CK_ATTRIBUTE),
			&hPuk, &hPrk) );
}

#ifdef WITH_ECC
CK_RV DeriveTests::generateEcKeyPair(const char* curve, CK_SESSION_HANDLE hSession, CK_BBOOL bTokenPuk, CK_BBOOL bPrivatePuk, CK_BBOOL bTokenPrk, CK_BBOOL bPrivatePrk, CK_OBJECT_HANDLE &hPuk, CK_OBJECT_HANDLE &hPrk)
{
	CK_MECHANISM mechanism = { CKM_EC_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_KEY_TYPE keyType = CKK_EC;
	CK_BYTE oidP256[] = { 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
	CK_BYTE oidP384[] = { 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22 };
	CK_BYTE oidP521[] = { 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23 };
	CK_BBOOL bTrue = CK_TRUE;
	CK_ATTRIBUTE pukAttribs[] = {
		{ CKA_EC_PARAMS, NULL, 0 },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_TOKEN, &bTokenPuk, sizeof(bTokenPuk) },
		{ CKA_PRIVATE, &bPrivatePuk, sizeof(bPrivatePuk) }
	};
	CK_ATTRIBUTE prkAttribs[] = {
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_TOKEN, &bTokenPrk, sizeof(bTokenPrk) },
		{ CKA_PRIVATE, &bPrivatePrk, sizeof(bPrivatePrk) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_DERIVE, &bTrue, sizeof(bTrue) }
	};

	/* Select the curve */
	if (strcmp(curve, "P-256") == 0)
	{
		pukAttribs[0].pValue = oidP256;
		pukAttribs[0].ulValueLen = sizeof(oidP256);
	}
	else if (strcmp(curve, "P-384") == 0)
	{
		pukAttribs[0].pValue = oidP384;
		pukAttribs[0].ulValueLen = sizeof(oidP384);
	}
	else if (strcmp(curve, "P-521") == 0)
	{
		pukAttribs[0].pValue = oidP521;
		pukAttribs[0].ulValueLen = sizeof(oidP521);
	}
	else
	{
		return CKR_GENERAL_ERROR;
	}

	hPuk = CK_INVALID_HANDLE;
	hPrk = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &mechanism,
			pukAttribs, sizeof(pukAttribs)/sizeof(CK_ATTRIBUTE),
			prkAttribs, sizeof(prkAttribs)/sizeof(CK_ATTRIBUTE),
			&hPuk, &hPrk) );
}
#endif

#ifdef WITH_EDDSA
CK_RV DeriveTests::generateMontgomeryKeyPair(const char* alg, CK_SESSION_HANDLE hSession, CK_BBOOL bTokenPuk, CK_BBOOL bPrivatePuk, CK_BBOOL bTokenPrk, CK_BBOOL bPrivatePrk, CK_OBJECT_HANDLE &hPuk, CK_OBJECT_HANDLE &hPrk)
{
	CK_MECHANISM mechanism = { CKM_EC_MONTGOMERY_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_KEY_TYPE keyType = CKK_EC_MONTGOMERY;
	CK_BYTE curveNameX25519[] = { 0x13, 0x0a, 0x63, 0x75, 0x72, 0x76,
				      0x65, 0x32, 0x35, 0x35, 0x31, 0x39 };
	CK_BYTE curveNameX448[] = { 0x13, 0x08, 0x63, 0x75, 0x72,
				    0x76, 0x65, 0x34, 0x34, 0x38 };
	CK_BBOOL bTrue = CK_TRUE;
	CK_ATTRIBUTE pukAttribs[] = {
		{ CKA_EC_PARAMS, NULL, 0 },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_TOKEN, &bTokenPuk, sizeof(bTokenPuk) },
		{ CKA_PRIVATE, &bPrivatePuk, sizeof(bPrivatePuk) }
	};
	CK_ATTRIBUTE prkAttribs[] = {
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_TOKEN, &bTokenPrk, sizeof(bTokenPrk) },
		{ CKA_PRIVATE, &bPrivatePrk, sizeof(bPrivatePrk) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_DERIVE, &bTrue, sizeof(bTrue) }
	};

	/* Select the curve */
	if (strcmp(alg, "X25519") == 0)
	{
		pukAttribs[0].pValue = curveNameX25519;
		pukAttribs[0].ulValueLen = sizeof(curveNameX25519);
	}
	else if (strcmp(alg, "X448") == 0)
	{
		pukAttribs[0].pValue = curveNameX448;
		pukAttribs[0].ulValueLen = sizeof(curveNameX448);
	}
	else
	{
		return CKR_GENERAL_ERROR;
	}

	hPuk = CK_INVALID_HANDLE;
	hPrk = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &mechanism,
			pukAttribs, sizeof(pukAttribs)/sizeof(CK_ATTRIBUTE),
			prkAttribs, sizeof(prkAttribs)/sizeof(CK_ATTRIBUTE),
			&hPuk, &hPrk) );
}

// Generate a key pair with an arbitrary mechanism, template key type and CKA_EC_PARAMS.
// The private key template is left at its defaults.
CK_RV DeriveTests::generateMontgomeryKeyPairWith(CK_MECHANISM_TYPE mechType, CK_KEY_TYPE keyType, const std::vector<CK_BYTE>& ecParams, CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE &hPuk, CK_OBJECT_HANDLE &hPrk)
{
	CK_MECHANISM mechanism = { mechType, NULL_PTR, 0 };
	CK_BBOOL bFalse = CK_FALSE;
	CK_ATTRIBUTE pukAttribs[] = {
		{ CKA_EC_PARAMS, (CK_VOID_PTR)&ecParams[0], ecParams.size() },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) }
	};
	CK_ATTRIBUTE prkAttribs[] = {
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) }
	};

	hPuk = CK_INVALID_HANDLE;
	hPrk = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &mechanism,
			pukAttribs, sizeof(pukAttribs)/sizeof(CK_ATTRIBUTE),
			prkAttribs, sizeof(prkAttribs)/sizeof(CK_ATTRIBUTE),
			&hPuk, &hPrk) );
}

// (Re)initialise the library and return a logged in read-write session
CK_SESSION_HANDLE DeriveTests::openMontgomerySession()
{
	CK_SESSION_HANDLE hSession;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	CK_RV rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Login(hSession,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	return hSession;
}

// DER encoded OID of a curve: X25519, X448, Ed25519, Ed448
std::vector<CK_BYTE> DeriveTests::montgomeryOid(const char* alg)
{
	std::vector<CK_BYTE> oid = { 0x06, 0x03, 0x2b, 0x65, 0x00 };
	if (strcmp(alg, "X25519") == 0) oid[4] = 0x6e;
	else if (strcmp(alg, "X448") == 0) oid[4] = 0x6f;
	else if (strcmp(alg, "Ed25519") == 0) oid[4] = 0x70;
	else if (strcmp(alg, "Ed448") == 0) oid[4] = 0x71;
	else CPPUNIT_FAIL("unknown curve");
	return oid;
}

std::vector<CK_BYTE> DeriveTests::getAttr(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hObject, CK_ATTRIBUTE_TYPE type)
{
	CK_ATTRIBUTE attr = { type, NULL_PTR, 0 };
	CK_RV rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hObject, &attr, 1) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	std::vector<CK_BYTE> value(attr.ulValueLen);
	if (attr.ulValueLen == 0) return value;
	attr.pValue = &value[0];
	rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hObject, &attr, 1) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	value.resize(attr.ulValueLen);
	return value;
}

// ECDH with CKD_NULL, returns the shared secret. The peer point is passed as is.
std::vector<CK_BYTE> DeriveTests::deriveSecret(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hPrivateKey, const std::vector<CK_BYTE>& peerPoint)
{
	CK_ECDH1_DERIVE_PARAMS parms = { CKD_NULL, 0, NULL_PTR, (CK_ULONG)peerPoint.size(), (CK_BYTE_PTR)&peerPoint[0] };
	CK_MECHANISM mechanism = { CKM_ECDH1_DERIVE, &parms, sizeof(parms) };
	CK_OBJECT_CLASS keyClass = CKO_SECRET_KEY;
	CK_KEY_TYPE keyType = CKK_GENERIC_SECRET;
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_ATTRIBUTE keyAttribs[] = {
		{ CKA_CLASS, &keyClass, sizeof(keyClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_PRIVATE, &bFalse, sizeof(bFalse) },
		{ CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
		{ CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
	};

	CK_OBJECT_HANDLE hKey = CK_INVALID_HANDLE;
	CK_RV rv = CRYPTOKI_F_PTR( C_DeriveKey(hSession, &mechanism, hPrivateKey,
			keyAttribs, sizeof(keyAttribs)/sizeof(CK_ATTRIBUTE), &hKey) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	return getAttr(hSession, hKey, CKA_VALUE);
}
#endif

CK_RV DeriveTests::generateAesKey(CK_SESSION_HANDLE hSession, CK_BBOOL bToken, CK_BBOOL bPrivate, CK_OBJECT_HANDLE &hKey)
{
	CK_MECHANISM mechanism = { CKM_AES_KEY_GEN, NULL_PTR, 0 };
	CK_ULONG bytes = 16;
	// CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_ATTRIBUTE keyAttribs[] = {
		{ CKA_TOKEN, &bToken, sizeof(bToken) },
		{ CKA_PRIVATE, &bPrivate, sizeof(bPrivate) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_DERIVE, &bTrue, sizeof(bTrue) },
		{ CKA_VALUE_LEN, &bytes, sizeof(bytes) }
	};

	hKey = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_GenerateKey(hSession, &mechanism,
			     keyAttribs, sizeof(keyAttribs)/sizeof(CK_ATTRIBUTE),
			     &hKey) );
}

CK_RV DeriveTests::createAesKey(CK_SESSION_HANDLE hSession, CK_BBOOL bToken, CK_BBOOL bPrivate, CK_BBOOL bSensitive, CK_BBOOL bExtractable, CK_BBOOL bDerive, CK_OBJECT_HANDLE &hKey)
{
	CK_BYTE aesKey[] = {
			0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
			0x01, 0x02, 0x03, 0x04, 0x05, 0x06
	};

	CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
	CK_KEY_TYPE keyType = CKK_AES;
	CK_ATTRIBUTE keyAttribs[] = {
		{ CKA_CLASS, &secretClass, sizeof(secretClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_TOKEN, &bToken, sizeof(bToken) },
		{ CKA_PRIVATE, &bPrivate, sizeof(bPrivate) },
		{ CKA_SENSITIVE, &bSensitive, sizeof(bSensitive) },
		{ CKA_EXTRACTABLE, &bExtractable, sizeof(bExtractable) },
		{ CKA_DERIVE, &bDerive, sizeof(bDerive) },
		{ CKA_VALUE, &aesKey, sizeof(aesKey) }
	};

	hKey = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR(C_CreateObject(hSession, keyAttribs, sizeof(keyAttribs) / sizeof(CK_ATTRIBUTE), &hKey));
}

CK_RV DeriveTests::generateDesKey(CK_SESSION_HANDLE hSession, CK_BBOOL bToken, CK_BBOOL bPrivate, CK_OBJECT_HANDLE &hKey)
{
	CK_MECHANISM mechanism = { CKM_DES_KEY_GEN, NULL_PTR, 0 };
	// CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_ATTRIBUTE keyAttribs[] = {
		{ CKA_TOKEN, &bToken, sizeof(bToken) },
		{ CKA_PRIVATE, &bPrivate, sizeof(bPrivate) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_DERIVE, &bTrue, sizeof(bTrue) }
	};

	hKey = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_GenerateKey(hSession, &mechanism,
			     keyAttribs, sizeof(keyAttribs)/sizeof(CK_ATTRIBUTE),
			     &hKey) );
}

CK_RV DeriveTests::generateDes2Key(CK_SESSION_HANDLE hSession, CK_BBOOL bToken, CK_BBOOL bPrivate, CK_OBJECT_HANDLE &hKey)
{
	CK_MECHANISM mechanism = { CKM_DES2_KEY_GEN, NULL_PTR, 0 };
	// CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_ATTRIBUTE keyAttribs[] = {
		{ CKA_TOKEN, &bToken, sizeof(bToken) },
		{ CKA_PRIVATE, &bPrivate, sizeof(bPrivate) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_DERIVE, &bTrue, sizeof(bTrue) }
	};

	hKey = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_GenerateKey(hSession, &mechanism,
			     keyAttribs, sizeof(keyAttribs)/sizeof(CK_ATTRIBUTE),
			     &hKey) );
}

CK_RV DeriveTests::generateDes3Key(CK_SESSION_HANDLE hSession, CK_BBOOL bToken, CK_BBOOL bPrivate, CK_OBJECT_HANDLE &hKey)
{
	CK_MECHANISM mechanism = { CKM_DES3_KEY_GEN, NULL_PTR, 0 };
	// CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_ATTRIBUTE keyAttribs[] = {
		{ CKA_TOKEN, &bToken, sizeof(bToken) },
		{ CKA_PRIVATE, &bPrivate, sizeof(bPrivate) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_DERIVE, &bTrue, sizeof(bTrue) }
	};

	hKey = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_GenerateKey(hSession, &mechanism,
			     keyAttribs, sizeof(keyAttribs)/sizeof(CK_ATTRIBUTE),
			     &hKey) );
}

void DeriveTests::dhDerive(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hPublicKey, CK_OBJECT_HANDLE hPrivateKey, CK_OBJECT_HANDLE &hKey)
{
	CK_ATTRIBUTE valAttrib = { CKA_VALUE, NULL_PTR, 0 };
	CK_RV rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hPublicKey, &valAttrib, 1) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	valAttrib.pValue = (CK_BYTE_PTR)malloc(valAttrib.ulValueLen);
	rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hPublicKey, &valAttrib, 1) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CK_MECHANISM mechanism = { CKM_DH_PKCS_DERIVE, NULL_PTR, 0 };
	mechanism.pParameter = valAttrib.pValue;
	mechanism.ulParameterLen = valAttrib.ulValueLen;
	CK_OBJECT_CLASS keyClass = CKO_SECRET_KEY;
	CK_KEY_TYPE keyType = CKK_GENERIC_SECRET;
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_ULONG secLen = 32;
	CK_ATTRIBUTE keyAttribs[] = {
		{ CKA_CLASS, &keyClass, sizeof(keyClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_PRIVATE, &bFalse, sizeof(bFalse) },
		{ CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
		{ CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
		{ CKA_VALUE_LEN, &secLen, sizeof(secLen) }
	};

	hKey = CK_INVALID_HANDLE;
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSession, &mechanism, hPrivateKey,
			 keyAttribs, sizeof(keyAttribs)/sizeof(CK_ATTRIBUTE),
			 &hKey) );
	free(valAttrib.pValue);
	CPPUNIT_ASSERT(rv == CKR_OK);
}

#if defined(WITH_ECC) || defined(WITH_EDDSA)
void DeriveTests::ecdhDerive(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hPublicKey, CK_OBJECT_HANDLE hPrivateKey, CK_OBJECT_HANDLE &hKey, bool useRaw)
{
	CK_ATTRIBUTE valAttrib = { CKA_EC_POINT, NULL_PTR, 0 };
	CK_RV rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hPublicKey, &valAttrib, 1) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	valAttrib.pValue = (CK_BYTE_PTR)malloc(valAttrib.ulValueLen);
	rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hPublicKey, &valAttrib, 1) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_ECDH1_DERIVE_PARAMS parms = { CKD_NULL, 0, NULL_PTR, 0, NULL_PTR };
	// Use RAW or DER format
	if (useRaw)
	{
		size_t offset = 0;
		unsigned char* buf = (unsigned char*)valAttrib.pValue;
		if (valAttrib.ulValueLen > 2 && buf[0] == 0x04)
		{
			if (buf[1] < 0x80)
			{
				offset = 2;
			}
			else
			{
				if (valAttrib.ulValueLen > ((buf[1] & 0x7F) + (unsigned int)2))
				{
					offset = 2 + (buf[1] & 0x7F);
				}
			}
		}
		parms.pPublicData = buf + offset;
		parms.ulPublicDataLen = valAttrib.ulValueLen - offset;
	}
	else
	{
		parms.pPublicData = (unsigned char*)valAttrib.pValue;
		parms.ulPublicDataLen = valAttrib.ulValueLen;
	}

	CK_MECHANISM mechanism = { CKM_ECDH1_DERIVE, NULL, 0 };
	mechanism.pParameter = &parms;
	mechanism.ulParameterLen = sizeof(parms);
	CK_OBJECT_CLASS keyClass = CKO_SECRET_KEY;
	CK_KEY_TYPE keyType = CKK_GENERIC_SECRET;
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_ULONG secLen = 32;
	CK_ATTRIBUTE keyAttribs[] = {
		{ CKA_CLASS, &keyClass, sizeof(keyClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_PRIVATE, &bFalse, sizeof(bFalse) },
		{ CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
		{ CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
		{ CKA_VALUE_LEN, &secLen, sizeof(secLen) }
	};

	hKey = CK_INVALID_HANDLE;
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSession, &mechanism, hPrivateKey,
			 keyAttribs, sizeof(keyAttribs)/sizeof(CK_ATTRIBUTE),
			 &hKey) );
	free(valAttrib.pValue);
	CPPUNIT_ASSERT(rv == CKR_OK);
}
#endif

bool DeriveTests::compareSecret(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hKey1, CK_OBJECT_HANDLE hKey2)
{
	CK_ATTRIBUTE keyAttribs[] = {
		{ CKA_VALUE, NULL_PTR, 0 },
		{ CKA_CHECK_VALUE, NULL_PTR, 0 }
	};
	CK_BYTE val1[128];
	CK_BYTE check1[3];
	keyAttribs[0].pValue = val1;
	keyAttribs[0].ulValueLen = sizeof(val1);
	keyAttribs[1].pValue = check1;
	keyAttribs[1].ulValueLen = sizeof(check1);
	CK_RV rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hKey1, keyAttribs, 2) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(keyAttribs[0].ulValueLen == 32);
	CPPUNIT_ASSERT(keyAttribs[1].ulValueLen == 3);
	CK_BYTE val2[128];
	CK_BYTE check2[3];
	keyAttribs[0].pValue = val2;
	keyAttribs[0].ulValueLen = sizeof(val2);
	keyAttribs[1].pValue = check2;
	keyAttribs[1].ulValueLen = sizeof(check2);
	rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hKey2, keyAttribs, 2) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(keyAttribs[0].ulValueLen == 32);
	CPPUNIT_ASSERT(keyAttribs[1].ulValueLen == 3);
	return memcmp(val1, val2, 32) == 0 &&
	       memcmp(check1, check2, 3) == 0;
}

void DeriveTests::testDhDerive()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRO;
	CK_SESSION_HANDLE hSessionRW;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	// Open read-only session on when the token is not initialized should fail
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_CRYPTOKI_NOT_INITIALIZED);

	// Initialize the library and start the test.
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-only session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-write session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Login USER into the sessions so we can create a private objects
	rv = CRYPTOKI_F_PTR( C_Login(hSessionRO,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Public Session keys
        CK_OBJECT_HANDLE hPuk1 = CK_INVALID_HANDLE;
        CK_OBJECT_HANDLE hPrk1 = CK_INVALID_HANDLE;
        CK_OBJECT_HANDLE hPuk2 = CK_INVALID_HANDLE;
        CK_OBJECT_HANDLE hPrk2 = CK_INVALID_HANDLE;

        rv = generateDhKeyPair(hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk1,hPrk1);
        CPPUNIT_ASSERT(rv == CKR_OK);
        rv = generateDhKeyPair(hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk2,hPrk2);
        CPPUNIT_ASSERT(rv == CKR_OK);
	CK_OBJECT_HANDLE hKey1 = CK_INVALID_HANDLE;
	dhDerive(hSessionRW,hPuk1,hPrk2,hKey1);
	CK_OBJECT_HANDLE hKey2 = CK_INVALID_HANDLE;
	dhDerive(hSessionRW,hPuk2,hPrk1,hKey2);
	CPPUNIT_ASSERT(compareSecret(hSessionRW,hKey1,hKey2));

	// Private Session Keys
        rv = generateDhKeyPair(hSessionRW,IN_SESSION,IS_PRIVATE,IN_SESSION,IS_PRIVATE,hPuk1,hPrk1);
        CPPUNIT_ASSERT(rv == CKR_OK);
        rv = generateDhKeyPair(hSessionRW,IN_SESSION,IS_PRIVATE,IN_SESSION,IS_PRIVATE,hPuk2,hPrk2);
        CPPUNIT_ASSERT(rv == CKR_OK);
	dhDerive(hSessionRW,hPuk1,hPrk2,hKey1);
	dhDerive(hSessionRW,hPuk2,hPrk1,hKey2);
	CPPUNIT_ASSERT(compareSecret(hSessionRW,hKey1,hKey2));

	// Public Token Keys
        rv = generateDhKeyPair(hSessionRW,ON_TOKEN,IS_PUBLIC,ON_TOKEN,IS_PUBLIC,hPuk1,hPrk1);
        CPPUNIT_ASSERT(rv == CKR_OK);
        rv = generateDhKeyPair(hSessionRW,ON_TOKEN,IS_PUBLIC,ON_TOKEN,IS_PUBLIC,hPuk2,hPrk2);
        CPPUNIT_ASSERT(rv == CKR_OK);
	dhDerive(hSessionRW,hPuk1,hPrk2,hKey1);
	dhDerive(hSessionRW,hPuk2,hPrk1,hKey2);
	CPPUNIT_ASSERT(compareSecret(hSessionRW,hKey1,hKey2));

	// Private Token Keys
        rv = generateDhKeyPair(hSessionRW,ON_TOKEN,IS_PRIVATE,ON_TOKEN,IS_PRIVATE,hPuk1,hPrk1);
        CPPUNIT_ASSERT(rv == CKR_OK);
        rv = generateDhKeyPair(hSessionRW,ON_TOKEN,IS_PRIVATE,ON_TOKEN,IS_PRIVATE,hPuk2,hPrk2);
        CPPUNIT_ASSERT(rv == CKR_OK);
	dhDerive(hSessionRW,hPuk1,hPrk2,hKey1);
	dhDerive(hSessionRW,hPuk2,hPrk1,hKey2);
	CPPUNIT_ASSERT(compareSecret(hSessionRW,hKey1,hKey2));
}

#ifdef WITH_ECC
void DeriveTests::testEcdsaDerive()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRO;
	CK_SESSION_HANDLE hSessionRW;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	// Open read-only session on when the token is not initialized should fail
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_CRYPTOKI_NOT_INITIALIZED);

	// Initialize the library and start the test.
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-only session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-write session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Login USER into the sessions so we can create a private objects
	rv = CRYPTOKI_F_PTR( C_Login(hSessionRO,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Public Session keys
	CK_OBJECT_HANDLE hPuk1 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk1 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPuk2 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk2 = CK_INVALID_HANDLE;

	rv = generateEcKeyPair("P-256",hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk1,hPrk1);
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = generateEcKeyPair("P-256",hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk2,hPrk2);
	CPPUNIT_ASSERT(rv == CKR_OK);
	CK_OBJECT_HANDLE hKey1 = CK_INVALID_HANDLE;
	ecdhDerive(hSessionRW,hPuk1,hPrk2,hKey1,true);
	CK_OBJECT_HANDLE hKey2 = CK_INVALID_HANDLE;
	ecdhDerive(hSessionRW,hPuk2,hPrk1,hKey2,false);
	CPPUNIT_ASSERT(compareSecret(hSessionRW,hKey1,hKey2));

	// Private Session Keys
	rv = generateEcKeyPair("P-384",hSessionRW,IN_SESSION,IS_PRIVATE,IN_SESSION,IS_PRIVATE,hPuk1,hPrk1);
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = generateEcKeyPair("P-384",hSessionRW,IN_SESSION,IS_PRIVATE,IN_SESSION,IS_PRIVATE,hPuk2,hPrk2);
	CPPUNIT_ASSERT(rv == CKR_OK);
	ecdhDerive(hSessionRW,hPuk1,hPrk2,hKey1,true);
	ecdhDerive(hSessionRW,hPuk2,hPrk1,hKey2,false);
	CPPUNIT_ASSERT(compareSecret(hSessionRW,hKey1,hKey2));

	// Public Token Keys
	rv = generateEcKeyPair("P-521",hSessionRW,ON_TOKEN,IS_PUBLIC,ON_TOKEN,IS_PUBLIC,hPuk1,hPrk1);
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = generateEcKeyPair("P-521",hSessionRW,ON_TOKEN,IS_PUBLIC,ON_TOKEN,IS_PUBLIC,hPuk2,hPrk2);
	CPPUNIT_ASSERT(rv == CKR_OK);
	ecdhDerive(hSessionRW,hPuk1,hPrk2,hKey1,true);
	ecdhDerive(hSessionRW,hPuk2,hPrk1,hKey2,false);
	CPPUNIT_ASSERT(compareSecret(hSessionRW,hKey1,hKey2));

	// Private Token Keys
	rv = generateEcKeyPair("P-256",hSessionRW,ON_TOKEN,IS_PRIVATE,ON_TOKEN,IS_PRIVATE,hPuk1,hPrk1);
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = generateEcKeyPair("P-256",hSessionRW,ON_TOKEN,IS_PRIVATE,ON_TOKEN,IS_PRIVATE,hPuk2,hPrk2);
	CPPUNIT_ASSERT(rv == CKR_OK);
	ecdhDerive(hSessionRW,hPuk1,hPrk2,hKey1,true);
	ecdhDerive(hSessionRW,hPuk2,hPrk1,hKey2,false);
	CPPUNIT_ASSERT(compareSecret(hSessionRW,hKey1,hKey2));
}
#endif

#ifdef WITH_EDDSA
void DeriveTests::testMontgomeryDerive(const char* alg)
{
#ifndef WITH_ED448
	if (strcmp(alg, "X448") == 0)
		return;
#endif
	
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRO;
	CK_SESSION_HANDLE hSessionRW;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	// Open read-only session on when the token is not initialized should fail
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_CRYPTOKI_NOT_INITIALIZED);

	// Initialize the library and start the test.
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-only session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-write session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Login USER into the sessions so we can create a private objects
	rv = CRYPTOKI_F_PTR( C_Login(hSessionRO,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Public Session keys
	CK_OBJECT_HANDLE hPuk1 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk1 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPuk2 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk2 = CK_INVALID_HANDLE;

	rv = generateMontgomeryKeyPair(alg,hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk1,hPrk1);
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = generateMontgomeryKeyPair(alg,hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk2,hPrk2);
	CPPUNIT_ASSERT(rv == CKR_OK);
	CK_OBJECT_HANDLE hKey1 = CK_INVALID_HANDLE;
	ecdhDerive(hSessionRW,hPuk1,hPrk2,hKey1,true);
	CK_OBJECT_HANDLE hKey2 = CK_INVALID_HANDLE;
	ecdhDerive(hSessionRW,hPuk2,hPrk1,hKey2,false);
	CPPUNIT_ASSERT(compareSecret(hSessionRW,hKey1,hKey2));

	// Private Session Keys
	rv = generateMontgomeryKeyPair(alg,hSessionRW,IN_SESSION,IS_PRIVATE,IN_SESSION,IS_PRIVATE,hPuk1,hPrk1);
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = generateMontgomeryKeyPair(alg,hSessionRW,IN_SESSION,IS_PRIVATE,IN_SESSION,IS_PRIVATE,hPuk2,hPrk2);
	CPPUNIT_ASSERT(rv == CKR_OK);
	ecdhDerive(hSessionRW,hPuk1,hPrk2,hKey1,true);
	ecdhDerive(hSessionRW,hPuk2,hPrk1,hKey2,false);
	CPPUNIT_ASSERT(compareSecret(hSessionRW,hKey1,hKey2));

	// Public Token Keys
	rv = generateMontgomeryKeyPair(alg,hSessionRW,ON_TOKEN,IS_PUBLIC,ON_TOKEN,IS_PUBLIC,hPuk1,hPrk1);
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = generateMontgomeryKeyPair(alg,hSessionRW,ON_TOKEN,IS_PUBLIC,ON_TOKEN,IS_PUBLIC,hPuk2,hPrk2);
	CPPUNIT_ASSERT(rv == CKR_OK);
	ecdhDerive(hSessionRW,hPuk1,hPrk2,hKey1,true);
	ecdhDerive(hSessionRW,hPuk2,hPrk1,hKey2,false);
	CPPUNIT_ASSERT(compareSecret(hSessionRW,hKey1,hKey2));

	// Private Token Keys
	rv = generateMontgomeryKeyPair(alg,hSessionRW,ON_TOKEN,IS_PRIVATE,ON_TOKEN,IS_PRIVATE,hPuk1,hPrk1);
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = generateMontgomeryKeyPair(alg,hSessionRW,ON_TOKEN,IS_PRIVATE,ON_TOKEN,IS_PRIVATE,hPuk2,hPrk2);
	CPPUNIT_ASSERT(rv == CKR_OK);
	ecdhDerive(hSessionRW,hPuk1,hPrk2,hKey1,true);
	ecdhDerive(hSessionRW,hPuk2,hPrk1,hKey2,false);
	CPPUNIT_ASSERT(compareSecret(hSessionRW,hKey1,hKey2));
}

// Raw public value of a CKA_EC_POINT that is either raw or a DER encoded OCTET STRING
static std::vector<CK_BYTE> rawPoint(const std::vector<CK_BYTE>& point, size_t rawLen)
{
	if (point.size() == rawLen) return point;
	CPPUNIT_ASSERT(point.size() > 2 && point[0] == 0x04 && point[1] == rawLen && point.size() == rawLen + 2);
	return std::vector<CK_BYTE>(point.begin() + 2, point.end());
}

static std::vector<CK_BYTE> fromHex(const char* hex)
{
	std::vector<CK_BYTE> out;
	for (size_t i = 0; hex[i] != 0 && hex[i + 1] != 0; i += 2)
	{
		unsigned int b;
		sscanf(hex + i, "%2x", &b);
		out.push_back((CK_BYTE)b);
	}
	return out;
}

static size_t montgomeryPointLen(const char* alg)
{
	return strcmp(alg, "X448") == 0 ? 56 : 32;
}

// The private key reports the curve by name, the public key as it was given
static bool sameCurve(const std::vector<CK_BYTE>& params, const char* alg, const std::vector<CK_BYTE>& oid)
{
	if (params == oid) return true;
	const char* name = strcmp(alg, "X448") == 0 ? "curve448" : "curve25519";
	std::vector<CK_BYTE> printable = { 0x13, (CK_BYTE)strlen(name) };
	printable.insert(printable.end(), name, name + strlen(name));
	return params == printable;
}

static bool getBoolAttr(const std::vector<CK_BYTE>& v)
{
	CPPUNIT_ASSERT(v.size() == sizeof(CK_BBOOL));
	return v[0] != CK_FALSE;
}

static CK_ULONG getUlongAttr(const std::vector<CK_BYTE>& v)
{
	CPPUNIT_ASSERT(v.size() == sizeof(CK_ULONG));
	CK_ULONG u;
	memcpy(&u, &v[0], sizeof(u));
	return u;
}

void DeriveTests::testMontgomeryKeyGen(const char* alg)
{
#ifdef WITH_BOTAN
	if (strcmp(alg, "X448") == 0)
		return;
#endif
	CK_SESSION_HANDLE hSession = openMontgomerySession();
	CK_OBJECT_HANDLE hPuk, hPrk;
	const size_t pointLen = montgomeryPointLen(alg);

	// Explicit template
	CK_RV rv = generateMontgomeryKeyPair(alg, hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PRIVATE, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);

	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hPrk, CKA_KEY_TYPE)) == CKK_EC_MONTGOMERY);
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hPuk, CKA_KEY_TYPE)) == CKK_EC_MONTGOMERY);
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hPrk, CKA_CLASS)) == CKO_PRIVATE_KEY);
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hPuk, CKA_CLASS)) == CKO_PUBLIC_KEY);
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hPrk, CKA_KEY_GEN_MECHANISM)) == CKM_EC_MONTGOMERY_KEY_PAIR_GEN);
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hPuk, CKA_KEY_GEN_MECHANISM)) == CKM_EC_MONTGOMERY_KEY_PAIR_GEN);
	CPPUNIT_ASSERT(getBoolAttr(getAttr(hSession, hPrk, CKA_LOCAL)));
	CPPUNIT_ASSERT(getBoolAttr(getAttr(hSession, hPrk, CKA_DERIVE)));
	CPPUNIT_ASSERT(!getBoolAttr(getAttr(hSession, hPrk, CKA_SIGN)));
	CPPUNIT_ASSERT(!getBoolAttr(getAttr(hSession, hPuk, CKA_VERIFY)));
	CPPUNIT_ASSERT(rawPoint(getAttr(hSession, hPuk, CKA_EC_POINT), pointLen).size() == pointLen);

	// A private key is sensitive, its value may not be read
	CK_ATTRIBUTE valAttr = { CKA_VALUE, NULL_PTR, 0 };
	rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hPrk, &valAttr, 1) );
	CPPUNIT_ASSERT(rv == CKR_ATTRIBUTE_SENSITIVE);

	// The curve is reported back as given, OID form this time
	std::vector<CK_BYTE> oid = montgomeryOid(alg);
	rv = generateMontgomeryKeyPairWith(CKM_EC_MONTGOMERY_KEY_PAIR_GEN, CKK_EC_MONTGOMERY, oid, hSession, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(sameCurve(getAttr(hSession, hPrk, CKA_EC_PARAMS), alg, oid));
	CPPUNIT_ASSERT(getAttr(hSession, hPuk, CKA_EC_PARAMS) == oid);

	// Defaults of the private key: derive, but no signing
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hPrk, CKA_KEY_TYPE)) == CKK_EC_MONTGOMERY);
	CPPUNIT_ASSERT(getBoolAttr(getAttr(hSession, hPrk, CKA_DERIVE)));
	CPPUNIT_ASSERT(!getBoolAttr(getAttr(hSession, hPrk, CKA_SIGN)));
	CPPUNIT_ASSERT(!getBoolAttr(getAttr(hSession, hPuk, CKA_VERIFY)));

	// Without a key type in the templates the mechanism decides
	CK_MECHANISM mechanism = { CKM_EC_MONTGOMERY_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_BBOOL bFalse = CK_FALSE;
	CK_ATTRIBUTE pukAttribs[] = {
		{ CKA_EC_PARAMS, &oid[0], oid.size() },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) }
	};
	CK_ATTRIBUTE prkAttribs[] = {
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) }
	};
	rv = CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &mechanism, pukAttribs, 2, prkAttribs, 1, &hPuk, &hPrk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hPrk, CKA_KEY_TYPE)) == CKK_EC_MONTGOMERY);
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hPuk, CKA_KEY_TYPE)) == CKK_EC_MONTGOMERY);

	// Copies keep the type and the key material
	CK_OBJECT_HANDLE hPukCopy = CK_INVALID_HANDLE, hPrkCopy = CK_INVALID_HANDLE;
	rv = CRYPTOKI_F_PTR( C_CopyObject(hSession, hPuk, NULL_PTR, 0, &hPukCopy) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_CopyObject(hSession, hPrk, NULL_PTR, 0, &hPrkCopy) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hPukCopy, CKA_KEY_TYPE)) == CKK_EC_MONTGOMERY);
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hPrkCopy, CKA_KEY_TYPE)) == CKK_EC_MONTGOMERY);
	CPPUNIT_ASSERT(getAttr(hSession, hPukCopy, CKA_EC_POINT) == getAttr(hSession, hPuk, CKA_EC_POINT));
	CPPUNIT_ASSERT(getBoolAttr(getAttr(hSession, hPrkCopy, CKA_DERIVE)));
	CPPUNIT_ASSERT(deriveSecret(hSession, hPrkCopy, getAttr(hSession, hPuk, CKA_EC_POINT)) ==
		       deriveSecret(hSession, hPrk, getAttr(hSession, hPukCopy, CKA_EC_POINT)));
}

// RFC 7748, section 6
void DeriveTests::testMontgomeryDeriveKnownAnswer(const char* alg)
{
#ifdef WITH_BOTAN
	if (strcmp(alg, "X448") == 0)
		return;
#endif
	std::vector<CK_BYTE> priv, peer, expected;
	if (strcmp(alg, "X25519") == 0)
	{
		priv = fromHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
		peer = fromHex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
		expected = fromHex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
	}
	else
	{
		priv = fromHex("9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b");
		peer = fromHex("3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609");
		expected = fromHex("07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d");
	}

	CK_SESSION_HANDLE hSession = openMontgomerySession();
	std::vector<CK_BYTE> oid = montgomeryOid(alg);

	CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
	CK_KEY_TYPE keyType = CKK_EC_MONTGOMERY;
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_ATTRIBUTE privAttribs[] = {
		{ CKA_CLASS, &privClass, sizeof(privClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_PRIVATE, &bTrue, sizeof(bTrue) },
		{ CKA_DERIVE, &bTrue, sizeof(bTrue) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_EC_PARAMS, &oid[0], oid.size() },
		{ CKA_VALUE, &priv[0], priv.size() }
	};
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;
	CK_RV rv = CRYPTOKI_F_PTR( C_CreateObject(hSession, privAttribs, sizeof(privAttribs)/sizeof(CK_ATTRIBUTE), &hPrk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hPrk, CKA_KEY_TYPE)) == CKK_EC_MONTGOMERY);
	CPPUNIT_ASSERT(getBoolAttr(getAttr(hSession, hPrk, CKA_DERIVE)));

	// Raw public value
	CPPUNIT_ASSERT(deriveSecret(hSession, hPrk, peer) == expected);

	// DER encoded OCTET STRING
	std::vector<CK_BYTE> der = { 0x04, (CK_BYTE)peer.size() };
	der.insert(der.end(), peer.begin(), peer.end());
	CPPUNIT_ASSERT(deriveSecret(hSession, hPrk, der) == expected);

	// A public key object can be created from the same value
	CK_OBJECT_CLASS pubClass = CKO_PUBLIC_KEY;
	CK_ATTRIBUTE pubAttribs[] = {
		{ CKA_CLASS, &pubClass, sizeof(pubClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_EC_PARAMS, &oid[0], oid.size() },
		{ CKA_EC_POINT, &peer[0], peer.size() }
	};
	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	rv = CRYPTOKI_F_PTR( C_CreateObject(hSession, pubAttribs, sizeof(pubAttribs)/sizeof(CK_ATTRIBUTE), &hPuk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hPuk, CKA_KEY_TYPE)) == CKK_EC_MONTGOMERY);
	CPPUNIT_ASSERT(deriveSecret(hSession, hPrk, getAttr(hSession, hPuk, CKA_EC_POINT)) == expected);
}

// Older versions stored X25519/X448 keys as CKK_EC_EDWARDS objects, such keys must keep deriving.
void DeriveTests::testLegacyEdwardsDerive(const char* alg)
{
#ifdef WITH_BOTAN
	if (strcmp(alg, "X448") == 0)
		return;
#endif
	std::vector<CK_BYTE> priv, peer, expected;
	if (strcmp(alg, "X25519") == 0)
	{
		priv = fromHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
		peer = fromHex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
		expected = fromHex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
	}
	else
	{
		priv = fromHex("9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b");
		peer = fromHex("3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609");
		expected = fromHex("07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d");
	}

	CK_SESSION_HANDLE hSession = openMontgomerySession();
	std::vector<CK_BYTE> oid = montgomeryOid(alg);

	CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
	CK_KEY_TYPE keyType = CKK_EC_EDWARDS;
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_ATTRIBUTE privAttribs[] = {
		{ CKA_CLASS, &privClass, sizeof(privClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_PRIVATE, &bTrue, sizeof(bTrue) },
		{ CKA_DERIVE, &bTrue, sizeof(bTrue) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_EC_PARAMS, &oid[0], oid.size() },
		{ CKA_VALUE, &priv[0], priv.size() }
	};
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;
	CK_RV rv = CRYPTOKI_F_PTR( C_CreateObject(hSession, privAttribs, sizeof(privAttribs)/sizeof(CK_ATTRIBUTE), &hPrk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hPrk, CKA_KEY_TYPE)) == CKK_EC_EDWARDS);

	CPPUNIT_ASSERT(deriveSecret(hSession, hPrk, peer) == expected);
}

void DeriveTests::testMontgomeryUnsupportedUses(const char* alg)
{
#ifdef WITH_BOTAN
	if (strcmp(alg, "X448") == 0)
		return;
#endif
	CK_SESSION_HANDLE hSession = openMontgomerySession();
	CK_OBJECT_HANDLE hPuk, hPrk;
	CK_RV rv = generateMontgomeryKeyPair(alg, hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PRIVATE, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Generated key agreement keys are not for signing or verifying
	CK_MECHANISM eddsa = { CKM_EDDSA, NULL_PTR, 0 };
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &eddsa, hPrk) );
	CPPUNIT_ASSERT(rv == CKR_KEY_FUNCTION_NOT_PERMITTED);
	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &eddsa, hPuk) );
	CPPUNIT_ASSERT(rv == CKR_KEY_FUNCTION_NOT_PERMITTED);

	// Even when the attributes allow it, the key type does not
	{
		std::vector<CK_BYTE> oidKey = montgomeryOid(alg);
		std::vector<CK_BYTE> value(montgomeryPointLen(alg), 0x42);
		std::vector<CK_BYTE> pubValue = rawPoint(getAttr(hSession, hPuk, CKA_EC_POINT), value.size());
		CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
		CK_OBJECT_CLASS pubClass = CKO_PUBLIC_KEY;
		CK_KEY_TYPE montgomeryType = CKK_EC_MONTGOMERY;
		CK_BBOOL bTrue = CK_TRUE;
		CK_BBOOL bFalse = CK_FALSE;
		CK_ATTRIBUTE privAttribs[] = {
			{ CKA_CLASS, &privClass, sizeof(privClass) },
			{ CKA_KEY_TYPE, &montgomeryType, sizeof(montgomeryType) },
			{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
			{ CKA_PRIVATE, &bTrue, sizeof(bTrue) },
			{ CKA_SIGN, &bTrue, sizeof(bTrue) },
			{ CKA_EC_PARAMS, &oidKey[0], oidKey.size() },
			{ CKA_VALUE, &value[0], value.size() }
		};
		CK_ATTRIBUTE pubAttribs[] = {
			{ CKA_CLASS, &pubClass, sizeof(pubClass) },
			{ CKA_KEY_TYPE, &montgomeryType, sizeof(montgomeryType) },
			{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
			{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
			{ CKA_EC_PARAMS, &oidKey[0], oidKey.size() },
			{ CKA_EC_POINT, &pubValue[0], pubValue.size() }
		};
		CK_OBJECT_HANDLE hSignKey = CK_INVALID_HANDLE, hVerifyKey = CK_INVALID_HANDLE;
		rv = CRYPTOKI_F_PTR( C_CreateObject(hSession, privAttribs, 7, &hSignKey) );
		CPPUNIT_ASSERT(rv == CKR_OK);
		rv = CRYPTOKI_F_PTR( C_CreateObject(hSession, pubAttribs, 6, &hVerifyKey) );
		CPPUNIT_ASSERT(rv == CKR_OK);
		rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &eddsa, hSignKey) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
		rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &eddsa, hVerifyKey) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
		CK_MECHANISM ecdsa = { CKM_ECDSA, NULL_PTR, 0 };
		rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &ecdsa, hSignKey) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
	}

	// ECDH needs a private key
	std::vector<CK_BYTE> point = getAttr(hSession, hPuk, CKA_EC_POINT);
	CK_ECDH1_DERIVE_PARAMS parms = { CKD_NULL, 0, NULL_PTR, (CK_ULONG)point.size(), &point[0] };
	CK_MECHANISM ecdh = { CKM_ECDH1_DERIVE, &parms, sizeof(parms) };
	CK_OBJECT_CLASS keyClass = CKO_SECRET_KEY;
	CK_KEY_TYPE secretType = CKK_GENERIC_SECRET;
	CK_BBOOL bFalse = CK_FALSE;
	CK_ATTRIBUTE secretAttribs[] = {
		{ CKA_CLASS, &keyClass, sizeof(keyClass) },
		{ CKA_KEY_TYPE, &secretType, sizeof(secretType) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) }
	};
	CK_OBJECT_HANDLE hSecret = CK_INVALID_HANDLE;
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSession, &ecdh, hPuk, secretAttribs, 3, &hSecret) );
	CPPUNIT_ASSERT(rv != CKR_OK);
	CPPUNIT_ASSERT(hSecret == CK_INVALID_HANDLE);

	// A key without CKA_DERIVE can not be used for ECDH
	CK_BYTE oidBytes[] = { 0x06, 0x03, 0x2b, 0x65, 0x6e };
	CK_BYTE oid448[] = { 0x06, 0x03, 0x2b, 0x65, 0x6f };
	CK_BYTE* oid = strcmp(alg, "X448") == 0 ? oid448 : oidBytes;
	CK_MECHANISM gen = { CKM_EC_MONTGOMERY_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_ATTRIBUTE pukAttribs[] = {
		{ CKA_EC_PARAMS, oid, sizeof(oidBytes) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) }
	};
	CK_ATTRIBUTE prkAttribs[] = {
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_DERIVE, &bFalse, sizeof(bFalse) }
	};
	CK_OBJECT_HANDLE hPuk2, hPrk2;
	rv = CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &gen, pukAttribs, 2, prkAttribs, 2, &hPuk2, &hPrk2) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSession, &ecdh, hPrk2, secretAttribs, 3, &hSecret) );
	CPPUNIT_ASSERT(rv == CKR_KEY_FUNCTION_NOT_PERMITTED);
}

void DeriveTests::testMontgomeryCurveChecks(const char* alg)
{
#ifdef WITH_BOTAN
	if (strcmp(alg, "X448") == 0)
		return;
#endif
	CK_SESSION_HANDLE hSession = openMontgomerySession();
	CK_OBJECT_HANDLE hPuk, hPrk;
	std::vector<CK_BYTE> montgomery = montgomeryOid(alg);
	std::vector<CK_BYTE> ed25519 = montgomeryOid("Ed25519");
	std::vector<CK_BYTE> ed448 = montgomeryOid("Ed448");
	std::vector<CK_BYTE> p256 = { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
	std::vector<CK_BYTE> edwardsName = { 0x13, 0x0c, 'e', 'd', 'w', 'a', 'r', 'd', 's', '2', '5', '5', '1', '9' };
	CK_RV rv;

	// The Montgomery mechanism only takes Montgomery curves
	rv = generateMontgomeryKeyPairWith(CKM_EC_MONTGOMERY_KEY_PAIR_GEN, CKK_EC_MONTGOMERY, ed25519, hSession, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_CURVE_NOT_SUPPORTED);
	CPPUNIT_ASSERT(hPuk == CK_INVALID_HANDLE && hPrk == CK_INVALID_HANDLE);
	rv = generateMontgomeryKeyPairWith(CKM_EC_MONTGOMERY_KEY_PAIR_GEN, CKK_EC_MONTGOMERY, ed448, hSession, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_CURVE_NOT_SUPPORTED);
	rv = generateMontgomeryKeyPairWith(CKM_EC_MONTGOMERY_KEY_PAIR_GEN, CKK_EC_MONTGOMERY, edwardsName, hSession, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_CURVE_NOT_SUPPORTED);
	rv = generateMontgomeryKeyPairWith(CKM_EC_MONTGOMERY_KEY_PAIR_GEN, CKK_EC_MONTGOMERY, p256, hSession, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_CURVE_NOT_SUPPORTED);

	// The Edwards mechanism only takes Edwards curves
	rv = generateMontgomeryKeyPairWith(CKM_EC_EDWARDS_KEY_PAIR_GEN, CKK_EC_EDWARDS, montgomery, hSession, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_CURVE_NOT_SUPPORTED);
	CPPUNIT_ASSERT(hPuk == CK_INVALID_HANDLE && hPrk == CK_INVALID_HANDLE);
	rv = generateMontgomeryKeyPairWith(CKM_EC_EDWARDS_KEY_PAIR_GEN, CKK_EC_EDWARDS, ed25519, hSession, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);

	// The key type of the templates must match the mechanism
	rv = generateMontgomeryKeyPairWith(CKM_EC_MONTGOMERY_KEY_PAIR_GEN, CKK_EC_EDWARDS, montgomery, hSession, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_TEMPLATE_INCONSISTENT);
	rv = generateMontgomeryKeyPairWith(CKM_EC_MONTGOMERY_KEY_PAIR_GEN, CKK_EC, montgomery, hSession, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_TEMPLATE_INCONSISTENT);
	rv = generateMontgomeryKeyPairWith(CKM_EC_EDWARDS_KEY_PAIR_GEN, CKK_EC_MONTGOMERY, ed25519, hSession, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_TEMPLATE_INCONSISTENT);

	// The curve is required
	CK_MECHANISM gen = { CKM_EC_MONTGOMERY_KEY_PAIR_GEN, NULL_PTR, 0 };
	rv = CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &gen, NULL_PTR, 0, NULL_PTR, 0, &hPuk, &hPrk) );
	CPPUNIT_ASSERT(rv == CKR_TEMPLATE_INCOMPLETE);
}

void DeriveTests::testMontgomeryTokenPersistence(const char* alg)
{
#ifdef WITH_BOTAN
	if (strcmp(alg, "X448") == 0)
		return;
#endif
	CK_SESSION_HANDLE hSession = openMontgomerySession();
	std::vector<CK_BYTE> oid = montgomeryOid(alg);
	CK_MECHANISM gen = { CKM_EC_MONTGOMERY_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_BBOOL bTrue = CK_TRUE;
	CK_BBOOL bFalse = CK_FALSE;
	CK_BYTE label[] = "montgomery-persistence";
	CK_ATTRIBUTE pukAttribs[] = {
		{ CKA_EC_PARAMS, &oid[0], oid.size() },
		{ CKA_TOKEN, &bTrue, sizeof(bTrue) },
		{ CKA_LABEL, label, sizeof(label) - 1 }
	};
	CK_ATTRIBUTE prkAttribs[] = {
		{ CKA_TOKEN, &bTrue, sizeof(bTrue) },
		{ CKA_PRIVATE, &bTrue, sizeof(bTrue) },
		{ CKA_LABEL, label, sizeof(label) - 1 }
	};
	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE, hPrk = CK_INVALID_HANDLE;
	CK_RV rv = CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &gen, pukAttribs, 3, prkAttribs, 3, &hPuk, &hPrk) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Session pair of the peer
	CK_OBJECT_HANDLE hPuk2, hPrk2;
	rv = generateMontgomeryKeyPair(alg, hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PUBLIC, hPuk2, hPrk2);
	CPPUNIT_ASSERT(rv == CKR_OK);
	std::vector<CK_BYTE> peerPoint = getAttr(hSession, hPuk2, CKA_EC_POINT);
	std::vector<CK_BYTE> ourPoint = getAttr(hSession, hPuk, CKA_EC_POINT);
	std::vector<CK_BYTE> secret = deriveSecret(hSession, hPrk, peerPoint);
	CPPUNIT_ASSERT(deriveSecret(hSession, hPrk2, ourPoint) == secret);

	// Reload everything from the token
	rv = CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Login(hSession,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_OBJECT_CLASS pubClass = CKO_PUBLIC_KEY;
	CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
	CK_OBJECT_HANDLE found[2];
	CK_ULONG nFound = 0;
	CK_ATTRIBUTE findPriv[] = {
		{ CKA_CLASS, &privClass, sizeof(privClass) },
		{ CKA_LABEL, label, sizeof(label) - 1 }
	};
	rv = CRYPTOKI_F_PTR( C_FindObjectsInit(hSession, findPriv, 2) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_FindObjects(hSession, found, 2, &nFound) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_FindObjectsFinal(hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(nFound == 1);
	hPrk = found[0];

	CK_ATTRIBUTE findPub[] = {
		{ CKA_CLASS, &pubClass, sizeof(pubClass) },
		{ CKA_LABEL, label, sizeof(label) - 1 }
	};
	rv = CRYPTOKI_F_PTR( C_FindObjectsInit(hSession, findPub, 2) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_FindObjects(hSession, found, 2, &nFound) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_FindObjectsFinal(hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(nFound == 1);
	hPuk = found[0];

	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hPrk, CKA_KEY_TYPE)) == CKK_EC_MONTGOMERY);
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hPuk, CKA_KEY_TYPE)) == CKK_EC_MONTGOMERY);
	CPPUNIT_ASSERT(getBoolAttr(getAttr(hSession, hPrk, CKA_DERIVE)));
	CPPUNIT_ASSERT(!getBoolAttr(getAttr(hSession, hPrk, CKA_SIGN)));
	CPPUNIT_ASSERT(sameCurve(getAttr(hSession, hPrk, CKA_EC_PARAMS), alg, oid));
	CPPUNIT_ASSERT(getAttr(hSession, hPuk, CKA_EC_PARAMS) == oid);
	CPPUNIT_ASSERT(getAttr(hSession, hPuk, CKA_EC_POINT) == ourPoint);

	// The reloaded private key still computes the same secret
	CPPUNIT_ASSERT(deriveSecret(hSession, hPrk, peerPoint) == secret);

	rv = CRYPTOKI_F_PTR( C_DestroyObject(hSession, hPrk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_DestroyObject(hSession, hPuk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	(void) bFalse;
}

void DeriveTests::testMontgomeryWrapUnwrap(const char* alg)
{
#ifdef WITH_BOTAN
	if (strcmp(alg, "X448") == 0)
		return;
#endif
	CK_SESSION_HANDLE hSession = openMontgomerySession();
	std::vector<CK_BYTE> oid = montgomeryOid(alg);
	CK_BBOOL bTrue = CK_TRUE;
	CK_BBOOL bFalse = CK_FALSE;
	CK_RV rv;

	// The wrapping key
	CK_MECHANISM aesGen = { CKM_AES_KEY_GEN, NULL_PTR, 0 };
	CK_ULONG aesLen = 32;
	CK_ATTRIBUTE aesAttribs[] = {
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_WRAP, &bTrue, sizeof(bTrue) },
		{ CKA_UNWRAP, &bTrue, sizeof(bTrue) },
		{ CKA_VALUE_LEN, &aesLen, sizeof(aesLen) }
	};
	CK_OBJECT_HANDLE hAes = CK_INVALID_HANDLE;
	rv = CRYPTOKI_F_PTR( C_GenerateKey(hSession, &aesGen, aesAttribs, 4, &hAes) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// An extractable Montgomery key
	CK_MECHANISM gen = { CKM_EC_MONTGOMERY_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_ATTRIBUTE pukAttribs[] = {
		{ CKA_EC_PARAMS, &oid[0], oid.size() },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) }
	};
	CK_ATTRIBUTE prkAttribs[] = {
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
		{ CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
	};
	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE, hPrk = CK_INVALID_HANDLE;
	rv = CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &gen, pukAttribs, 2, prkAttribs, 3, &hPuk, &hPrk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	std::vector<CK_BYTE> value = getAttr(hSession, hPrk, CKA_VALUE);

	CK_MECHANISM wrap = { CKM_AES_KEY_WRAP_PAD, NULL_PTR, 0 };
	CK_BYTE wrapped[256];
	CK_ULONG wrappedLen = sizeof(wrapped);
	rv = CRYPTOKI_F_PTR( C_WrapKey(hSession, &wrap, hAes, hPrk, wrapped, &wrappedLen) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
	CK_KEY_TYPE keyType = CKK_EC_MONTGOMERY;
	CK_ATTRIBUTE unwrapAttribs[] = {
		{ CKA_CLASS, &privClass, sizeof(privClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_PRIVATE, &bTrue, sizeof(bTrue) },
		{ CKA_DERIVE, &bTrue, sizeof(bTrue) },
		{ CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
		{ CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
	};
	CK_OBJECT_HANDLE hPrk2 = CK_INVALID_HANDLE;
	rv = CRYPTOKI_F_PTR( C_UnwrapKey(hSession, &wrap, hAes, wrapped, wrappedLen, unwrapAttribs, 7, &hPrk2) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hPrk2, CKA_KEY_TYPE)) == CKK_EC_MONTGOMERY);
	CPPUNIT_ASSERT(getAttr(hSession, hPrk2, CKA_VALUE) == value);
	CPPUNIT_ASSERT(sameCurve(getAttr(hSession, hPrk2, CKA_EC_PARAMS), alg, oid));

	// Both private keys agree with a third party
	CK_OBJECT_HANDLE hPuk3, hPrk3;
	rv = generateMontgomeryKeyPair(alg, hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PUBLIC, hPuk3, hPrk3);
	CPPUNIT_ASSERT(rv == CKR_OK);
	std::vector<CK_BYTE> peerPoint = getAttr(hSession, hPuk3, CKA_EC_POINT);
	CPPUNIT_ASSERT(deriveSecret(hSession, hPrk2, peerPoint) == deriveSecret(hSession, hPrk, peerPoint));
	CPPUNIT_ASSERT(deriveSecret(hSession, hPrk3, getAttr(hSession, hPuk, CKA_EC_POINT)) == deriveSecret(hSession, hPrk2, peerPoint));
}
#endif

void DeriveTests::symDerive(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hKey, CK_OBJECT_HANDLE &hDerive, CK_MECHANISM_TYPE mechType, CK_KEY_TYPE keyType)
{
	CK_RV rv;
	CK_MECHANISM mechanism = { mechType, NULL_PTR, 0 };
	CK_MECHANISM mechEncrypt = { CKM_VENDOR_DEFINED, NULL_PTR, 0 };
	CK_KEY_DERIVATION_STRING_DATA param1;
	CK_DES_CBC_ENCRYPT_DATA_PARAMS param2;
	CK_AES_CBC_ENCRYPT_DATA_PARAMS param3;

	CK_BYTE data[] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
		0x17, 0x18, 0x19, 0x20, 0x21, 0x22, 0x23, 0x24,
		0x25, 0x26, 0x27, 0x28, 0x29, 0x30, 0x31, 0x32
	};
	CK_ULONG secLen = 0;

	switch (mechType)
	{
		case CKM_DES_ECB_ENCRYPT_DATA:
		case CKM_DES3_ECB_ENCRYPT_DATA:
		case CKM_AES_ECB_ENCRYPT_DATA:
			param1.pData = &data[0];
			param1.ulLen = sizeof(data);
			mechanism.pParameter = &param1;
			mechanism.ulParameterLen = sizeof(param1);
			break;
		case CKM_DES_CBC_ENCRYPT_DATA:
		case CKM_DES3_CBC_ENCRYPT_DATA:
			memcpy(param2.iv, "12345678", 8);
			param2.pData = &data[0];
			param2.length = sizeof(data);
			mechanism.pParameter = &param2;
			mechanism.ulParameterLen = sizeof(param2);
			break;
		case CKM_AES_CBC_ENCRYPT_DATA:
			memcpy(param3.iv, "1234567890ABCDEF", 16);
			param3.pData = &data[0];
			param3.length = sizeof(data);
			mechanism.pParameter = &param3;
			mechanism.ulParameterLen = sizeof(param3);
			break;
		default:
			CPPUNIT_FAIL("Invalid mechanism");
	}

	switch (keyType)
	{
		case CKK_GENERIC_SECRET:
			secLen = 32;
			break;
		case CKK_DES:
			mechEncrypt.mechanism = CKM_DES_ECB;
			break;
		case CKK_DES2:
		case CKK_DES3:
			mechEncrypt.mechanism = CKM_DES3_ECB;
			break;
		case CKK_AES:
			mechEncrypt.mechanism = CKM_AES_ECB;
			secLen = 32;
			break;
		default:
			CPPUNIT_FAIL("Invalid key type");
	}

	CK_OBJECT_CLASS keyClass = CKO_SECRET_KEY;
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_ATTRIBUTE keyAttribs[] = {
		{ CKA_CLASS, &keyClass, sizeof(keyClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_PRIVATE, &bFalse, sizeof(bFalse) },
		{ CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
		{ CKA_DECRYPT, &bTrue, sizeof(bTrue) },
		{ CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
		{ CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
		{ CKA_VALUE_LEN, &secLen, sizeof(secLen) }
	};

	hDerive = CK_INVALID_HANDLE;
	if (secLen > 0)
	{
		rv = CRYPTOKI_F_PTR( C_DeriveKey(hSession, &mechanism, hKey,
				 keyAttribs, sizeof(keyAttribs)/sizeof(CK_ATTRIBUTE),
				 &hDerive) );
	}
	else
	{
		rv = CRYPTOKI_F_PTR( C_DeriveKey(hSession, &mechanism, hKey,
				 keyAttribs, sizeof(keyAttribs)/sizeof(CK_ATTRIBUTE) - 1,
				 &hDerive) );
	}
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Check that KCV has been set
	CK_ATTRIBUTE checkAttribs[] = {
		{ CKA_CHECK_VALUE, NULL_PTR, 0 }
	};
	CK_BYTE check[3];
	checkAttribs[0].pValue = check;
	checkAttribs[0].ulValueLen = sizeof(check);
	rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hDerive, checkAttribs, 1) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(checkAttribs[0].ulValueLen == 3);

	if (keyType == CKK_GENERIC_SECRET) return;

	CK_BYTE cipherText[300];
	CK_ULONG ulCipherTextLen;
	CK_BYTE recoveredText[300];
	CK_ULONG ulRecoveredTextLen;

	rv = CRYPTOKI_F_PTR( C_EncryptInit(hSession,&mechEncrypt,hDerive) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	ulCipherTextLen = sizeof(cipherText);
	rv = CRYPTOKI_F_PTR( C_Encrypt(hSession,data,sizeof(data),cipherText,&ulCipherTextLen) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_DecryptInit(hSession,&mechEncrypt,hDerive) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	ulRecoveredTextLen = sizeof(recoveredText);
	rv = CRYPTOKI_F_PTR( C_Decrypt(hSession,cipherText,ulCipherTextLen,recoveredText,&ulRecoveredTextLen) );
	CPPUNIT_ASSERT(rv==CKR_OK);
	CPPUNIT_ASSERT(ulRecoveredTextLen==sizeof(data));

	CPPUNIT_ASSERT(memcmp(data, recoveredText, sizeof(data)) == 0);
}

void DeriveTests::testSymDerive()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRO;
	CK_SESSION_HANDLE hSessionRW;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	// Open read-only session on when the token is not initialized should fail
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_CRYPTOKI_NOT_INITIALIZED);

	// Initialize the library and start the test.
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-only session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-write session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Login USER into the sessions so we can create private objects
	rv = CRYPTOKI_F_PTR( C_Login(hSessionRO,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Generate base key
        CK_OBJECT_HANDLE hKeyDes = CK_INVALID_HANDLE;
        CK_OBJECT_HANDLE hKeyDes2 = CK_INVALID_HANDLE;
        CK_OBJECT_HANDLE hKeyDes3 = CK_INVALID_HANDLE;
        CK_OBJECT_HANDLE hKeyAes = CK_INVALID_HANDLE;
        rv = generateDesKey(hSessionRW,IN_SESSION,IS_PUBLIC,hKeyDes);
        CPPUNIT_ASSERT(rv == CKR_OK);
        rv = generateDes2Key(hSessionRW,IN_SESSION,IS_PUBLIC,hKeyDes2);
        CPPUNIT_ASSERT(rv == CKR_OK);
        rv = generateDes3Key(hSessionRW,IN_SESSION,IS_PUBLIC,hKeyDes3);
        CPPUNIT_ASSERT(rv == CKR_OK);
        rv = generateAesKey(hSessionRW,IN_SESSION,IS_PUBLIC,hKeyAes);
        CPPUNIT_ASSERT(rv == CKR_OK);

	// Derive keys
	CK_OBJECT_HANDLE hDerive = CK_INVALID_HANDLE;
	symDerive(hSessionRW,hKeyDes,hDerive,CKM_DES_ECB_ENCRYPT_DATA,CKK_GENERIC_SECRET);
	symDerive(hSessionRW,hKeyDes,hDerive,CKM_DES_ECB_ENCRYPT_DATA,CKK_DES);
	symDerive(hSessionRW,hKeyDes,hDerive,CKM_DES_ECB_ENCRYPT_DATA,CKK_DES2);
	symDerive(hSessionRW,hKeyDes,hDerive,CKM_DES_ECB_ENCRYPT_DATA,CKK_DES3);
	symDerive(hSessionRW,hKeyDes,hDerive,CKM_DES_ECB_ENCRYPT_DATA,CKK_AES);
	symDerive(hSessionRW,hKeyDes2,hDerive,CKM_DES3_ECB_ENCRYPT_DATA,CKK_GENERIC_SECRET);
	symDerive(hSessionRW,hKeyDes2,hDerive,CKM_DES3_ECB_ENCRYPT_DATA,CKK_DES);
	symDerive(hSessionRW,hKeyDes2,hDerive,CKM_DES3_ECB_ENCRYPT_DATA,CKK_DES2);
	symDerive(hSessionRW,hKeyDes2,hDerive,CKM_DES3_ECB_ENCRYPT_DATA,CKK_DES3);
	symDerive(hSessionRW,hKeyDes2,hDerive,CKM_DES3_ECB_ENCRYPT_DATA,CKK_AES);
	symDerive(hSessionRW,hKeyDes3,hDerive,CKM_DES3_ECB_ENCRYPT_DATA,CKK_GENERIC_SECRET);
	symDerive(hSessionRW,hKeyDes3,hDerive,CKM_DES3_ECB_ENCRYPT_DATA,CKK_DES);
	symDerive(hSessionRW,hKeyDes3,hDerive,CKM_DES3_ECB_ENCRYPT_DATA,CKK_DES2);
	symDerive(hSessionRW,hKeyDes3,hDerive,CKM_DES3_ECB_ENCRYPT_DATA,CKK_DES3);
	symDerive(hSessionRW,hKeyDes3,hDerive,CKM_DES3_ECB_ENCRYPT_DATA,CKK_AES);
	symDerive(hSessionRW,hKeyAes,hDerive,CKM_AES_ECB_ENCRYPT_DATA,CKK_GENERIC_SECRET);
	symDerive(hSessionRW,hKeyAes,hDerive,CKM_AES_ECB_ENCRYPT_DATA,CKK_DES);
	symDerive(hSessionRW,hKeyAes,hDerive,CKM_AES_ECB_ENCRYPT_DATA,CKK_DES2);
	symDerive(hSessionRW,hKeyAes,hDerive,CKM_AES_ECB_ENCRYPT_DATA,CKK_DES3);
	symDerive(hSessionRW,hKeyAes,hDerive,CKM_AES_ECB_ENCRYPT_DATA,CKK_AES);
	symDerive(hSessionRW,hKeyDes,hDerive,CKM_DES_CBC_ENCRYPT_DATA,CKK_GENERIC_SECRET);
	symDerive(hSessionRW,hKeyDes,hDerive,CKM_DES_CBC_ENCRYPT_DATA,CKK_DES);
	symDerive(hSessionRW,hKeyDes,hDerive,CKM_DES_CBC_ENCRYPT_DATA,CKK_DES2);
	symDerive(hSessionRW,hKeyDes,hDerive,CKM_DES_CBC_ENCRYPT_DATA,CKK_DES3);
	symDerive(hSessionRW,hKeyDes,hDerive,CKM_DES_CBC_ENCRYPT_DATA,CKK_AES);
	symDerive(hSessionRW,hKeyDes2,hDerive,CKM_DES3_CBC_ENCRYPT_DATA,CKK_GENERIC_SECRET);
	symDerive(hSessionRW,hKeyDes2,hDerive,CKM_DES3_CBC_ENCRYPT_DATA,CKK_DES);
	symDerive(hSessionRW,hKeyDes2,hDerive,CKM_DES3_CBC_ENCRYPT_DATA,CKK_DES2);
	symDerive(hSessionRW,hKeyDes2,hDerive,CKM_DES3_CBC_ENCRYPT_DATA,CKK_DES3);
	symDerive(hSessionRW,hKeyDes2,hDerive,CKM_DES3_CBC_ENCRYPT_DATA,CKK_AES);
	symDerive(hSessionRW,hKeyDes3,hDerive,CKM_DES3_CBC_ENCRYPT_DATA,CKK_GENERIC_SECRET);
	symDerive(hSessionRW,hKeyDes3,hDerive,CKM_DES3_CBC_ENCRYPT_DATA,CKK_DES);
	symDerive(hSessionRW,hKeyDes3,hDerive,CKM_DES3_CBC_ENCRYPT_DATA,CKK_DES2);
	symDerive(hSessionRW,hKeyDes3,hDerive,CKM_DES3_CBC_ENCRYPT_DATA,CKK_DES3);
	symDerive(hSessionRW,hKeyDes3,hDerive,CKM_DES3_CBC_ENCRYPT_DATA,CKK_AES);
	symDerive(hSessionRW,hKeyAes,hDerive,CKM_AES_CBC_ENCRYPT_DATA,CKK_GENERIC_SECRET);
	symDerive(hSessionRW,hKeyAes,hDerive,CKM_AES_CBC_ENCRYPT_DATA,CKK_DES);
	symDerive(hSessionRW,hKeyAes,hDerive,CKM_AES_CBC_ENCRYPT_DATA,CKK_DES2);
	symDerive(hSessionRW,hKeyAes,hDerive,CKM_AES_CBC_ENCRYPT_DATA,CKK_DES3);
	symDerive(hSessionRW,hKeyAes,hDerive,CKM_AES_CBC_ENCRYPT_DATA,CKK_AES);
}

// Create a session AES key for use as the CKM_CONCATENATE_BASE_AND_KEY second key
static CK_RV createSecondKey(CK_SESSION_HANDLE hSession, CK_BBOOL bSensitive, CK_BBOOL bExtractable, CK_BBOOL bDerive,
			     CK_MECHANISM_TYPE_PTR pAllowed, CK_ULONG ulAllowedLen, CK_BYTE_PTR pValue, CK_ULONG ulValueLen,
			     CK_OBJECT_HANDLE &hKey)
{
	CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
	CK_KEY_TYPE keyType = CKK_AES;
	CK_BBOOL bFalse = CK_FALSE;
	CK_ATTRIBUTE keyAttribs[] = {
		{ CKA_CLASS, &secretClass, sizeof(secretClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_PRIVATE, &bFalse, sizeof(bFalse) },
		{ CKA_SENSITIVE, &bSensitive, sizeof(bSensitive) },
		{ CKA_EXTRACTABLE, &bExtractable, sizeof(bExtractable) },
		{ CKA_DERIVE, &bDerive, sizeof(bDerive) },
		{ CKA_VALUE, pValue, ulValueLen },
		{ CKA_ALLOWED_MECHANISMS, pAllowed, ulAllowedLen }
	};
	CK_ULONG count = sizeof(keyAttribs) / sizeof(CK_ATTRIBUTE);
	if (pAllowed == NULL_PTR) count--;	// no CKA_ALLOWED_MECHANISMS

	hKey = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_CreateObject(hSession, keyAttribs, count, &hKey) );
}

void DeriveTests::testConcatenateBaseAndKeyChecks()
{
	// Issue #937: CKM_CONCATENATE_BASE_AND_KEY must apply the base key checks
	// to the second key as well (class, CKA_DERIVE, CKA_ALLOWED_MECHANISMS),
	// otherwise a sensitive key can be pulled into a derived key and recovered.
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRW;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	// Initialize the library and start the test.
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-write session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Login USER into the session so we can create private objects
	rv = CRYPTOKI_F_PTR( C_Login(hSessionRW,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	CK_BBOOL bTrue = CK_TRUE;
	CK_BBOOL bFalse = CK_FALSE;

	// Readable base key that may derive (value 0102...0a0102...06)
	CK_OBJECT_HANDLE hBase = CK_INVALID_HANDLE;
	rv = createAesKey(hSessionRW, IN_SESSION, IS_PUBLIC, bFalse, bTrue, bTrue, hBase);
	CPPUNIT_ASSERT(rv == CKR_OK);
	CK_BYTE baseValue[] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06
	};

	CK_BYTE secondValue[16];
	for (int i = 0; i < 16; i++) secondValue[i] = (CK_BYTE)(0xB0 + i);

	CK_OBJECT_HANDLE hSecond = CK_INVALID_HANDLE;
	CK_MECHANISM mechanism = { CKM_CONCATENATE_BASE_AND_KEY, &hSecond, sizeof(hSecond) };

	// Template as in the extraction from the issue: the new key takes the
	// base key plus only the first byte of the second key
	CK_ULONG shortLen = sizeof(baseValue) + 1;
	CK_ATTRIBUTE shortAttribs[] = {
		{ CKA_VALUE_LEN, &shortLen, sizeof(shortLen) },
		{ CKA_SIGN, &bTrue, sizeof(bTrue) }
	};

	// 1. Sensitive, unextractable second key without CKA_DERIVE
	rv = createSecondKey(hSessionRW, bTrue, bFalse, bFalse, NULL_PTR, 0, secondValue, sizeof(secondValue), hSecond);
	CPPUNIT_ASSERT(rv == CKR_OK);
	CK_OBJECT_HANDLE hDerive = CK_INVALID_HANDLE;
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSessionRW, &mechanism, hBase, shortAttribs, 2, &hDerive) );
	CPPUNIT_ASSERT(rv == CKR_KEY_FUNCTION_NOT_PERMITTED);
	CPPUNIT_ASSERT(hDerive == CK_INVALID_HANDLE);
	rv = CRYPTOKI_F_PTR( C_DestroyObject(hSessionRW, hSecond) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// 2. Second key with CKA_DERIVE whose CKA_ALLOWED_MECHANISMS leaves the
	//    mechanism out
	CK_MECHANISM_TYPE gcmOnly[] = { CKM_AES_GCM };
	rv = createSecondKey(hSessionRW, bTrue, bFalse, bTrue, gcmOnly, sizeof(gcmOnly), secondValue, sizeof(secondValue), hSecond);
	CPPUNIT_ASSERT(rv == CKR_OK);
	hDerive = CK_INVALID_HANDLE;
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSessionRW, &mechanism, hBase, shortAttribs, 2, &hDerive) );
	CPPUNIT_ASSERT(rv == CKR_MECHANISM_INVALID);
	CPPUNIT_ASSERT(hDerive == CK_INVALID_HANDLE);
	rv = CRYPTOKI_F_PTR( C_DestroyObject(hSessionRW, hSecond) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// A second key that was destroyed and a base key that does not exist
	// are invalid key handles
	hDerive = CK_INVALID_HANDLE;
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSessionRW, &mechanism, hBase, shortAttribs, 2, &hDerive) );
	CPPUNIT_ASSERT(rv == CKR_KEY_HANDLE_INVALID);
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSessionRW, &mechanism, CK_INVALID_HANDLE, shortAttribs, 2, &hDerive) );
	CPPUNIT_ASSERT(rv == CKR_KEY_HANDLE_INVALID);
	CPPUNIT_ASSERT(hDerive == CK_INVALID_HANDLE);

#ifdef WITH_ECC
	// 3. A private key is not a valid second key, even with CKA_DERIVE
	CK_OBJECT_HANDLE hEcPuk = CK_INVALID_HANDLE, hEcPrk = CK_INVALID_HANDLE;
	rv = generateEcKeyPair("P-256", hSessionRW, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PUBLIC, hEcPuk, hEcPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	CK_MECHANISM ecMechanism = { CKM_CONCATENATE_BASE_AND_KEY, &hEcPrk, sizeof(hEcPrk) };
	hDerive = CK_INVALID_HANDLE;
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSessionRW, &ecMechanism, hBase, shortAttribs, 2, &hDerive) );
	CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
	CPPUNIT_ASSERT(hDerive == CK_INVALID_HANDLE);
#endif

	// 4. A second key that may derive and allows the mechanism still works,
	//    and the result is base || second
	CK_MECHANISM_TYPE concatOnly[] = { CKM_CONCATENATE_BASE_AND_KEY };
	rv = createSecondKey(hSessionRW, bFalse, bTrue, bTrue, concatOnly, sizeof(concatOnly), secondValue, sizeof(secondValue), hSecond);
	CPPUNIT_ASSERT(rv == CKR_OK);
	CK_ATTRIBUTE fullAttribs[] = {
		{ CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
		{ CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
	};
	hDerive = CK_INVALID_HANDLE;
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSessionRW, &mechanism, hBase, fullAttribs, 2, &hDerive) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_BYTE expected[sizeof(baseValue) + sizeof(secondValue)];
	memcpy(expected, baseValue, sizeof(baseValue));
	memcpy(expected + sizeof(baseValue), secondValue, sizeof(secondValue));
	CK_BYTE value[sizeof(expected)];
	CK_ATTRIBUTE valueAttrib = { CKA_VALUE, value, sizeof(value) };
	rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSessionRW, hDerive, &valueAttrib, 1) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(valueAttrib.ulValueLen == sizeof(expected));
	CPPUNIT_ASSERT(memcmp(value, expected, sizeof(expected)) == 0);

	// A second key with CKA_DERIVE and no CKA_ALLOWED_MECHANISMS works too
	CK_OBJECT_HANDLE hSecondNoList = CK_INVALID_HANDLE;
	rv = createSecondKey(hSessionRW, bFalse, bTrue, bTrue, NULL_PTR, 0, secondValue, sizeof(secondValue), hSecondNoList);
	CPPUNIT_ASSERT(rv == CKR_OK);
	CK_MECHANISM noListMechanism = { CKM_CONCATENATE_BASE_AND_KEY, &hSecondNoList, sizeof(hSecondNoList) };
	CK_OBJECT_HANDLE hDerive2 = CK_INVALID_HANDLE;
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSessionRW, &noListMechanism, hBase, fullAttribs, 2, &hDerive2) );
	CPPUNIT_ASSERT(rv == CKR_OK);
}

void DeriveTests::testMiscDerivations() {
#define ASSERT_KEY_IS_NOT_EXTRACTABLE(message, hKey) { \
        CK_BBOOL bCheck;           \
      	CK_ATTRIBUTE checkAttribs[] = { { CKA_EXTRACTABLE, &bCheck, sizeof(bCheck) } }; \
		rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSessionRW, hKey, checkAttribs, sizeof(checkAttribs)/sizeof(CK_ATTRIBUTE)) ); \
		CPPUNIT_ASSERT(rv == CKR_OK); \
		CPPUNIT_ASSERT_MESSAGE(message, *(CK_BBOOL*)checkAttribs[0].pValue == CK_FALSE); \
    }
#define ASSERT_KEY_IS_EXTRACTABLE(message, hKey) { \
        CK_BBOOL bCheck;           \
      	CK_ATTRIBUTE checkAttribs[] = { { CKA_EXTRACTABLE, &bCheck, sizeof(bCheck) } }; \
		rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSessionRW, hKey, checkAttribs, sizeof(checkAttribs)/sizeof(CK_ATTRIBUTE)) ); \
		CPPUNIT_ASSERT(rv == CKR_OK); \
		CPPUNIT_ASSERT_MESSAGE(message, *(CK_BBOOL*)checkAttribs[0].pValue == CK_TRUE); \
    }
#define ASSERT_KEY_IS_NOT_SENSITIVE(message, hKey) { \
        CK_BBOOL bCheck;           \
      	CK_ATTRIBUTE checkAttribs[] = { { CKA_SENSITIVE, &bCheck, sizeof(bCheck) } }; \
		rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSessionRW, hKey, checkAttribs, sizeof(checkAttribs)/sizeof(CK_ATTRIBUTE)) ); \
		CPPUNIT_ASSERT(rv == CKR_OK); \
		CPPUNIT_ASSERT_MESSAGE(message, *(CK_BBOOL*)checkAttribs[0].pValue == CK_FALSE); \
    }
#define ASSERT_KEY_IS_SENSITIVE(message, hKey) { \
        CK_BBOOL bCheck;           \
      	CK_ATTRIBUTE checkAttribs[] = { { CKA_SENSITIVE, &bCheck, sizeof(bCheck) } }; \
		rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSessionRW, hKey, checkAttribs, sizeof(checkAttribs)/sizeof(CK_ATTRIBUTE)) ); \
		CPPUNIT_ASSERT(rv == CKR_OK); \
		CPPUNIT_ASSERT_MESSAGE(message, *(CK_BBOOL*)checkAttribs[0].pValue == CK_TRUE); \
    }

	CK_RV rv;
    CK_SESSION_HANDLE hSessionRO;
    CK_SESSION_HANDLE hSessionRW;
	CK_BBOOL bTrue = CK_TRUE;
	CK_BBOOL bFalse = CK_FALSE;

    // Just make sure that we finalize any previous tests
    CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

    // Open read-only session on when the token is not initialized should fail
    rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
    CPPUNIT_ASSERT(rv == CKR_CRYPTOKI_NOT_INITIALIZED);

    // Initialize the library and start the test.
    rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
    CPPUNIT_ASSERT(rv == CKR_OK);

    // Open read-only session
    rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
    CPPUNIT_ASSERT(rv == CKR_OK);

    // Open read-write session
    rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
    CPPUNIT_ASSERT(rv == CKR_OK);

    // Login USER into the sessions so we can create private objects
    rv = CRYPTOKI_F_PTR( C_Login(hSessionRO,CKU_USER,m_userPin1,m_userPin1Length) );
    CPPUNIT_ASSERT(rv == CKR_OK);

    CK_OBJECT_HANDLE hKeyAes = CK_INVALID_HANDLE;
    rv = createAesKey(hSessionRW, IN_SESSION, IS_PUBLIC, bFalse, bTrue, bTrue, hKeyAes);
    CPPUNIT_ASSERT(rv == CKR_OK);

    // Prepare derivation parameters
    CK_OBJECT_HANDLE hDerive = CK_INVALID_HANDLE;

    CK_BYTE data[] = { 0x01, 0x23, 0x45, 0x67 };
    CK_KEY_DERIVATION_STRING_DATA param = { &data[0], sizeof(data) };
    CK_MECHANISM mechanism = { CKM_CONCATENATE_DATA_AND_BASE, &param, sizeof(param)};

    CK_ULONG bytes = 16;
    CK_ATTRIBUTE keyAttribs[] = {
            { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
            { CKA_VALUE_LEN, &bytes, sizeof(bytes) },
    };

    // Expected value
    CK_BYTE prepended[] = {
            0x01, 0x23, 0x45, 0x67,
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06
    };

    // Create unextractable and sensitive key
	CK_OBJECT_HANDLE hUnExtractableKeyAes = CK_INVALID_HANDLE;
	rv = createAesKey(hSessionRW, IN_SESSION, IS_PUBLIC, bTrue, bFalse, bTrue, hUnExtractableKeyAes);
	CPPUNIT_ASSERT(rv == CKR_OK);
	ASSERT_KEY_IS_NOT_EXTRACTABLE("Key was created as unextractable but it's not", hUnExtractableKeyAes);
	ASSERT_KEY_IS_SENSITIVE("Key was created as sensitive but it's not", hUnExtractableKeyAes);

    // Derive un extractable key
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSessionRW, &mechanism, hUnExtractableKeyAes,
									 keyAttribs, 1, &hDerive) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	ASSERT_KEY_IS_NOT_EXTRACTABLE("Derived key should be unextractable", hDerive);
	ASSERT_KEY_IS_SENSITIVE("Derived key should be sensitive", hDerive);

    // Derive without CKA_VALUE_LEN
    rv = CRYPTOKI_F_PTR( C_DeriveKey(hSessionRW, &mechanism, hKeyAes,
            keyAttribs, 1, &hDerive) );
    CPPUNIT_ASSERT(rv == CKR_OK);

    // Check if a derived key contains an expected value
    CK_BYTE checkValue[3];
    CK_BYTE value[32];
    memset(value, 0, 20);
    CK_KEY_TYPE keyType = 0;
    CK_ATTRIBUTE checkAttribs[] = {
            { CKA_CHECK_VALUE, checkValue, sizeof(checkValue) },
            { CKA_VALUE, value, 20 },
            { CKA_KEY_TYPE, &keyType, sizeof(keyType) }
    };
    rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSessionRW, hDerive, checkAttribs, sizeof(checkAttribs)/sizeof(CK_ATTRIBUTE)) );
    CPPUNIT_ASSERT(rv == CKR_OK);
    CPPUNIT_ASSERT(checkAttribs[0].ulValueLen == 3);
    CPPUNIT_ASSERT(checkAttribs[1].ulValueLen == 20);
    CPPUNIT_ASSERT(memcmp(value, prepended, 20) == 0);
    CPPUNIT_ASSERT(keyType == CKK_GENERIC_SECRET);
	ASSERT_KEY_IS_EXTRACTABLE("The key was created as extractable but it's not", hKeyAes);
	ASSERT_KEY_IS_NOT_SENSITIVE("The key was created as not sensitive but it is", hKeyAes);
	ASSERT_KEY_IS_EXTRACTABLE("Derived key should be extractable if base key is extractable", hDerive);
	ASSERT_KEY_IS_NOT_SENSITIVE("Derived key should not be sensitive", hDerive);

    // Derive with CKA_VALUE_LEN = 16
    rv = CRYPTOKI_F_PTR( C_DeriveKey(hSessionRW, &mechanism, hKeyAes, keyAttribs, 2, &hDerive) );
    CPPUNIT_ASSERT(rv == CKR_OK);

    // Check if a derived key contains an expected value
    memset(value, 0, 20);
    checkAttribs[1].ulValueLen = 16;
    rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSessionRW, hDerive, checkAttribs, sizeof(checkAttribs)/sizeof(CK_ATTRIBUTE)) );
    CPPUNIT_ASSERT(rv == CKR_OK);
    CPPUNIT_ASSERT(checkAttribs[0].ulValueLen == 3);
    CPPUNIT_ASSERT(memcmp(value, prepended, 16) == 0);
    CPPUNIT_ASSERT(keyType == CKK_GENERIC_SECRET);

	// Expected value
	CK_BYTE appended[] = {
			0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
			0x01, 0x23, 0x45, 0x67
	};

    // Derive without CKA_VALUE_LEN
    mechanism.mechanism = CKM_CONCATENATE_BASE_AND_DATA;
    rv = CRYPTOKI_F_PTR( C_DeriveKey(hSessionRW, &mechanism, hKeyAes,
            keyAttribs, 1, &hDerive) );
    CPPUNIT_ASSERT(rv == CKR_OK);

    // Check if a derived key contains an expected value
    memset(value, 0, 20);
	checkAttribs[1].ulValueLen = 20;
    keyType = 0;
    rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSessionRW, hDerive, checkAttribs, sizeof(checkAttribs)/sizeof(CK_ATTRIBUTE)) );
    CPPUNIT_ASSERT(rv == CKR_OK);
    CPPUNIT_ASSERT(checkAttribs[0].ulValueLen == 3);
    CPPUNIT_ASSERT(checkAttribs[1].ulValueLen == 20);
    CPPUNIT_ASSERT(memcmp(value, appended, 20) == 0);
    CPPUNIT_ASSERT(keyType == CKK_GENERIC_SECRET);

    // Derive with CKA_VALUE_LEN = 16
    rv = CRYPTOKI_F_PTR( C_DeriveKey(hSessionRW, &mechanism, hKeyAes, keyAttribs, 2, &hDerive) );
    CPPUNIT_ASSERT(rv == CKR_OK);

    // Check if a derived key contains an expected value
    memset(value, 0, 20);
	checkAttribs[1].ulValueLen = 20;
    rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSessionRW, hDerive, checkAttribs, sizeof(checkAttribs)/sizeof(CK_ATTRIBUTE)) );
    CPPUNIT_ASSERT(rv == CKR_OK);
    CPPUNIT_ASSERT(checkAttribs[0].ulValueLen == 3);
    CPPUNIT_ASSERT(memcmp(value, appended, 16) == 0);
    CPPUNIT_ASSERT(keyType == CKK_GENERIC_SECRET);

	// Derive base and key
	CK_OBJECT_HANDLE hAnotherKey = hDerive;
	mechanism.mechanism = CKM_CONCATENATE_BASE_AND_KEY;
	mechanism.pParameter = &hAnotherKey;
	mechanism.ulParameterLen = sizeof(hAnotherKey);

	// The second key must be allowed to take part in a derivation
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSessionRW, &mechanism, hKeyAes,
									 keyAttribs, 1, &hDerive) );
	CPPUNIT_ASSERT(rv == CKR_KEY_FUNCTION_NOT_PERMITTED);
	CK_ATTRIBUTE deriveAttrib = { CKA_DERIVE, &bTrue, sizeof(bTrue) };
	rv = CRYPTOKI_F_PTR( C_SetAttributeValue(hSessionRW, hAnotherKey, &deriveAttrib, 1) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSessionRW, &mechanism, hKeyAes,
									 keyAttribs, 1, &hDerive) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Check if a derived key contains an expected value
	// Expected value
	CK_BYTE concatenated[] = {
			0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
			0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06
	};
	memset(value, 0, 32);
	checkAttribs[1].ulValueLen = 32;
	keyType = 0;
	rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSessionRW, hDerive, checkAttribs, sizeof(checkAttribs)/sizeof(CK_ATTRIBUTE)) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(checkAttribs[0].ulValueLen == 3);
	CPPUNIT_ASSERT(checkAttribs[1].ulValueLen == 32);
	CPPUNIT_ASSERT(memcmp(value, concatenated, 32) == 0);
	CPPUNIT_ASSERT(keyType == CKK_GENERIC_SECRET);
	ASSERT_KEY_IS_EXTRACTABLE("The key was created as extractable but it's not", hAnotherKey);
	ASSERT_KEY_IS_EXTRACTABLE("Derived key should be extractable if base key is extractable", hDerive);
	ASSERT_KEY_IS_NOT_SENSITIVE("Derived key should not be sensitive if the base key is not", hDerive);

	// Derive unextractable key and extractable should produce unextractable key
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSessionRW, &mechanism, hUnExtractableKeyAes,
									 keyAttribs, 1, &hDerive) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	ASSERT_KEY_IS_NOT_EXTRACTABLE("Derived key should be extractable if base key is extractable", hDerive);
	ASSERT_KEY_IS_SENSITIVE("Derived key should be sensitive if one of the keys is sensitive", hDerive);

	// Derive extractable key and unextractable should produce unextractable key
	mechanism.pParameter = &hUnExtractableKeyAes;
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSessionRW, &mechanism, hKeyAes,
									 keyAttribs, 1, &hDerive) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	ASSERT_KEY_IS_NOT_EXTRACTABLE("Derived key should be extractable if base key is extractable", hDerive);
	ASSERT_KEY_IS_SENSITIVE("Derived key should be sensitive if one of the keys is sensitive", hDerive);

	// CKA_ALWAYS_SENSITIVE and CKA_NEVER_EXTRACTABLE are set only on generated keys
	CK_MECHANISM genMechanism = { CKM_AES_KEY_GEN, NULL_PTR, 0 };
	CK_ULONG genBytes = 16;
	CK_ATTRIBUTE genAttribs[] = {
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_PRIVATE, &bFalse, sizeof(bFalse) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_EXTRACTABLE, &bFalse, sizeof(bFalse) },
		{ CKA_DERIVE, &bTrue, sizeof(bTrue) },
		{ CKA_VALUE_LEN, &genBytes, sizeof(genBytes) }
	};
	CK_OBJECT_HANDLE hNeverExtractable1 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hNeverExtractable2 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hExtractable = CK_INVALID_HANDLE;
	rv = CRYPTOKI_F_PTR( C_GenerateKey(hSessionRW, &genMechanism, genAttribs, sizeof(genAttribs)/sizeof(CK_ATTRIBUTE), &hNeverExtractable1) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_GenerateKey(hSessionRW, &genMechanism, genAttribs, sizeof(genAttribs)/sizeof(CK_ATTRIBUTE), &hNeverExtractable2) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	genAttribs[3].pValue = &bTrue;
	rv = CRYPTOKI_F_PTR( C_GenerateKey(hSessionRW, &genMechanism, genAttribs, sizeof(genAttribs)/sizeof(CK_ATTRIBUTE), &hExtractable) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_BBOOL bAlwaysSensitive;
	CK_BBOOL bNeverExtractable;
	CK_ATTRIBUTE derivedAttribs[] = {
		{ CKA_ALWAYS_SENSITIVE, &bAlwaysSensitive, sizeof(bAlwaysSensitive) },
		{ CKA_NEVER_EXTRACTABLE, &bNeverExtractable, sizeof(bNeverExtractable) }
	};

	// Both keys are always sensitive and never extractable, so is the derived key
	mechanism.pParameter = &hNeverExtractable2;
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSessionRW, &mechanism, hNeverExtractable1,
									 keyAttribs, 1, &hDerive) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSessionRW, hDerive, derivedAttribs, sizeof(derivedAttribs)/sizeof(CK_ATTRIBUTE)) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT_MESSAGE("Derived key should be always sensitive if both keys are", bAlwaysSensitive == CK_TRUE);
	CPPUNIT_ASSERT_MESSAGE("Derived key should be never extractable if both keys are", bNeverExtractable == CK_TRUE);

	// The other key has been extractable, so the derived key is not never extractable
	mechanism.pParameter = &hExtractable;
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSessionRW, &mechanism, hNeverExtractable1,
									 keyAttribs, 1, &hDerive) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSessionRW, hDerive, derivedAttribs, sizeof(derivedAttribs)/sizeof(CK_ATTRIBUTE)) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT_MESSAGE("Derived key should be always sensitive if both keys are", bAlwaysSensitive == CK_TRUE);
	CPPUNIT_ASSERT_MESSAGE("Derived key should not be never extractable if one key is not", bNeverExtractable == CK_FALSE);

	// The other key has not been sensitive, so the derived key is not always sensitive
	CK_OBJECT_HANDLE hNotSensitive = CK_INVALID_HANDLE;
	genAttribs[2].pValue = &bFalse;
	genAttribs[3].pValue = &bFalse;
	rv = CRYPTOKI_F_PTR( C_GenerateKey(hSessionRW, &genMechanism, genAttribs, sizeof(genAttribs)/sizeof(CK_ATTRIBUTE), &hNotSensitive) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	mechanism.pParameter = &hNotSensitive;
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSessionRW, &mechanism, hNeverExtractable1,
									 keyAttribs, 1, &hDerive) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSessionRW, hDerive, derivedAttribs, sizeof(derivedAttribs)/sizeof(CK_ATTRIBUTE)) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT_MESSAGE("Derived key should not be always sensitive if one key is not", bAlwaysSensitive == CK_FALSE);
	CPPUNIT_ASSERT_MESSAGE("Derived key should be never extractable if both keys are", bNeverExtractable == CK_TRUE);

#undef ASSERT_KEY_IS_NOT_EXTRACTABLE
#undef ASSERT_KEY_IS_EXTRACTABLE
}

