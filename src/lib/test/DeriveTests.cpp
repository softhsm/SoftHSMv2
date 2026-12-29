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

// ECDH with CKD_NULL. The peer point is passed as is, the shared secret is returned on success.
CK_RV DeriveTests::tryDeriveSecret(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hPrivateKey, const std::vector<CK_BYTE>& peerPoint, std::vector<CK_BYTE>& secret)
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
	if (rv != CKR_OK)
	{
		CPPUNIT_ASSERT(hKey == CK_INVALID_HANDLE);
		return rv;
	}
	secret = getAttr(hSession, hKey, CKA_VALUE);
	rv = CRYPTOKI_F_PTR( C_DestroyObject(hSession, hKey) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	return CKR_OK;
}

// ECDH with CKD_NULL, returns the shared secret. The peer point is passed as is.
std::vector<CK_BYTE> DeriveTests::deriveSecret(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hPrivateKey, const std::vector<CK_BYTE>& peerPoint)
{
	std::vector<CK_BYTE> secret;
	CK_RV rv = tryDeriveSecret(hSession, hPrivateKey, peerPoint, secret);
	CPPUNIT_ASSERT(rv == CKR_OK);
	return secret;
}

// Create a Montgomery private key object of the given scalar
CK_OBJECT_HANDLE DeriveTests::createMontgomeryPrivate(CK_SESSION_HANDLE hSession, const char* alg, const std::vector<CK_BYTE>& scalar, CK_BBOOL bSensitive, CK_BBOOL bExtractable, CK_BBOOL bDerive)
{
	std::vector<CK_BYTE> oid = montgomeryOid(alg);
	CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
	CK_KEY_TYPE keyType = CKK_EC_MONTGOMERY;
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_ATTRIBUTE attribs[] = {
		{ CKA_CLASS, &privClass, sizeof(privClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_PRIVATE, &bTrue, sizeof(bTrue) },
		{ CKA_DERIVE, &bDerive, sizeof(bDerive) },
		{ CKA_SENSITIVE, &bSensitive, sizeof(bSensitive) },
		{ CKA_EXTRACTABLE, &bExtractable, sizeof(bExtractable) },
		{ CKA_EC_PARAMS, &oid[0], oid.size() },
		{ CKA_VALUE, (CK_VOID_PTR)&scalar[0], scalar.size() }
	};
	CK_OBJECT_HANDLE hKey = CK_INVALID_HANDLE;
	CK_RV rv = CRYPTOKI_F_PTR( C_CreateObject(hSession, attribs, sizeof(attribs)/sizeof(CK_ATTRIBUTE), &hKey) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	return hKey;
}

// Create a session AES-256 key of the given value
CK_OBJECT_HANDLE DeriveTests::createAesWrapKey(CK_SESSION_HANDLE hSession, const std::vector<CK_BYTE>& value, CK_BBOOL bWrap, CK_BBOOL bUnwrap)
{
	CK_OBJECT_CLASS keyClass = CKO_SECRET_KEY;
	CK_KEY_TYPE keyType = CKK_AES;
	CK_BBOOL bFalse = CK_FALSE;
	CK_ATTRIBUTE attribs[] = {
		{ CKA_CLASS, &keyClass, sizeof(keyClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_WRAP, &bWrap, sizeof(bWrap) },
		{ CKA_UNWRAP, &bUnwrap, sizeof(bUnwrap) },
		{ CKA_VALUE, (CK_VOID_PTR)&value[0], value.size() }
	};
	CK_OBJECT_HANDLE hKey = CK_INVALID_HANDLE;
	CK_RV rv = CRYPTOKI_F_PTR( C_CreateObject(hSession, attribs, sizeof(attribs)/sizeof(CK_ATTRIBUTE), &hKey) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	return hKey;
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
#ifndef WITH_ED448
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
#ifndef WITH_ED448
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

// C_CreateObject takes X25519/X448 keys of the curve and size they are given for, and the
// raw CKA_EC_POINT of PKCS#11 v3.1+ next to the DER octet string of v3.0 (as for #957)
void DeriveTests::testMontgomeryCreateObjectValidation(const char* alg)
{
#ifndef WITH_ED448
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
	const size_t keyLen = priv.size();

	CK_SESSION_HANDLE hSession = openMontgomerySession();
	std::vector<CK_BYTE> oid = montgomeryOid(alg);
	std::vector<CK_BYTE> edwardsOid = montgomeryOid(strcmp(alg, "X448") == 0 ? "Ed448" : "Ed25519");
	std::vector<CK_BYTE> unknownOid = { 0x06, 0x03, 0x2b, 0x65, 0x72 };
	const char* name = strcmp(alg, "X448") == 0 ? "curve448" : "curve25519";
	std::vector<CK_BYTE> printable = { 0x13, (CK_BYTE)strlen(name) };
	printable.insert(printable.end(), name, name + strlen(name));

	CK_KEY_TYPE keyType = CKK_EC_MONTGOMERY;
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;

	// Private keys
	CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
	std::vector<CK_BYTE> shortPriv(priv.begin(), priv.end() - 1);
	std::vector<CK_BYTE> longPriv(priv);
	longPriv.push_back(0);
	struct {
		const std::vector<CK_BYTE>* params;
		const std::vector<CK_BYTE>* value;
		CK_RV expected;
	} privCases[] = {
		{ &oid, &priv, CKR_OK },
		{ &printable, &priv, CKR_OK },
		{ &oid, &shortPriv, CKR_ATTRIBUTE_VALUE_INVALID },
		{ &oid, &longPriv, CKR_ATTRIBUTE_VALUE_INVALID },
		{ &edwardsOid, &priv, CKR_ATTRIBUTE_VALUE_INVALID },
		{ &unknownOid, &priv, CKR_ATTRIBUTE_VALUE_INVALID },
	};
	for (size_t i = 0; i < sizeof(privCases) / sizeof(privCases[0]); i++)
	{
		CK_ATTRIBUTE attribs[] = {
			{ CKA_CLASS, &privClass, sizeof(privClass) },
			{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
			{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
			{ CKA_PRIVATE, &bTrue, sizeof(bTrue) },
			{ CKA_DERIVE, &bTrue, sizeof(bTrue) },
			{ CKA_EC_PARAMS, (CK_VOID_PTR) &(*privCases[i].params)[0], privCases[i].params->size() },
			{ CKA_VALUE, (CK_VOID_PTR) &(*privCases[i].value)[0], privCases[i].value->size() }
		};
		CK_OBJECT_HANDLE hKey = CK_INVALID_HANDLE;
		CK_RV rv = CRYPTOKI_F_PTR( C_CreateObject(hSession, attribs, sizeof(attribs)/sizeof(CK_ATTRIBUTE), &hKey) );
		CPPUNIT_ASSERT_EQUAL_MESSAGE("private case " + std::to_string(i), privCases[i].expected, rv);
		if (rv == CKR_OK)
		{
			// The imported key has to be usable
			CPPUNIT_ASSERT(deriveSecret(hSession, hKey, peer) == expected);
			CPPUNIT_ASSERT(CRYPTOKI_F_PTR( C_DestroyObject(hSession, hKey) ) == CKR_OK);
		}
	}

	// Public keys: the point is kept as a DER octet string whichever form it was given in
	CK_OBJECT_CLASS pubClass = CKO_PUBLIC_KEY;
	std::vector<CK_BYTE> der = { 0x04, (CK_BYTE)keyLen };
	der.insert(der.end(), peer.begin(), peer.end());
	std::vector<CK_BYTE> shortPoint(peer.begin(), peer.end() - 1);
	std::vector<CK_BYTE> longPoint(peer);
	longPoint.push_back(0);
	std::vector<CK_BYTE> badDer(der);
	badDer[1] = (CK_BYTE)(keyLen - 1);
	std::vector<CK_BYTE> badTag(der);
	badTag[0] = 0x03;
	struct {
		const std::vector<CK_BYTE>* params;
		const std::vector<CK_BYTE>* point;
		CK_RV expected;
	} pubCases[] = {
		{ &oid, &peer, CKR_OK },
		{ &printable, &peer, CKR_OK },
		{ &oid, &der, CKR_OK },
		{ &oid, &shortPoint, CKR_ATTRIBUTE_VALUE_INVALID },
		{ &oid, &longPoint, CKR_ATTRIBUTE_VALUE_INVALID },
		{ &oid, &badDer, CKR_ATTRIBUTE_VALUE_INVALID },
		{ &oid, &badTag, CKR_ATTRIBUTE_VALUE_INVALID },
		{ &edwardsOid, &peer, CKR_ATTRIBUTE_VALUE_INVALID },
		{ &unknownOid, &peer, CKR_ATTRIBUTE_VALUE_INVALID },
	};
	for (size_t i = 0; i < sizeof(pubCases) / sizeof(pubCases[0]); i++)
	{
		CK_ATTRIBUTE attribs[] = {
			{ CKA_CLASS, &pubClass, sizeof(pubClass) },
			{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
			{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
			{ CKA_EC_PARAMS, (CK_VOID_PTR) &(*pubCases[i].params)[0], pubCases[i].params->size() },
			{ CKA_EC_POINT, (CK_VOID_PTR) &(*pubCases[i].point)[0], pubCases[i].point->size() }
		};
		CK_OBJECT_HANDLE hKey = CK_INVALID_HANDLE;
		CK_RV rv = CRYPTOKI_F_PTR( C_CreateObject(hSession, attribs, sizeof(attribs)/sizeof(CK_ATTRIBUTE), &hKey) );
		CPPUNIT_ASSERT_EQUAL_MESSAGE("public case " + std::to_string(i), pubCases[i].expected, rv);
		if (rv == CKR_OK)
		{
			CPPUNIT_ASSERT(getAttr(hSession, hKey, CKA_EC_POINT) == der);
			CPPUNIT_ASSERT(CRYPTOKI_F_PTR( C_DestroyObject(hSession, hKey) ) == CKR_OK);
		}
	}
}

// Older versions stored X25519/X448 keys as CKK_EC_EDWARDS objects, such keys must keep deriving.
void DeriveTests::testLegacyEdwardsDerive(const char* alg)
{
#ifndef WITH_ED448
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
#ifndef WITH_ED448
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
#ifdef WITH_ECC
		CK_MECHANISM ecdsa = { CKM_ECDSA, NULL_PTR, 0 };
		rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &ecdsa, hSignKey) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
#endif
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
#ifndef WITH_ED448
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

#ifdef WITH_ECC
	// PKCS#11 3.0, 6.3.10 and 6.3.11: the generic EC mechanism fails for these curves
	std::vector<CK_BYTE> montgomeryName = { 0x13, 0x0a, 'c', 'u', 'r', 'v', 'e', '2', '5', '5', '1', '9' };
	rv = generateMontgomeryKeyPairWith(CKM_EC_KEY_PAIR_GEN, CKK_EC, montgomery, hSession, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_CURVE_NOT_SUPPORTED);
	CPPUNIT_ASSERT(hPuk == CK_INVALID_HANDLE && hPrk == CK_INVALID_HANDLE);
	rv = generateMontgomeryKeyPairWith(CKM_EC_KEY_PAIR_GEN, CKK_EC, ed25519, hSession, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_CURVE_NOT_SUPPORTED);
	rv = generateMontgomeryKeyPairWith(CKM_EC_KEY_PAIR_GEN, CKK_EC, ed448, hSession, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_CURVE_NOT_SUPPORTED);
	rv = generateMontgomeryKeyPairWith(CKM_EC_KEY_PAIR_GEN, CKK_EC, montgomeryName, hSession, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_CURVE_NOT_SUPPORTED);
	rv = generateMontgomeryKeyPairWith(CKM_EC_KEY_PAIR_GEN, CKK_EC, edwardsName, hSession, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_CURVE_NOT_SUPPORTED);
	// ... while an ordinary curve still works
	rv = generateMontgomeryKeyPairWith(CKM_EC_KEY_PAIR_GEN, CKK_EC, p256, hSession, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
#endif

	// The curve is required
	CK_MECHANISM gen = { CKM_EC_MONTGOMERY_KEY_PAIR_GEN, NULL_PTR, 0 };
	rv = CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &gen, NULL_PTR, 0, NULL_PTR, 0, &hPuk, &hPrk) );
	CPPUNIT_ASSERT(rv == CKR_TEMPLATE_INCOMPLETE);
}

void DeriveTests::testMontgomeryTokenPersistence(const char* alg)
{
#ifndef WITH_ED448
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
#ifndef WITH_ED448
	if (strcmp(alg, "X448") == 0)
		return;
#endif
#ifdef HAVE_AES_KEY_WRAP_PAD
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
#endif
}

// Published values for X25519 (RFC 7748, section 6.1) and X448 (section 6.2), and the
// private key of Alice wrapped in PKCS#8 (RFC 8410) with AES-256 key 000102..1f:
//   printf '302e020100300506032b656e0422042077076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a' | xxd -r -p > k.p8
//   openssl enc -id-aes256-wrap -K 000102..1f -iv A6A6A6A6A6A6A6A6 -in k.p8 | xxd -p            (CKM_AES_KEY_WRAP)
//   openssl enc -id-aes256-wrap-pad -K 000102..1f -iv A65959A6 -in k.p8 | xxd -p               (CKM_AES_KEY_WRAP_PAD)
//   openssl enc -aes-256-cbc -K 000102..1f -iv 000102030405060708090a0b0c0d0e0f -in k.p8 | xxd -p   (CKM_AES_CBC_PAD)
// and the same with 3046020100300506032b656f043a0438 and Alice's X448 key.
struct MontgomeryVectors
{
	std::vector<CK_BYTE> alicePriv, alicePub, bobPriv, bobPub, shared, base;
	std::vector<CK_BYTE> wrapKw, wrapKwp, wrapCbcPad;
};

static MontgomeryVectors montgomeryVectors(const char* alg)
{
	MontgomeryVectors v;
	if (strcmp(alg, "X25519") == 0)
	{
		v.alicePriv = fromHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
		v.alicePub = fromHex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
		v.bobPriv = fromHex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
		v.bobPub = fromHex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
		v.shared = fromHex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
		v.base = fromHex("0900000000000000000000000000000000000000000000000000000000000000");
		v.wrapKw = fromHex("21a59b37e26bc89d1f0fa331fcbc3f0b3a135963a37fd34e9dcd3b10e3853406c8d918c0782eb855a39238ac977f6eaf6d68cc06f6753cf3");
		v.wrapKwp = fromHex("b068754a35350c071dacc6120c42e6a588a758b2b210bf1de21cc711bbd2637077fc75043b6f0307db5dc406845694768522faacf92d5219");
		v.wrapCbcPad = fromHex("6a20d649a964196db1be59d543498a43fe44b1f217eaf41f950fc8175cf975fa6c378773853a195cea901b397c2c7980a20b1f231167faa80a46135f62ebb887");
	}
	else
	{
		v.alicePriv = fromHex("9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b");
		v.alicePub = fromHex("9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0");
		v.bobPriv = fromHex("1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d");
		v.bobPub = fromHex("3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609");
		v.shared = fromHex("07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d");
		v.base = fromHex("0500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");
		v.wrapKw = fromHex("9104e4038b3b62c7bd10a11542ee52edac7f09a5a93907dcc6be5e0dd0b86dbe3d775b0ac782d09c5cd4e9670837b87242fc274c013f74acd6f9637805ae2da9c70900aea53b35bea0d3f3f83e418b2c");
		v.wrapKwp = fromHex("fbabd232ea3d06685d010aa37cd4be260f3f429067ebc2e86506f497266ac83a13b584ef19e9672df0aac216b52dd341b4539f1a0fc9d69d2490bda48a89632b5608fbedf16ac866d002de86b89fd5a7");
		v.wrapCbcPad = fromHex("65fb1fd696dfec6ccefc61a10e97fc1592df0077d24a4698842a77679588d6d731111cdfc289a2f3d110fe6555c124254a08ffc27ce8e4f11f35af76a8532474498ceb007978682d15066cb4d01fba3c");
	}
	return v;
}

// The AES-256 key and IV of the wrapping vectors above
static std::vector<CK_BYTE> wrapKekValue()
{
	return fromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
}

static std::vector<CK_BYTE> wrapIvValue()
{
	return fromHex("000102030405060708090a0b0c0d0e0f");
}

// Unwrap a private Montgomery key. The curve is given as EC_PARAMS when ecParams is set.
CK_RV DeriveTests::unwrapMontgomeryKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hUnwrappingKey, const std::vector<CK_BYTE>& wrapped, CK_KEY_TYPE keyType, std::vector<CK_BYTE>* ecParams, CK_BBOOL bToken, CK_BBOOL bSensitive, CK_BBOOL bExtractable, CK_BBOOL bDerive, CK_OBJECT_HANDLE& hKey)
{
	CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
	CK_BBOOL bTrue = CK_TRUE;
	CK_BYTE label[] = "montgomery-unwrap";
	CK_ATTRIBUTE attribs[9] = {
		{ CKA_CLASS, &privClass, sizeof(privClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_TOKEN, &bToken, sizeof(bToken) },
		{ CKA_PRIVATE, &bTrue, sizeof(bTrue) },
		{ CKA_DERIVE, &bDerive, sizeof(bDerive) },
		{ CKA_SENSITIVE, &bSensitive, sizeof(bSensitive) },
		{ CKA_EXTRACTABLE, &bExtractable, sizeof(bExtractable) },
		{ CKA_LABEL, label, sizeof(label) - 1 }
	};
	CK_ULONG count = 8;
	if (ecParams != NULL)
	{
		attribs[count].type = CKA_EC_PARAMS;
		attribs[count].pValue = &(*ecParams)[0];
		attribs[count].ulValueLen = ecParams->size();
		count++;
	}

	hKey = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_UnwrapKey(hSession, pMechanism, hUnwrappingKey, (CK_BYTE_PTR)&wrapped[0], wrapped.size(), attribs, count, &hKey) );
}

// RFC 7748, sections 5.2 and 6: the published scalar multiplication vectors through ECDH
void DeriveTests::testMontgomeryDeriveRFC7748(const char* alg)
{
#ifndef WITH_ED448
	if (strcmp(alg, "X448") == 0)
		return;
#endif
	CK_SESSION_HANDLE hSession = openMontgomerySession();
	const bool x25519 = strcmp(alg, "X25519") == 0;
	const MontgomeryVectors v = montgomeryVectors(alg);
	CK_RV rv;

	// Section 5.2: scalar, u-coordinate, output. The scalars are not clamped by the
	// caller, and the second X25519 u-coordinate has its most significant bit set.
	struct Vector { const char* scalar; const char* u; const char* out; };
	std::vector<Vector> vectors;
	if (x25519)
	{
		vectors.push_back({ "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
				    "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
				    "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552" });
		vectors.push_back({ "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
				    "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
				    "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957" });
	}
	else
	{
		vectors.push_back({ "3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3",
				    "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086",
				    "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239fe14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f" });
		vectors.push_back({ "203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c538345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f",
				    "0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db",
				    "884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d" });
	}
	for (size_t i = 0; i < vectors.size(); i++)
	{
		CK_OBJECT_HANDLE hPrk = createMontgomeryPrivate(hSession, alg, fromHex(vectors[i].scalar), CK_TRUE, CK_FALSE, CK_TRUE);
		CPPUNIT_ASSERT(deriveSecret(hSession, hPrk, fromHex(vectors[i].u)) == fromHex(vectors[i].out));
		rv = CRYPTOKI_F_PTR( C_DestroyObject(hSession, hPrk) );
		CPPUNIT_ASSERT(rv == CKR_OK);
	}

	// Section 5.2, iterated: k = u = base point, then (k, u) = (X(k, u), k).
	// The results after 1 and 1000 iterations, the one million one is left out for speed.
	std::vector<CK_BYTE> after1 = x25519 ? fromHex("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
					     : fromHex("3f482c8a9f19b01e6c46ee9711d9dc14fd4bf67af30765c2ae2b846a4d23a8cd0db897086239492caf350b51f833868b9bc2b3bca9cf4113");
	std::vector<CK_BYTE> after1000 = x25519 ? fromHex("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
						: fromHex("aa3b4749d55b9daf1e5b00288826c467274ce3ebbdd5c17b975e09d4af6c67cf10d087202db88286e2b79fceea3ec353ef54faa26e219f38");
	std::vector<CK_BYTE> k = v.base;
	std::vector<CK_BYTE> u = v.base;
	for (int i = 1; i <= 1000; i++)
	{
		CK_OBJECT_HANDLE hPrk = createMontgomeryPrivate(hSession, alg, k, CK_TRUE, CK_FALSE, CK_TRUE);
		std::vector<CK_BYTE> next = deriveSecret(hSession, hPrk, u);
		rv = CRYPTOKI_F_PTR( C_DestroyObject(hSession, hPrk) );
		CPPUNIT_ASSERT(rv == CKR_OK);
		u = k;
		k = next;
		if (i == 1) CPPUNIT_ASSERT(k == after1);
	}
	CPPUNIT_ASSERT(k == after1000);

	// Sections 6.1 and 6.2: the public value is the private scalar times the base point
	// and both sides agree on the shared secret
	CK_OBJECT_HANDLE hAlice = createMontgomeryPrivate(hSession, alg, v.alicePriv, CK_TRUE, CK_FALSE, CK_TRUE);
	CK_OBJECT_HANDLE hBob = createMontgomeryPrivate(hSession, alg, v.bobPriv, CK_TRUE, CK_FALSE, CK_TRUE);
	CPPUNIT_ASSERT(deriveSecret(hSession, hAlice, v.base) == v.alicePub);
	CPPUNIT_ASSERT(deriveSecret(hSession, hBob, v.base) == v.bobPub);
	CPPUNIT_ASSERT(deriveSecret(hSession, hAlice, v.bobPub) == v.shared);
	CPPUNIT_ASSERT(deriveSecret(hSession, hBob, v.alicePub) == v.shared);

	// Section 5: u-coordinates in non-canonical form are processed as if reduced.
	// For X25519 the most significant bit is ignored, and 9 + p = 2^255 - 10 is the base point.
	if (x25519)
	{
		const char* nonCanonical[] = {
			"0900000000000000000000000000000000000000000000000000000000000080",
			"f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			"f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
		};
		for (size_t i = 0; i < sizeof(nonCanonical)/sizeof(nonCanonical[0]); i++)
			CPPUNIT_ASSERT(deriveSecret(hSession, hAlice, fromHex(nonCanonical[i])) == v.alicePub);
	}

	// Section 6.1: peers of small order give an all zero secret, which is refused: u = 0, u = 1,
	// and p - 1 and p, which reduce to -1 and 0
	std::vector<std::vector<CK_BYTE> > small;
	small.push_back(std::vector<CK_BYTE>(v.base.size(), 0));
	small.push_back(std::vector<CK_BYTE>(v.base.size(), 0));
	small[1][0] = 1;
	if (x25519)
	{
		small.push_back(fromHex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"));
		small.push_back(fromHex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"));
	}
	else
	{
		small.push_back(fromHex("fefffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffff"));
		small.push_back(fromHex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffff"));
	}
	for (size_t i = 0; i < small.size(); i++)
	{
		std::vector<CK_BYTE> secret;
		CPPUNIT_ASSERT(tryDeriveSecret(hSession, hAlice, small[i], secret) != CKR_OK);
	}
}

// Known answer wrapping of the private key of RFC 7748 Alice, in PKCS#8, and unwrapping of the blobs
void DeriveTests::testMontgomeryWrapKnownAnswer(const char* alg)
{
#ifndef WITH_ED448
	if (strcmp(alg, "X448") == 0)
		return;
#endif
	CK_SESSION_HANDLE hSession = openMontgomerySession();
	const MontgomeryVectors v = montgomeryVectors(alg);
	std::vector<CK_BYTE> iv = wrapIvValue();
	CK_RV rv;

	CK_OBJECT_HANDLE hKek = createAesWrapKey(hSession, wrapKekValue(), CK_TRUE, CK_TRUE);
	// Sensitive keys can be wrapped as long as they are extractable
	CK_OBJECT_HANDLE hAlice = createMontgomeryPrivate(hSession, alg, v.alicePriv, CK_TRUE, CK_TRUE, CK_TRUE);

	struct Case { CK_MECHANISM mechanism; const std::vector<CK_BYTE>* expected; };
	std::vector<Case> cases;
#ifdef HAVE_AES_KEY_WRAP
	cases.push_back({ { CKM_AES_KEY_WRAP, NULL_PTR, 0 }, &v.wrapKw });
#endif
#ifdef HAVE_AES_KEY_WRAP_PAD
	cases.push_back({ { CKM_AES_KEY_WRAP_PAD, NULL_PTR, 0 }, &v.wrapKwp });
#endif
	cases.push_back({ { CKM_AES_CBC_PAD, &iv[0], (CK_ULONG)iv.size() }, &v.wrapCbcPad });

	for (size_t i = 0; i < cases.size(); i++)
	{
		CK_MECHANISM mechanism = cases[i].mechanism;
		const std::vector<CK_BYTE>& expected = *cases[i].expected;

		// The length query
		CK_ULONG len = 0;
		rv = CRYPTOKI_F_PTR( C_WrapKey(hSession, &mechanism, hKek, hAlice, NULL_PTR, &len) );
		CPPUNIT_ASSERT(rv == CKR_OK);
		CPPUNIT_ASSERT(len == expected.size());

		// A buffer that is too small
		std::vector<CK_BYTE> wrapped(len);
		CK_ULONG small = len - 1;
		rv = CRYPTOKI_F_PTR( C_WrapKey(hSession, &mechanism, hKek, hAlice, &wrapped[0], &small) );
		CPPUNIT_ASSERT(rv == CKR_BUFFER_TOO_SMALL);
		CPPUNIT_ASSERT(small == len);

		// The wrapped key is the one of the vector
		rv = CRYPTOKI_F_PTR( C_WrapKey(hSession, &mechanism, hKek, hAlice, &wrapped[0], &len) );
		CPPUNIT_ASSERT(rv == CKR_OK);
		CPPUNIT_ASSERT(len == expected.size());
		CPPUNIT_ASSERT(wrapped == expected);

		// And the vector unwraps to the same key, which agrees with Bob
		CK_OBJECT_HANDLE hKey;
		rv = unwrapMontgomeryKey(hSession, &mechanism, hKek, expected, CKK_EC_MONTGOMERY, NULL, CK_FALSE, CK_TRUE, CK_FALSE, CK_TRUE, hKey);
		CPPUNIT_ASSERT(rv == CKR_OK);
		CPPUNIT_ASSERT(hKey != CK_INVALID_HANDLE);
		CPPUNIT_ASSERT(deriveSecret(hSession, hKey, v.bobPub) == v.shared);
		CPPUNIT_ASSERT(deriveSecret(hSession, hKey, v.base) == v.alicePub);
	}
}

// The attributes of unwrapped Montgomery keys
void DeriveTests::testMontgomeryUnwrapAttributes(const char* alg)
{
#ifndef WITH_ED448
	if (strcmp(alg, "X448") == 0)
		return;
#endif
#ifdef HAVE_AES_KEY_WRAP
	CK_SESSION_HANDLE hSession = openMontgomerySession();
	const MontgomeryVectors v = montgomeryVectors(alg);
	std::vector<CK_BYTE> oid = montgomeryOid(alg);
	CK_MECHANISM wrap = { CKM_AES_KEY_WRAP, NULL_PTR, 0 };
	CK_OBJECT_HANDLE hKek = createAesWrapKey(hSession, wrapKekValue(), CK_TRUE, CK_TRUE);
	CK_OBJECT_HANDLE hKey;
	CK_RV rv;

	// A sensitive, not extractable token key
	rv = unwrapMontgomeryKey(hSession, &wrap, hKek, v.wrapKw, CKK_EC_MONTGOMERY, NULL, CK_TRUE, CK_TRUE, CK_FALSE, CK_TRUE, hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hKey, CKA_CLASS)) == CKO_PRIVATE_KEY);
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hKey, CKA_KEY_TYPE)) == CKK_EC_MONTGOMERY);
	CPPUNIT_ASSERT(getBoolAttr(getAttr(hSession, hKey, CKA_TOKEN)));
	CPPUNIT_ASSERT(getBoolAttr(getAttr(hSession, hKey, CKA_DERIVE)));
	CPPUNIT_ASSERT(!getBoolAttr(getAttr(hSession, hKey, CKA_SIGN)));
	CPPUNIT_ASSERT(getBoolAttr(getAttr(hSession, hKey, CKA_SENSITIVE)));
	CPPUNIT_ASSERT(!getBoolAttr(getAttr(hSession, hKey, CKA_EXTRACTABLE)));
	CPPUNIT_ASSERT(!getBoolAttr(getAttr(hSession, hKey, CKA_LOCAL)));
	CPPUNIT_ASSERT(!getBoolAttr(getAttr(hSession, hKey, CKA_ALWAYS_SENSITIVE)));
	CPPUNIT_ASSERT(!getBoolAttr(getAttr(hSession, hKey, CKA_NEVER_EXTRACTABLE)));
	CPPUNIT_ASSERT(sameCurve(getAttr(hSession, hKey, CKA_EC_PARAMS), alg, oid));
	CK_ATTRIBUTE valAttr = { CKA_VALUE, NULL_PTR, 0 };
	rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hKey, &valAttr, 1) );
	CPPUNIT_ASSERT(rv == CKR_ATTRIBUTE_SENSITIVE);
	CPPUNIT_ASSERT(deriveSecret(hSession, hKey, v.bobPub) == v.shared);

	// A not extractable key can not be wrapped again
	CK_BYTE wrapped[256];
	CK_ULONG wrappedLen = sizeof(wrapped);
	rv = CRYPTOKI_F_PTR( C_WrapKey(hSession, &wrap, hKek, hKey, wrapped, &wrappedLen) );
	CPPUNIT_ASSERT(rv == CKR_KEY_UNEXTRACTABLE);

	// The key is still there, and still usable, after a reload of the token
	rv = CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Login(hSession,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
	CK_BYTE label[] = "montgomery-unwrap";
	CK_ATTRIBUTE find[] = {
		{ CKA_CLASS, &privClass, sizeof(privClass) },
		{ CKA_LABEL, label, sizeof(label) - 1 }
	};
	CK_OBJECT_HANDLE found[2];
	CK_ULONG nFound = 0;
	rv = CRYPTOKI_F_PTR( C_FindObjectsInit(hSession, find, 2) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_FindObjects(hSession, found, 2, &nFound) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_FindObjectsFinal(hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(nFound == 1);
	hKey = found[0];

	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hKey, CKA_KEY_TYPE)) == CKK_EC_MONTGOMERY);
	CPPUNIT_ASSERT(getBoolAttr(getAttr(hSession, hKey, CKA_DERIVE)));
	CPPUNIT_ASSERT(!getBoolAttr(getAttr(hSession, hKey, CKA_EXTRACTABLE)));
	CPPUNIT_ASSERT(sameCurve(getAttr(hSession, hKey, CKA_EC_PARAMS), alg, oid));
	CPPUNIT_ASSERT(deriveSecret(hSession, hKey, v.bobPub) == v.shared);
	CPPUNIT_ASSERT(deriveSecret(hSession, hKey, v.base) == v.alicePub);
	rv = CRYPTOKI_F_PTR( C_DestroyObject(hSession, hKey) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// An extractable session key without CKA_DERIVE: wrapping gives the blob back, deriving is refused
	hKek = createAesWrapKey(hSession, wrapKekValue(), CK_TRUE, CK_TRUE);
	rv = unwrapMontgomeryKey(hSession, &wrap, hKek, v.wrapKw, CKK_EC_MONTGOMERY, NULL, CK_FALSE, CK_FALSE, CK_TRUE, CK_FALSE, hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(!getBoolAttr(getAttr(hSession, hKey, CKA_DERIVE)));
	CPPUNIT_ASSERT(!getBoolAttr(getAttr(hSession, hKey, CKA_TOKEN)));
	CPPUNIT_ASSERT(getAttr(hSession, hKey, CKA_VALUE) == v.alicePriv);
	std::vector<CK_BYTE> secret;
	CPPUNIT_ASSERT(tryDeriveSecret(hSession, hKey, v.bobPub, secret) == CKR_KEY_FUNCTION_NOT_PERMITTED);
	wrappedLen = sizeof(wrapped);
	rv = CRYPTOKI_F_PTR( C_WrapKey(hSession, &wrap, hKek, hKey, wrapped, &wrappedLen) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(std::vector<CK_BYTE>(wrapped, wrapped + wrappedLen) == v.wrapKw);
#endif
}

// Wrapping and unwrapping Montgomery keys that is refused
void DeriveTests::testMontgomeryWrapUnwrapNegative(const char* alg)
{
#ifndef WITH_ED448
	if (strcmp(alg, "X448") == 0)
		return;
#endif
#ifdef HAVE_AES_KEY_WRAP
	CK_SESSION_HANDLE hSession = openMontgomerySession();
	const MontgomeryVectors v = montgomeryVectors(alg);
	std::vector<CK_BYTE> oid = montgomeryOid(alg);
	CK_MECHANISM wrap = { CKM_AES_KEY_WRAP, NULL_PTR, 0 };
	CK_OBJECT_HANDLE hKek = createAesWrapKey(hSession, wrapKekValue(), CK_TRUE, CK_TRUE);
	CK_OBJECT_HANDLE hKey;
	CK_BYTE wrapped[256];
	CK_ULONG wrappedLen;
	CK_RV rv;

	// Not extractable keys are not wrapped
	CK_OBJECT_HANDLE hFixed = createMontgomeryPrivate(hSession, alg, v.alicePriv, CK_TRUE, CK_FALSE, CK_TRUE);
	wrappedLen = sizeof(wrapped);
	rv = CRYPTOKI_F_PTR( C_WrapKey(hSession, &wrap, hKek, hFixed, wrapped, &wrappedLen) );
	CPPUNIT_ASSERT(rv == CKR_KEY_UNEXTRACTABLE);

	// Public keys are not wrapped, they are not extractable either
	CK_OBJECT_HANDLE hPuk, hPrk;
	rv = generateMontgomeryKeyPair(alg, hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PUBLIC, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	wrappedLen = sizeof(wrapped);
	rv = CRYPTOKI_F_PTR( C_WrapKey(hSession, &wrap, hKek, hPuk, wrapped, &wrappedLen) );
	CPPUNIT_ASSERT(rv == CKR_KEY_NOT_WRAPPABLE || rv == CKR_KEY_UNEXTRACTABLE);

	// The keys that wrap and unwrap need the permission to do so
	CK_OBJECT_HANDLE hAlice = createMontgomeryPrivate(hSession, alg, v.alicePriv, CK_TRUE, CK_TRUE, CK_TRUE);
	CK_OBJECT_HANDLE hNoWrap = createAesWrapKey(hSession, wrapKekValue(), CK_FALSE, CK_TRUE);
	CK_OBJECT_HANDLE hNoUnwrap = createAesWrapKey(hSession, wrapKekValue(), CK_TRUE, CK_FALSE);
	wrappedLen = sizeof(wrapped);
	rv = CRYPTOKI_F_PTR( C_WrapKey(hSession, &wrap, hNoWrap, hAlice, wrapped, &wrappedLen) );
	CPPUNIT_ASSERT(rv == CKR_KEY_FUNCTION_NOT_PERMITTED);
	rv = unwrapMontgomeryKey(hSession, &wrap, hNoUnwrap, v.wrapKw, CKK_EC_MONTGOMERY, NULL, CK_FALSE, CK_TRUE, CK_FALSE, CK_TRUE, hKey);
	CPPUNIT_ASSERT(rv == CKR_KEY_FUNCTION_NOT_PERMITTED);
	CPPUNIT_ASSERT(hKey == CK_INVALID_HANDLE);

	// Wrapped key blobs of the wrong size
	std::vector<CK_BYTE> blob = v.wrapKw;
	std::vector<CK_BYTE> shorter(blob.begin(), blob.end() - 1);
	rv = unwrapMontgomeryKey(hSession, &wrap, hKek, shorter, CKK_EC_MONTGOMERY, NULL, CK_FALSE, CK_TRUE, CK_FALSE, CK_TRUE, hKey);
	CPPUNIT_ASSERT(rv == CKR_WRAPPED_KEY_LEN_RANGE);
	CPPUNIT_ASSERT(hKey == CK_INVALID_HANDLE);
	shorter.assign(blob.begin(), blob.begin() + 16);
	rv = unwrapMontgomeryKey(hSession, &wrap, hKek, shorter, CKK_EC_MONTGOMERY, NULL, CK_FALSE, CK_TRUE, CK_FALSE, CK_TRUE, hKey);
	CPPUNIT_ASSERT(rv == CKR_WRAPPED_KEY_LEN_RANGE);
	CPPUNIT_ASSERT(hKey == CK_INVALID_HANDLE);
	shorter.assign(blob.begin(), blob.end() - 8);
	rv = unwrapMontgomeryKey(hSession, &wrap, hKek, shorter, CKK_EC_MONTGOMERY, NULL, CK_FALSE, CK_TRUE, CK_FALSE, CK_TRUE, hKey);
	CPPUNIT_ASSERT(rv != CKR_OK);
	CPPUNIT_ASSERT(hKey == CK_INVALID_HANDLE);

	// A damaged blob fails the integrity check of the key wrap
	for (size_t i = 0; i < blob.size(); i += 11)
	{
		std::vector<CK_BYTE> damaged = blob;
		damaged[i] ^= 0x01;
		rv = unwrapMontgomeryKey(hSession, &wrap, hKek, damaged, CKK_EC_MONTGOMERY, NULL, CK_FALSE, CK_TRUE, CK_FALSE, CK_TRUE, hKey);
		CPPUNIT_ASSERT(rv != CKR_OK);
		CPPUNIT_ASSERT(hKey == CK_INVALID_HANDLE);
	}

	// Wrapped data that is no private key: a generic secret of the size of one
	CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
	CK_KEY_TYPE secretType = CKK_GENERIC_SECRET;
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	std::vector<CK_BYTE> secretValue(48, 0x5a);
	CK_ATTRIBUTE secretAttribs[] = {
		{ CKA_CLASS, &secretClass, sizeof(secretClass) },
		{ CKA_KEY_TYPE, &secretType, sizeof(secretType) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
		{ CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
		{ CKA_VALUE, &secretValue[0], secretValue.size() }
	};
	CK_OBJECT_HANDLE hSecret = CK_INVALID_HANDLE;
	rv = CRYPTOKI_F_PTR( C_CreateObject(hSession, secretAttribs, 6, &hSecret) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	wrappedLen = sizeof(wrapped);
	rv = CRYPTOKI_F_PTR( C_WrapKey(hSession, &wrap, hKek, hSecret, wrapped, &wrappedLen) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	std::vector<CK_BYTE> notAKey(wrapped, wrapped + wrappedLen);
	rv = unwrapMontgomeryKey(hSession, &wrap, hKek, notAKey, CKK_EC_MONTGOMERY, NULL, CK_FALSE, CK_TRUE, CK_FALSE, CK_TRUE, hKey);
	CPPUNIT_ASSERT(rv != CKR_OK);
	CPPUNIT_ASSERT(hKey == CK_INVALID_HANDLE);

	// The key of the other family, an Ed25519 private key, is not a Montgomery key
	std::vector<CK_BYTE> ed25519 = montgomeryOid("Ed25519");
	CK_MECHANISM gen = { CKM_EC_EDWARDS_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_ATTRIBUTE pukAttribs[] = {
		{ CKA_EC_PARAMS, &ed25519[0], ed25519.size() },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) }
	};
	CK_ATTRIBUTE prkAttribs[] = {
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
		{ CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
	};
	CK_OBJECT_HANDLE hEdPuk, hEdPrk;
	rv = CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &gen, pukAttribs, 2, prkAttribs, 3, &hEdPuk, &hEdPrk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	wrappedLen = sizeof(wrapped);
	rv = CRYPTOKI_F_PTR( C_WrapKey(hSession, &wrap, hKek, hEdPrk, wrapped, &wrappedLen) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	std::vector<CK_BYTE> edBlob(wrapped, wrapped + wrappedLen);
	rv = unwrapMontgomeryKey(hSession, &wrap, hKek, edBlob, CKK_EC_MONTGOMERY, NULL, CK_FALSE, CK_TRUE, CK_FALSE, CK_TRUE, hKey);
	CPPUNIT_ASSERT(rv != CKR_OK);
	CPPUNIT_ASSERT(hKey == CK_INVALID_HANDLE);

	// The curve is the one of the wrapped key, the template can not say otherwise
	std::vector<CK_BYTE> other = montgomeryOid(strcmp(alg, "X25519") == 0 ? "X448" : "X25519");
	rv = unwrapMontgomeryKey(hSession, &wrap, hKek, v.wrapKw, CKK_EC_MONTGOMERY, &other, CK_FALSE, CK_TRUE, CK_FALSE, CK_TRUE, hKey);
	CPPUNIT_ASSERT(rv == CKR_ATTRIBUTE_READ_ONLY);
	CPPUNIT_ASSERT(hKey == CK_INVALID_HANDLE);
	rv = unwrapMontgomeryKey(hSession, &wrap, hKek, v.wrapKw, CKK_EC_MONTGOMERY, &oid, CK_FALSE, CK_TRUE, CK_FALSE, CK_TRUE, hKey);
	CPPUNIT_ASSERT(rv == CKR_ATTRIBUTE_READ_ONLY);
	CPPUNIT_ASSERT(hKey == CK_INVALID_HANDLE);

	// Nothing was left behind
	rv = unwrapMontgomeryKey(hSession, &wrap, hKek, v.wrapKw, CKK_EC_MONTGOMERY, NULL, CK_FALSE, CK_TRUE, CK_FALSE, CK_TRUE, hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(deriveSecret(hSession, hKey, v.bobPub) == v.shared);
#endif
}

// A Montgomery key travels under an RSA key with CKM_RSA_AES_KEY_WRAP, but not with the
// mechanisms that are for secret keys only
void DeriveTests::testMontgomeryWrapRSA(const char* alg)
{
#ifndef WITH_ED448
	if (strcmp(alg, "X448") == 0)
		return;
#endif
// CKM_RSA_AES_KEY_WRAP is only offered together with CKM_AES_KEY_WRAP_PAD
#ifdef HAVE_AES_KEY_WRAP_PAD
	CK_SESSION_HANDLE hSession = openMontgomerySession();
	const MontgomeryVectors v = montgomeryVectors(alg);
	CK_RV rv;

	CK_MECHANISM genRsa = { CKM_RSA_PKCS_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_ULONG bits = 2048;
	CK_BYTE exponent[] = { 0x01, 0x00, 0x01 };
	CK_BBOOL bTrue = CK_TRUE;
	CK_BBOOL bFalse = CK_FALSE;
	CK_ATTRIBUTE rsaPukAttribs[] = {
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_WRAP, &bTrue, sizeof(bTrue) },
		{ CKA_MODULUS_BITS, &bits, sizeof(bits) },
		{ CKA_PUBLIC_EXPONENT, exponent, sizeof(exponent) }
	};
	CK_ATTRIBUTE rsaPrkAttribs[] = {
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_PRIVATE, &bTrue, sizeof(bTrue) },
		{ CKA_UNWRAP, &bTrue, sizeof(bTrue) }
	};
	CK_OBJECT_HANDLE hRsaPuk = CK_INVALID_HANDLE, hRsaPrk = CK_INVALID_HANDLE;
	rv = CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &genRsa, rsaPukAttribs, 4, rsaPrkAttribs, 3, &hRsaPuk, &hRsaPrk) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_OBJECT_HANDLE hAlice = createMontgomeryPrivate(hSession, alg, v.alicePriv, CK_TRUE, CK_TRUE, CK_TRUE);

	CK_RSA_PKCS_OAEP_PARAMS oaepParams = { CKM_SHA_1, CKG_MGF1_SHA1, CKZ_DATA_SPECIFIED, NULL_PTR, 0 };
	CK_RSA_AES_KEY_WRAP_PARAMS rsaAesParams = { 256, &oaepParams };
	CK_MECHANISM rsaAesWrap = { CKM_RSA_AES_KEY_WRAP, &rsaAesParams, sizeof(rsaAesParams) };
	CK_BYTE wrapped[1024];
	CK_ULONG wrappedLen = sizeof(wrapped);
	rv = CRYPTOKI_F_PTR( C_WrapKey(hSession, &rsaAesWrap, hRsaPuk, hAlice, wrapped, &wrappedLen) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(wrappedLen > 256);

	CK_OBJECT_HANDLE hKey;
	rv = unwrapMontgomeryKey(hSession, &rsaAesWrap, hRsaPrk, std::vector<CK_BYTE>(wrapped, wrapped + wrappedLen), CKK_EC_MONTGOMERY, NULL, CK_FALSE, CK_TRUE, CK_FALSE, CK_TRUE, hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(deriveSecret(hSession, hKey, v.bobPub) == v.shared);
	CPPUNIT_ASSERT(deriveSecret(hSession, hKey, v.base) == v.alicePub);

	// CKM_RSA_PKCS and CKM_RSA_PKCS_OAEP are for secret keys
	CK_MECHANISM rsaPkcs = { CKM_RSA_PKCS, NULL_PTR, 0 };
	wrappedLen = sizeof(wrapped);
	rv = CRYPTOKI_F_PTR( C_WrapKey(hSession, &rsaPkcs, hRsaPuk, hAlice, wrapped, &wrappedLen) );
	CPPUNIT_ASSERT(rv == CKR_KEY_NOT_WRAPPABLE);
	CK_MECHANISM rsaOaep = { CKM_RSA_PKCS_OAEP, &oaepParams, sizeof(oaepParams) };
	wrappedLen = sizeof(wrapped);
	rv = CRYPTOKI_F_PTR( C_WrapKey(hSession, &rsaOaep, hRsaPuk, hAlice, wrapped, &wrappedLen) );
	CPPUNIT_ASSERT(rv == CKR_KEY_NOT_WRAPPABLE);
#endif
}

// The length of a derived key is stored when the template leaves it to the mechanism
void DeriveTests::testMontgomeryDeriveValueLen(const char* alg)
{
#ifndef WITH_ED448
	if (strcmp(alg, "X448") == 0)
		return;
#endif
	CK_SESSION_HANDLE hSession = openMontgomerySession();
	const MontgomeryVectors v = montgomeryVectors(alg);
	CK_OBJECT_HANDLE hPrk = createMontgomeryPrivate(hSession, alg, v.alicePriv, CK_FALSE, CK_TRUE, CK_TRUE);

	CK_ECDH1_DERIVE_PARAMS parms = { CKD_NULL, 0, NULL_PTR, (CK_ULONG)v.bobPub.size(), (CK_BYTE_PTR)&v.bobPub[0] };
	CK_MECHANISM ecdh = { CKM_ECDH1_DERIVE, &parms, sizeof(parms) };
	CK_OBJECT_CLASS keyClass = CKO_SECRET_KEY;
	CK_KEY_TYPE secretType = CKK_GENERIC_SECRET;
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_ULONG zeroLen = 0;
	CK_ULONG sixteen = 16;

	// No length in the template, then zero, then a requested one
	CK_ATTRIBUTE noLen[] = {
		{ CKA_CLASS, &keyClass, sizeof(keyClass) },
		{ CKA_KEY_TYPE, &secretType, sizeof(secretType) },
		{ CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
		{ CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
	};
	CK_ATTRIBUTE zeroAttribs[] = {
		{ CKA_CLASS, &keyClass, sizeof(keyClass) },
		{ CKA_KEY_TYPE, &secretType, sizeof(secretType) },
		{ CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
		{ CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
		{ CKA_VALUE_LEN, &zeroLen, sizeof(zeroLen) }
	};
	CK_ATTRIBUTE sixteenAttribs[] = {
		{ CKA_CLASS, &keyClass, sizeof(keyClass) },
		{ CKA_KEY_TYPE, &secretType, sizeof(secretType) },
		{ CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
		{ CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
		{ CKA_VALUE_LEN, &sixteen, sizeof(sixteen) }
	};

	CK_OBJECT_HANDLE hKey = CK_INVALID_HANDLE;
	CK_RV rv = CRYPTOKI_F_PTR( C_DeriveKey(hSession, &ecdh, hPrk, noLen, 4, &hKey) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(getAttr(hSession, hKey, CKA_VALUE) == v.shared);
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hKey, CKA_VALUE_LEN)) == v.shared.size());

	hKey = CK_INVALID_HANDLE;
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSession, &ecdh, hPrk, zeroAttribs, 5, &hKey) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(getAttr(hSession, hKey, CKA_VALUE) == v.shared);
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hKey, CKA_VALUE_LEN)) == v.shared.size());

	// A requested length cuts the secret from the leading end and is what is reported
	hKey = CK_INVALID_HANDLE;
	rv = CRYPTOKI_F_PTR( C_DeriveKey(hSession, &ecdh, hPrk, sixteenAttribs, 5, &hKey) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(getAttr(hSession, hKey, CKA_VALUE) == std::vector<CK_BYTE>(v.shared.end() - 16, v.shared.end()));
	CPPUNIT_ASSERT(getUlongAttr(getAttr(hSession, hKey, CKA_VALUE_LEN)) == 16);
}

// A PKCS#8 value may carry (empty) optional attributes. CKM_AES_KEY_WRAP then pads it with zeros
// to a multiple of 8 bytes, which are not part of the key.
void DeriveTests::testMontgomeryUnwrapPaddedPkcs8(const char* alg)
{
#ifndef WITH_ED448
	if (strcmp(alg, "X448") == 0)
		return;
#endif
#ifdef HAVE_AES_KEY_WRAP
	CK_SESSION_HANDLE hSession = openMontgomerySession();
	const MontgomeryVectors v = montgomeryVectors(alg);
	const bool x25519 = strcmp(alg, "X25519") == 0;
	CK_RV rv;

	// PrivateKeyInfo, version 0, the curve, the key in an OCTET STRING in an OCTET STRING, and an
	// empty [0] IMPLICIT Attributes: 50 bytes for X25519, 74 for X448
	std::vector<CK_BYTE> pkcs8;
	if (x25519)
	{
		CK_BYTE head[] = { 0x30, 0x30, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20 };
		pkcs8.assign(head, head + sizeof(head));
	}
	else
	{
		CK_BYTE head[] = { 0x30, 0x48, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6f, 0x04, 0x3a, 0x04, 0x38 };
		pkcs8.assign(head, head + sizeof(head));
	}
	pkcs8.insert(pkcs8.end(), v.alicePriv.begin(), v.alicePriv.end());
	pkcs8.push_back(0xa0);
	pkcs8.push_back(0x00);
	CPPUNIT_ASSERT(pkcs8.size() % 8 != 0);

	CK_OBJECT_HANDLE hKek = createAesWrapKey(hSession, wrapKekValue(), CK_TRUE, CK_TRUE);
	CK_MECHANISM wrap = { CKM_AES_KEY_WRAP, NULL_PTR, 0 };
	CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
	CK_KEY_TYPE genericType = CKK_GENERIC_SECRET;
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;

	// The zero padded value, and one whose padding is not all zero
	for (int variant = 0; variant < 2; variant++)
	{
		std::vector<CK_BYTE> padded = pkcs8;
		while (padded.size() % 8 != 0)
			padded.push_back(0x00);
		if (variant == 1)
			padded[padded.size() - 1] = 0x01;

		// Wrapping a generic secret key of that value gives the wrapped value
		CK_ATTRIBUTE blobAttribs[] = {
			{ CKA_CLASS, &secretClass, sizeof(secretClass) },
			{ CKA_KEY_TYPE, &genericType, sizeof(genericType) },
			{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
			{ CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
			{ CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
			{ CKA_VALUE, &padded[0], padded.size() }
		};
		CK_OBJECT_HANDLE hBlob = CK_INVALID_HANDLE;
		rv = CRYPTOKI_F_PTR( C_CreateObject(hSession, blobAttribs, 6, &hBlob) );
		CPPUNIT_ASSERT(rv == CKR_OK);
		CK_BYTE wrapped[256];
		CK_ULONG wrappedLen = sizeof(wrapped);
		rv = CRYPTOKI_F_PTR( C_WrapKey(hSession, &wrap, hKek, hBlob, wrapped, &wrappedLen) );
		CPPUNIT_ASSERT(rv == CKR_OK);

		CK_OBJECT_HANDLE hKey = CK_INVALID_HANDLE;
		rv = unwrapMontgomeryKey(hSession, &wrap, hKek, std::vector<CK_BYTE>(wrapped, wrapped + wrappedLen), CKK_EC_MONTGOMERY, NULL, CK_FALSE, CK_FALSE, CK_TRUE, CK_TRUE, hKey);
		if (variant == 0)
		{
			CPPUNIT_ASSERT(rv == CKR_OK);
			CPPUNIT_ASSERT(getAttr(hSession, hKey, CKA_VALUE) == v.alicePriv);
			CPPUNIT_ASSERT(deriveSecret(hSession, hKey, v.bobPub) == v.shared);
		}
		else
		{
			CPPUNIT_ASSERT(rv != CKR_OK);
		}
	}
#endif
}

// Without Ed448 there is no X448 either, and generating it says so
void DeriveTests::testMontgomeryX448Unsupported()
{
#ifndef WITH_ED448
	CK_SESSION_HANDLE hSession = openMontgomerySession();
	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE, hPrk = CK_INVALID_HANDLE;
	std::vector<CK_BYTE> x448 = { 0x06, 0x03, 0x2b, 0x65, 0x6f };
	CK_RV rv = generateMontgomeryKeyPairWith(CKM_EC_MONTGOMERY_KEY_PAIR_GEN, CKK_EC_MONTGOMERY, x448, hSession, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_CURVE_NOT_SUPPORTED);
	CPPUNIT_ASSERT(hPuk == CK_INVALID_HANDLE && hPrk == CK_INVALID_HANDLE);
#endif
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

