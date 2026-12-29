/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 ec-montgomery-check.cpp

 Test helper for the softhsm2-util import tests. Checks that an imported
 X25519/X448 key pair is stored as a CKK_EC_MONTGOMERY pair (private key with
 CKA_DERIVE and without CKA_SIGN, public key without CKA_VERIFY), then runs
 CKM_ECDH1_DERIVE with the raw public value of a peer key and writes the raw
 shared secret to a file.

 Usage: ec-montgomery-check <module> <pin> <label> <peer-public-file> <secret-out-file>
 *****************************************************************************/

#include <config.h>
#include "cryptoki.h"
#include "library.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#endif

#define CHECK_RV(call) \
	do { \
		CK_RV rv_ = (call); \
		if (rv_ != CKR_OK) \
		{ \
			fprintf(stderr, "ERROR: %s failed: 0x%08lX\n", #call, (unsigned long) rv_); \
			return 1; \
		} \
	} while (0)

static bool getBool(CK_FUNCTION_LIST_PTR p11, CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hObj, CK_ATTRIBUTE_TYPE type, CK_BBOOL& value)
{
	CK_ATTRIBUTE attr = { type, &value, sizeof(value) };
	value = CK_FALSE;
	return p11->C_GetAttributeValue(hSession, hObj, &attr, 1) == CKR_OK && attr.ulValueLen == sizeof(value);
}

static bool getKeyType(CK_FUNCTION_LIST_PTR p11, CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hObj, CK_KEY_TYPE& value)
{
	CK_ATTRIBUTE attr = { CKA_KEY_TYPE, &value, sizeof(value) };
	return p11->C_GetAttributeValue(hSession, hObj, &attr, 1) == CKR_OK && attr.ulValueLen == sizeof(value);
}

static int findKey(CK_FUNCTION_LIST_PTR p11, CK_SESSION_HANDLE hSession, CK_OBJECT_CLASS cls, char* label, CK_OBJECT_HANDLE& hKey)
{
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_CLASS, &cls, sizeof(cls) },
		{ CKA_LABEL, label, (CK_ULONG) strlen(label) }
	};
	CK_ULONG count = 0;
	hKey = CK_INVALID_HANDLE;
	CHECK_RV(p11->C_FindObjectsInit(hSession, tmpl, 2));
	CHECK_RV(p11->C_FindObjects(hSession, &hKey, 1, &count));
	CHECK_RV(p11->C_FindObjectsFinal(hSession));
	if (count != 1)
	{
		fprintf(stderr, "ERROR: key with label %s and class 0x%lX not found\n", label, (unsigned long) cls);
		return 1;
	}
	return 0;
}

static int readFile(const char* path, std::vector<CK_BYTE>& data)
{
	FILE* f = fopen(path, "rb");
	if (f == NULL)
	{
		fprintf(stderr, "ERROR: cannot open %s\n", path);
		return 1;
	}
	CK_BYTE buf[256];
	size_t n;
	while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
		data.insert(data.end(), buf, buf + n);
	fclose(f);
	return 0;
}

int main(int argc, char** argv)
{
	if (argc != 6)
	{
		fprintf(stderr, "Usage: %s <module> <pin> <label> <peer-public-file> <secret-out-file>\n", argv[0]);
		return 2;
	}

#ifdef _WIN32
	// The module's own dependencies (the OpenSSL DLLs) sit next to it, not next to this
	// executable, and the default search of LoadLibrary does not look there
	{
		std::string dir(argv[1]);
		size_t sep = dir.find_last_of("/\\");
		if (sep != std::string::npos && !SetDllDirectoryA(dir.substr(0, sep).c_str()))
		{
			fprintf(stderr, "ERROR: cannot add %s to the DLL search path\n", dir.substr(0, sep).c_str());
			return 1;
		}
	}
#endif

	char* errMsg = NULL;
	void* moduleHandle = NULL;
	CK_C_GetFunctionList getFunctionList = loadLibrary(argv[1], &moduleHandle, &errMsg);
	if (getFunctionList == NULL)
	{
		fprintf(stderr, "ERROR: cannot load %s: %s\n", argv[1], errMsg ? errMsg : "unknown error");
		return 1;
	}
	CK_FUNCTION_LIST_PTR p11 = NULL;
	CHECK_RV(getFunctionList(&p11));
	CHECK_RV(p11->C_Initialize(NULL_PTR));

	CK_SLOT_ID slots[16];
	CK_ULONG nSlots = 16;
	CHECK_RV(p11->C_GetSlotList(CK_TRUE, slots, &nSlots));
	if (nSlots == 0)
	{
		fprintf(stderr, "ERROR: no token present\n");
		return 1;
	}

	CK_SESSION_HANDLE hSession;
	CHECK_RV(p11->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession));
	CHECK_RV(p11->C_Login(hSession, CKU_USER, (CK_UTF8CHAR_PTR) argv[2], (CK_ULONG) strlen(argv[2])));

	CK_OBJECT_HANDLE hPriv, hPub;
	if (findKey(p11, hSession, CKO_PRIVATE_KEY, argv[3], hPriv)) return 1;
	if (findKey(p11, hSession, CKO_PUBLIC_KEY, argv[3], hPub)) return 1;

	CK_KEY_TYPE keyType;
	CK_BBOOL b;
	if (!getKeyType(p11, hSession, hPriv, keyType) || keyType != CKK_EC_MONTGOMERY)
	{
		fprintf(stderr, "ERROR: private key CKA_KEY_TYPE is 0x%lX, expected CKK_EC_MONTGOMERY\n", (unsigned long) keyType);
		return 1;
	}
	if (!getKeyType(p11, hSession, hPub, keyType) || keyType != CKK_EC_MONTGOMERY)
	{
		fprintf(stderr, "ERROR: public key CKA_KEY_TYPE is 0x%lX, expected CKK_EC_MONTGOMERY\n", (unsigned long) keyType);
		return 1;
	}
	if (!getBool(p11, hSession, hPriv, CKA_DERIVE, b) || b != CK_TRUE)
	{
		fprintf(stderr, "ERROR: private key must have CKA_DERIVE set\n");
		return 1;
	}
	if (!getBool(p11, hSession, hPriv, CKA_SIGN, b) || b != CK_FALSE)
	{
		fprintf(stderr, "ERROR: private key must not have CKA_SIGN set\n");
		return 1;
	}
	if (!getBool(p11, hSession, hPub, CKA_VERIFY, b) || b != CK_FALSE)
	{
		fprintf(stderr, "ERROR: public key must not have CKA_VERIFY set\n");
		return 1;
	}

	std::vector<CK_BYTE> peer;
	if (readFile(argv[4], peer)) return 1;

	CK_ECDH1_DERIVE_PARAMS params = { CKD_NULL, 0, NULL_PTR, (CK_ULONG) peer.size(), &peer[0] };
	CK_MECHANISM mech = { CKM_ECDH1_DERIVE, &params, sizeof(params) };
	CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
	CK_KEY_TYPE secretType = CKK_GENERIC_SECRET;
	CK_BBOOL ckTrue = CK_TRUE, ckFalse = CK_FALSE;
	CK_ATTRIBUTE secretTmpl[] = {
		{ CKA_CLASS, &secretClass, sizeof(secretClass) },
		{ CKA_KEY_TYPE, &secretType, sizeof(secretType) },
		{ CKA_TOKEN, &ckFalse, sizeof(ckFalse) },
		{ CKA_SENSITIVE, &ckFalse, sizeof(ckFalse) },
		{ CKA_EXTRACTABLE, &ckTrue, sizeof(ckTrue) }
	};
	CK_OBJECT_HANDLE hSecret;
	CHECK_RV(p11->C_DeriveKey(hSession, &mech, hPriv, secretTmpl, 5, &hSecret));

	CK_BYTE value[128];
	CK_ATTRIBUTE valueAttr = { CKA_VALUE, value, sizeof(value) };
	CHECK_RV(p11->C_GetAttributeValue(hSession, hSecret, &valueAttr, 1));

	FILE* out = fopen(argv[5], "wb");
	if (out == NULL || fwrite(value, 1, valueAttr.ulValueLen, out) != valueAttr.ulValueLen)
	{
		fprintf(stderr, "ERROR: cannot write %s\n", argv[5]);
		return 1;
	}
	fclose(out);

	p11->C_Finalize(NULL_PTR);
	unloadLibrary(moduleHandle);
	return 0;
}
