/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <config.h>
#include "softhsm2-util.h"
#include "softhsm2-util-aes.h"

#include <string.h>

bool crypto_read_aes_key_stream(FILE* fp, unsigned char* buf, size_t bufSize, size_t* keyLength)
{
	size_t len = fread(buf, 1, bufSize, fp);
	if (ferror(fp))
	{
		fprintf(stderr, "ERROR: Could not read the secret key file.\n");
		return false;
	}
	if (len != 16 && len != 24 && len != 32)
	{
		fprintf(stderr, "ERROR: The secret key file must contain exactly 16, 24 or 32 bytes.\n");
		return false;
	}
	*keyLength = len;
	return true;
}

// Import an AES secret key from given path
int crypto_import_aes_key
(
	CK_SESSION_HANDLE hSession,
	char* filePath,
	char* label,
	char* objID,
	size_t objIDLen
)
{
	unsigned char aesKeyValue[SOFTHSM_UTIL_MAX_AES_KEY_FILE_SIZE];
	size_t aesKeyLength = 0;
	FILE* fp = fopen(filePath, "rb");
	if (fp == NULL)
	{
		fprintf(stderr, "ERROR: Could not open the secret key file.\n");
		return 1;
	}
	bool readOk = crypto_read_aes_key_stream(fp, aesKeyValue, sizeof(aesKeyValue), &aesKeyLength);
	fclose(fp);
	if (!readOk)
	{
		return 1;
	}

	CK_BBOOL ckTrue = CK_TRUE;
	CK_OBJECT_CLASS keyClass = CKO_SECRET_KEY;
	CK_KEY_TYPE keyType = CKK_AES;
	CK_ATTRIBUTE keyTemplate[] = {
		{ CKA_CLASS,            &keyClass,    sizeof(keyClass) },
		{ CKA_KEY_TYPE,         &keyType,     sizeof(keyType) },
		{ CKA_LABEL,            label,        strlen(label) },
		{ CKA_ID,               objID,        objIDLen },
		{ CKA_TOKEN,            &ckTrue,      sizeof(ckTrue) },
		{ CKA_ENCRYPT,          &ckTrue,      sizeof(ckTrue) },
		{ CKA_DECRYPT,          &ckTrue,      sizeof(ckTrue) },
		{ CKA_SENSITIVE,        &ckTrue,      sizeof(ckTrue) },
        { CKA_VALUE,            aesKeyValue,  aesKeyLength }
	};

	CK_OBJECT_HANDLE hKey;
	CK_RV rv = p11->C_CreateObject(hSession, keyTemplate, 9, &hKey);
	if (rv != CKR_OK)
	{
		fprintf(stderr, "ERROR: Could not save the secret key in the token. "
				"Maybe the algorithm is not supported.\n");
		return 1;
	}

	return 0;
}
