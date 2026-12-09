/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * Import-level test of softhsm2-util's AES key import: fopen() is interposed
 * to hand out streams that deliver some bytes and then fail, and the PKCS#11
 * function list is a mock counting C_CreateObject calls. A failed read must
 * never reach C_CreateObject.
 */

#include <config.h>
#include "softhsm2-util.h"
#include "softhsm2-util-aes.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __GLIBC__
#define _GNU_SOURCE_COOKIE 1
#endif

#ifndef _GNU_SOURCE_COOKIE
int main()
{
	fprintf(stderr, "fopencookie not available, skipping.\n");
	return 77;
}
#else

struct Cookie
{
	size_t total;     // bytes handed out before the stream fails/ends
	size_t pos;
	bool failAtEnd;   // I/O error (true) or EOF (false) once total is reached
};

static ssize_t cookieRead(void* c, char* buf, size_t size)
{
	Cookie* ck = (Cookie*) c;
	if (ck->pos >= ck->total)
	{
		return ck->failAtEnd ? -1 : 0;
	}
	size_t n = ck->total - ck->pos;
	if (n > size) n = size;
	memset(buf, 0xAB, n);
	ck->pos += n;
	return (ssize_t) n;
}

static FILE* openStream(Cookie* ck)
{
	cookie_io_functions_t f = { cookieRead, NULL, NULL, NULL };
	return fopencookie(ck, "r", f);
}

static int failures = 0;

static void check(bool cond, const char* what)
{
	if (!cond)
	{
		fprintf(stderr, "FAIL: %s\n", what);
		failures++;
	}
}

static Cookie gCookie;

// Interposes libc's fopen for the whole executable (including the importer).
extern "C" FILE* fopen(const char* path, const char* mode)
{
	if (strcmp(path, "cookie-key") == 0)
	{
		return openStream(&gCookie);
	}
	return NULL;
}

CK_FUNCTION_LIST_PTR p11;

static int createCalls = 0;
static CK_ULONG createdValueLen = 0;

static CK_RV mockCreateObject(CK_SESSION_HANDLE, CK_ATTRIBUTE_PTR t, CK_ULONG n, CK_OBJECT_HANDLE_PTR)
{
	createCalls++;
	for (CK_ULONG i = 0; i < n; i++)
	{
		if (t[i].type == CKA_VALUE) createdValueLen = t[i].ulValueLen;
	}
	return CKR_OK;
}

// Returns the importer's result; createCalls/createdValueLen describe what was created
static int run(size_t total, bool failAtEnd)
{
	gCookie.total = total;
	gCookie.pos = 0;
	gCookie.failAtEnd = failAtEnd;
	createCalls = 0;
	createdValueLen = 0;
	char path[] = "cookie-key", label[] = "l", id[] = { 1 };
	return crypto_import_aes_key(1, path, label, id, sizeof(id));
}

int main()
{
	CK_FUNCTION_LIST list;
	memset(&list, 0, sizeof(list));
	list.C_CreateObject = mockCreateObject;
	p11 = &list;

	// 16 or 32 bytes followed by an I/O error: import must fail, nothing created
	check(run(16, true) != 0 && createCalls == 0, "partial read then I/O error (16 bytes)");
	check(run(32, true) != 0 && createCalls == 0, "partial read then I/O error (32 bytes)");

	// Complete reads of every valid AES length are imported once, in full
	check(run(16, false) == 0 && createCalls == 1 && createdValueLen == 16, "16 byte key");
	check(run(24, false) == 0 && createCalls == 1 && createdValueLen == 24, "24 byte key");
	check(run(32, false) == 0 && createCalls == 1 && createdValueLen == 32, "32 byte key");

	// Invalid lengths are rejected before creation
	check(run(0, false) != 0 && createCalls == 0, "empty file");
	check(run(17, false) != 0 && createCalls == 0, "17 byte file");
	check(run(SOFTHSM_UTIL_MAX_AES_KEY_FILE_SIZE, false) != 0 && createCalls == 0, "oversized file");

	return failures == 0 ? 0 : 1;
}

#endif
