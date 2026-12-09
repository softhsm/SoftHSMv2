/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * Tests the AES key file reader of softhsm2-util: a stream that delivers
 * some bytes and then fails must not yield a (truncated) key.
 */

#include <config.h>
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

static bool run(size_t total, bool failAtEnd, size_t* outLen)
{
	unsigned char buf[SOFTHSM_UTIL_MAX_AES_KEY_FILE_SIZE];
	Cookie ck = { total, 0, failAtEnd };
	FILE* fp = openStream(&ck);
	if (fp == NULL)
	{
		fprintf(stderr, "FAIL: fopencookie\n");
		exit(1);
	}
	*outLen = 0;
	bool rv = crypto_read_aes_key_stream(fp, buf, sizeof(buf), outLen);
	fclose(fp);
	return rv;
}

int main()
{
	size_t len;

	// 16 bytes followed by an I/O error: must not be accepted as AES-128
	check(!run(16, true, &len), "partial read then I/O error (16 bytes)");
	check(!run(32, true, &len), "partial read then I/O error (32 bytes)");

	// Complete reads of every valid AES length
	check(run(16, false, &len) && len == 16, "16 byte key");
	check(run(24, false, &len) && len == 24, "24 byte key");
	check(run(32, false, &len) && len == 32, "32 byte key");

	// Invalid lengths
	check(!run(0, false, &len), "empty file");
	check(!run(17, false, &len), "17 byte file");
	check(!run(SOFTHSM_UTIL_MAX_AES_KEY_FILE_SIZE, false, &len), "oversized file");

	return failures == 0 ? 0 : 1;
}

#endif
