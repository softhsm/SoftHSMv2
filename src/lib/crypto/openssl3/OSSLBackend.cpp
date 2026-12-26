/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLBackend.cpp

 Set up of the OpenSSL 3.0+ backend
 *****************************************************************************/

#include "config.h"
#include "OSSLCryptoFactory.h"
#include <openssl/crypto.h>

void OSSLCryptoFactory::initBackend()
{
	// Initialise OpenSSL
	OPENSSL_init_crypto(OPENSSL_INIT_ADD_ALL_CIPHERS | OPENSSL_INIT_ADD_ALL_DIGESTS, NULL);
}

void OSSLCryptoFactory::cleanupBackend()
{
}
