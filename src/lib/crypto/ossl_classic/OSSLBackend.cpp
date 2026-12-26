/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLBackend.cpp

 Set up of the backends for the libraries without engines (LibreSSL, AWS-LC)
 *****************************************************************************/

#include "config.h"
#include "OSSLCryptoFactory.h"
#include <openssl/evp.h>

void OSSLCryptoFactory::initBackend()
{
	// Initialise the library
	OpenSSL_add_all_algorithms();
}

void OSSLCryptoFactory::cleanupBackend()
{
}
