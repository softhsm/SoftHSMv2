/*
 * Copyright (c) 2010 SURFnet bv
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLBackend.cpp

 Set up of the OpenSSL 1.x API backend: the RDRAND and GOST engines
 *****************************************************************************/

#include "config.h"
#include "log.h"
#include "OSSLCryptoFactory.h"
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#if !defined(WITHOUT_OPENSSL_ENGINES) && !defined(OPENSSL_NO_ENGINE)
#define WITH_ENGINES 1
#include <openssl/engine.h>
#endif
#ifdef WITH_GOST
#include <openssl/objects.h>
#endif

#ifdef WITH_ENGINES
// The RDRAND engine that is the default for the RAND methods
static ENGINE* rdrand_engine = NULL;

#ifdef WITH_GOST
// The GOST engine
static ENGINE* eg = NULL;

// Load the GOST engine and get the GOST R 34.11-94 digest from it
static const EVP_MD* initGOST()
{
	OPENSSL_init_crypto(OPENSSL_INIT_ENGINE_ALL_BUILTIN |
			    OPENSSL_INIT_ENGINE_RDRAND |
			    OPENSSL_INIT_LOAD_CRYPTO_STRINGS |
			    OPENSSL_INIT_ADD_ALL_CIPHERS |
			    OPENSSL_INIT_ADD_ALL_DIGESTS |
			    OPENSSL_INIT_LOAD_CONFIG, NULL);

	eg = ENGINE_by_id("gost");
	if (eg == NULL)
	{
		ERROR_MSG("can't get the GOST engine");
		return NULL;
	}
	if (ENGINE_init(eg) <= 0)
	{
		ENGINE_free(eg);
		eg = NULL;
		ERROR_MSG("can't initialize the GOST engine");
		return NULL;
	}
	// better than digest_gost
	const EVP_MD* md = ENGINE_get_digest(eg, NID_id_GostR3411_94);
	if (md == NULL)
	{
		ERROR_MSG("can't get the GOST digest");
		goto err;
	}
	// from the openssl.cnf
	if (ENGINE_register_pkey_asn1_meths(eg) <= 0)
	{
		ERROR_MSG("can't register ASN.1 for the GOST engine");
		goto err;
	}
	if (ENGINE_ctrl_cmd_string(eg,
				   "CRYPT_PARAMS",
				   "id-Gost28147-89-CryptoPro-A-ParamSet",
				   0) <= 0)
	{
		ERROR_MSG("can't set params of the GOST engine");
		goto err;
	}
	return md;

err:
	ENGINE_finish(eg);
	ENGINE_free(eg);
	eg = NULL;
	return NULL;
}
#endif
#endif

void OSSLCryptoFactory::initBackend()
{
#ifdef WITH_GOST
	EVP_GOST_34_11 = NULL;
#endif

	// Initialise OpenSSL
	OpenSSL_add_all_algorithms();

#ifdef WITH_ENGINES
	// Make sure RDRAND is loaded first
	ENGINE_load_rdrand();
	// Locate the engine
	rdrand_engine = ENGINE_by_id("rdrand");
	// Use RDRAND if available
	if (rdrand_engine != NULL)
	{
		// Initialize RDRAND engine
		if (!ENGINE_init(rdrand_engine))
		{
			WARNING_MSG("ENGINE_init returned %lu\n", ERR_get_error());
		}
		// Set RDRAND engine as the default for RAND_ methods
		else if (!ENGINE_set_default(rdrand_engine, ENGINE_METHOD_RAND))
		{
			WARNING_MSG("ENGINE_set_default returned %lu\n", ERR_get_error());
		}
	}
	else
	{
		// Clear OpenSSL error queue if rdrand engine is unavailable
		ERR_clear_error();
	}

#ifdef WITH_GOST
	EVP_GOST_34_11 = initGOST();
#endif
#endif
}

void OSSLCryptoFactory::cleanupBackend()
{
#ifdef WITH_ENGINES
	// OpenSSL registers an atexit() handler to run OPENSSL_cleanup().
	// If that has already happened we must not attempt to free any
	// ENGINEs because they'll already have been destroyed and the
	// use-after-free would cause a deadlock or crash.
	//
	// Detect that situation because reinitialisation will fail
	// after OPENSSL_cleanup() has run.
	(void)ERR_set_mark();
	bool ossl_shutdown = !OPENSSL_init_crypto(OPENSSL_INIT_ENGINE_RDRAND, NULL);
	(void)ERR_pop_to_mark();

	if (ossl_shutdown) return;

#ifdef WITH_GOST
	// Finish the GOST engine
	if (eg != NULL)
	{
		ENGINE_finish(eg);
		ENGINE_free(eg);
		eg = NULL;
	}
#endif

	// Finish the rd_rand engine
	ENGINE_finish(rdrand_engine);
	ENGINE_free(rdrand_engine);
	rdrand_engine = NULL;
#endif
}
