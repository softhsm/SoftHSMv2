/*
 * Copyright (c) 2010 SURFnet bv
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLDHGen.cpp

 OpenSSL Diffie-Hellman key and parameter generation with the provider API
 *****************************************************************************/

#include "config.h"
#include "log.h"
#include "OSSLDH.h"
#include "DHParameters.h"
#include "OSSLDHKeyPair.h"
#include "OSSLPKey.h"
#include <openssl/dh.h>
#include <openssl/err.h>

// Key factory
bool OSSLDH::generateKeyPair(AsymmetricKeyPair** ppKeyPair, AsymmetricParameters* parameters, RNG* /*rng = NULL */)
{
	// Check parameters
	if ((ppKeyPair == NULL) ||
	    (parameters == NULL))
	{
		return false;
	}

	if (!parameters->areOfType(DHParameters::type))
	{
		ERROR_MSG("Invalid parameters supplied for DH key generation");

		return false;
	}

	DHParameters* params = (DHParameters*) parameters;

	// Load the domain parameters
	OSSLParamBuilder bld;
	bld.addBN(OSSL_PKEY_PARAM_FFC_P, params->getP());
	bld.addBN(OSSL_PKEY_PARAM_FFC_G, params->getG());
	if (params->getXBitLength() > 0)
	{
		bld.addUInt(OSSL_PKEY_PARAM_DH_PRIV_LEN, params->getXBitLength());
	}

	EVP_PKEY* domain = bld.newKey("DH", EVP_PKEY_KEY_PARAMETERS);
	if (domain == NULL)
	{
		ERROR_MSG("Could not load the DH parameters (0x%08X)", ERR_get_error());

		return false;
	}

	// Generate the key-pair
	EVP_PKEY* dh = OSSL::generateKey(domain);
	EVP_PKEY_free(domain);
	if (dh == NULL)
	{
		ERROR_MSG("DH key generation failed (0x%08X)", ERR_get_error());

		return false;
	}

	// Create an asymmetric key-pair object to return
	OSSLDHKeyPair* kp = new OSSLDHKeyPair();

	((OSSLDHPublicKey*) kp->getPublicKey())->setFromOSSL(dh);
	((OSSLDHPrivateKey*) kp->getPrivateKey())->setFromOSSL(dh);

	*ppKeyPair = kp;

	// Release the key
	EVP_PKEY_free(dh);

	return true;
}

bool OSSLDH::generateParameters(AsymmetricParameters** ppParams, void* parameters /* = NULL */, RNG* /*rng = NULL*/)
{
	if ((ppParams == NULL) || (parameters == NULL))
	{
		return false;
	}

	size_t bitLen = (size_t) parameters;

	if (bitLen < getMinKeySize() || bitLen > getMaxKeySize())
	{
		ERROR_MSG("This DH key size is not supported");

		return false;
	}

	EVP_PKEY* dh = NULL;
	EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);
	if (ctx == NULL ||
	    EVP_PKEY_paramgen_init(ctx) <= 0 ||
	    EVP_PKEY_CTX_set_dh_paramgen_prime_len(ctx, bitLen) <= 0 ||
	    EVP_PKEY_CTX_set_dh_paramgen_generator(ctx, 2) <= 0 ||
	    EVP_PKEY_paramgen(ctx, &dh) <= 0)
	{
		ERROR_MSG("Failed to generate %d bit DH parameters (0x%08X)", (int) bitLen, ERR_get_error());

		EVP_PKEY_CTX_free(ctx);

		return false;
	}

	EVP_PKEY_CTX_free(ctx);

	// Store the DH parameters
	ByteString p, g;
	if (!OSSL::getBNParam(dh, OSSL_PKEY_PARAM_FFC_P, p) ||
	    !OSSL::getBNParam(dh, OSSL_PKEY_PARAM_FFC_G, g))
	{
		ERROR_MSG("Failed to get the generated DH parameters");

		EVP_PKEY_free(dh);

		return false;
	}

	DHParameters* params = new DHParameters();
	params->setP(p);
	params->setG(g);

	*ppParams = params;

	EVP_PKEY_free(dh);

	return true;
}
