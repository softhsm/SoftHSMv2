/*
 * Copyright (c) 2010 SURFnet bv
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLDSAGen.cpp

 OpenSSL DSA key and parameter generation with the provider API
 *****************************************************************************/

#include "config.h"
#include "log.h"
#include "OSSLDSA.h"
#include "DSAParameters.h"
#include "OSSLDSAKeyPair.h"
#include "OSSLPKey.h"
#include <openssl/dsa.h>
#include <openssl/err.h>

// Key factory
bool OSSLDSA::generateKeyPair(AsymmetricKeyPair** ppKeyPair, AsymmetricParameters* parameters, RNG* /*rng = NULL */)
{
	// Check parameters
	if ((ppKeyPair == NULL) ||
	    (parameters == NULL))
	{
		return false;
	}

	if (!parameters->areOfType(DSAParameters::type))
	{
		ERROR_MSG("Invalid parameters supplied for DSA key generation");

		return false;
	}

	DSAParameters* params = (DSAParameters*) parameters;

	// Load the domain parameters
	OSSLParamBuilder bld;
	bld.addBN(OSSL_PKEY_PARAM_FFC_P, params->getP());
	bld.addBN(OSSL_PKEY_PARAM_FFC_Q, params->getQ());
	bld.addBN(OSSL_PKEY_PARAM_FFC_G, params->getG());

	EVP_PKEY* domain = bld.newKey("DSA", EVP_PKEY_KEY_PARAMETERS);
	if (domain == NULL)
	{
		ERROR_MSG("Could not load the DSA parameters (0x%08X)", ERR_get_error());

		return false;
	}

	// Generate the key-pair
	EVP_PKEY* dsa = OSSL::generateKey(domain);
	EVP_PKEY_free(domain);
	if (dsa == NULL)
	{
		ERROR_MSG("DSA key generation failed (0x%08X)", ERR_get_error());

		return false;
	}

	// Create an asymmetric key-pair object to return
	OSSLDSAKeyPair* kp = new OSSLDSAKeyPair();

	((OSSLDSAPublicKey*) kp->getPublicKey())->setFromOSSL(dsa);
	((OSSLDSAPrivateKey*) kp->getPrivateKey())->setFromOSSL(dsa);

	*ppKeyPair = kp;

	// Release the key
	EVP_PKEY_free(dsa);

	return true;
}

bool OSSLDSA::generateParameters(AsymmetricParameters** ppParams, void* parameters /* = NULL */, RNG* /*rng = NULL*/)
{
	if ((ppParams == NULL) || (parameters == NULL))
	{
		return false;
	}

	size_t bitLen = (size_t) parameters;

	if (bitLen < getMinKeySize() || bitLen > getMaxKeySize())
	{
		ERROR_MSG("This DSA key size is not supported");

		return false;
	}

	// The size of q that the classic API pairs with the size of p
	int qBitLen = bitLen < 2048 ? 160 : 256;

	EVP_PKEY* dsa = NULL;
	EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(NULL, "DSA", NULL);
	if (ctx == NULL ||
	    EVP_PKEY_paramgen_init(ctx) <= 0 ||
	    EVP_PKEY_CTX_set_dsa_paramgen_bits(ctx, bitLen) <= 0 ||
	    EVP_PKEY_CTX_set_dsa_paramgen_q_bits(ctx, qBitLen) <= 0 ||
	    EVP_PKEY_paramgen(ctx, &dsa) <= 0)
	{
		ERROR_MSG("Failed to generate %d bit DSA parameters (0x%08X)", (int) bitLen, ERR_get_error());

		EVP_PKEY_CTX_free(ctx);

		return false;
	}

	EVP_PKEY_CTX_free(ctx);

	// Store the DSA parameters
	ByteString p, q, g;
	if (!OSSL::getBNParam(dsa, OSSL_PKEY_PARAM_FFC_P, p) ||
	    !OSSL::getBNParam(dsa, OSSL_PKEY_PARAM_FFC_Q, q) ||
	    !OSSL::getBNParam(dsa, OSSL_PKEY_PARAM_FFC_G, g))
	{
		ERROR_MSG("Failed to get the generated DSA parameters");

		EVP_PKEY_free(dsa);

		return false;
	}

	DSAParameters* params = new DSAParameters();

	params->setP(p);
	params->setQ(q);
	params->setG(g);

	*ppParams = params;

	EVP_PKEY_free(dsa);

	return true;
}
