/*
 * Copyright (c) 2017 SURFnet bv
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLEVPCMacAlgorithm.h

 OpenSSL CMAC algorithm base class
 *****************************************************************************/

#ifndef _SOFTHSM_V2_OSSLEVPCMACALGORITHM_H
#define _SOFTHSM_V2_OSSLEVPCMACALGORITHM_H

#include "config.h"
#include "OSSLEVPMac.h"
#include <openssl/core_names.h>

class OSSLEVPCMacAlgorithm : public OSSLEVPMac
{
public:
	// Constructor
	OSSLEVPCMacAlgorithm() : OSSLEVPMac("CMAC", OSSL_MAC_PARAM_CIPHER) { }

protected:
	// Return the right cipher for the operation
	virtual const EVP_CIPHER* getEVPCipher() const = 0;

	virtual const char* getAlgorithmName() const
	{
		const EVP_CIPHER* cipher = getEVPCipher();

		return cipher == NULL ? NULL : EVP_CIPHER_get0_name(cipher);
	}
};

#endif // !_SOFTHSM_V2_OSSLEVPCMACALGORITHM_H
