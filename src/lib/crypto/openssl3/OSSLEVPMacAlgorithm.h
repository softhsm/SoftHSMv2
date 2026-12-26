/*
 * Copyright (c) 2010 .SE (The Internet Infrastructure Foundation)
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLEVPMacAlgorithm.h

 OpenSSL HMAC algorithm base class
 *****************************************************************************/

#ifndef _SOFTHSM_V2_OSSLEVPMACALGORITHM_H
#define _SOFTHSM_V2_OSSLEVPMACALGORITHM_H

#include "config.h"
#include "OSSLEVPMac.h"
#include <openssl/core_names.h>

class OSSLEVPMacAlgorithm : public OSSLEVPMac
{
public:
	// Constructor
	OSSLEVPMacAlgorithm() : OSSLEVPMac("HMAC", OSSL_MAC_PARAM_DIGEST) { }

protected:
	// Return the right hash for the operation
	virtual const EVP_MD* getEVPHash() const = 0;

	virtual const char* getAlgorithmName() const
	{
		const EVP_MD* hash = getEVPHash();

		return hash == NULL ? NULL : EVP_MD_get0_name(hash);
	}
};

#endif // !_SOFTHSM_V2_OSSLEVPMACALGORITHM_H
