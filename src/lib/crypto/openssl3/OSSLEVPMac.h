/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLEVPMac.h

 OpenSSL MAC algorithm on top of the EVP_MAC interface
 *****************************************************************************/

#ifndef _SOFTHSM_V2_OSSLEVPMAC_H
#define _SOFTHSM_V2_OSSLEVPMAC_H

#include "config.h"
#include "SymmetricKey.h"
#include "MacAlgorithm.h"
#include <openssl/evp.h>

class OSSLEVPMac : public MacAlgorithm
{
public:
	// Destructor
	virtual ~OSSLEVPMac();

	// Signing functions
	virtual bool signInit(const SymmetricKey* key);
	virtual bool signUpdate(const ByteString& dataToSign);
	virtual bool signFinal(ByteString& signature);

	// Verification functions
	virtual bool verifyInit(const SymmetricKey* key);
	virtual bool verifyUpdate(const ByteString& originalData);
	virtual bool verifyFinal(ByteString& signature);

	// Return the MAC size
	virtual size_t getMacSize() const = 0;

protected:
	// The MAC and its parameter that selects the hash or the cipher
	OSSLEVPMac(const char* inMacName, const char* inParamName);

	// Return the name of the hash or the cipher for the operation
	virtual const char* getAlgorithmName() const = 0;

private:
	const char* macName;
	const char* paramName;

	// The current context
	EVP_MAC_CTX* curCTX;

	bool init(const SymmetricKey* key);
	bool update(const ByteString& data);
	bool final(ByteString& mac);
};

#endif // !_SOFTHSM_V2_OSSLEVPMAC_H
