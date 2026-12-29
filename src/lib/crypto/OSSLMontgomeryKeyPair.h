/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLMontgomeryKeyPair.h

 OpenSSL Montgomery (X25519/X448) key-pair class
 *****************************************************************************/

#ifndef _SOFTHSM_V2_OSSLMONTGOMERYKEYPAIR_H
#define _SOFTHSM_V2_OSSLMONTGOMERYKEYPAIR_H

#include "config.h"
#include "AsymmetricKeyPair.h"
#include "OSSLMontgomeryPublicKey.h"
#include "OSSLMontgomeryPrivateKey.h"

class OSSLMontgomeryKeyPair : public AsymmetricKeyPair
{
public:
	// Return the public key
	virtual PublicKey* getPublicKey();
	virtual const PublicKey* getConstPublicKey() const;

	// Return the private key
	virtual PrivateKey* getPrivateKey();
	virtual const PrivateKey* getConstPrivateKey() const;

private:
	// The public key
	OSSLMontgomeryPublicKey pubKey;

	// The private key
	OSSLMontgomeryPrivateKey privKey;
};

#endif // !_SOFTHSM_V2_OSSLMONTGOMERYKEYPAIR_H
