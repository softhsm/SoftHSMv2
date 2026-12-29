/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLMontgomeryPublicKey.h

 OpenSSL Montgomery (X25519/X448) public key class
 *****************************************************************************/

#ifndef _SOFTHSM_V2_OSSLMONTGOMERYPUBLICKEY_H
#define _SOFTHSM_V2_OSSLMONTGOMERYPUBLICKEY_H

#include "config.h"
#include "MontgomeryPublicKey.h"
#include <openssl/evp.h>

class OSSLMontgomeryPublicKey : public MontgomeryPublicKey
{
public:
	// Constructors
	OSSLMontgomeryPublicKey();

	OSSLMontgomeryPublicKey(const EVP_PKEY* inPKEY);

	// Destructor
	virtual ~OSSLMontgomeryPublicKey();

	// The type
	static const char* type;

	// Check if the key is of the given type
	virtual bool isOfType(const char* inType);

	// Setters for the public key components
	virtual void setEC(const ByteString& inEC);
	virtual void setA(const ByteString& inA);

	// Set from OpenSSL representation
	virtual void setFromOSSL(const EVP_PKEY* inPKEY);

	// Retrieve the OpenSSL representation of the key
	EVP_PKEY* getOSSLKey();

private:
	// Not copyable, the key owns its EVP_PKEY
	OSSLMontgomeryPublicKey(const OSSLMontgomeryPublicKey&);
	OSSLMontgomeryPublicKey& operator=(const OSSLMontgomeryPublicKey&);

	// The internal OpenSSL representation
	int nid;
	EVP_PKEY* pkey;

	// Create the OpenSSL representation of the key
	void createOSSLKey();
};

#endif // !_SOFTHSM_V2_OSSLMONTGOMERYPUBLICKEY_H
