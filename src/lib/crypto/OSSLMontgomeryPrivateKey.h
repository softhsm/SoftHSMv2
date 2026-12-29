/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLMontgomeryPrivateKey.h

 OpenSSL Montgomery (X25519/X448) private key class
 *****************************************************************************/

#ifndef _SOFTHSM_V2_OSSLMONTGOMERYPRIVATEKEY_H
#define _SOFTHSM_V2_OSSLMONTGOMERYPRIVATEKEY_H

#include "config.h"
#include "MontgomeryPrivateKey.h"
#include <openssl/evp.h>

class OSSLMontgomeryPrivateKey : public MontgomeryPrivateKey
{
public:
	// Constructors
	OSSLMontgomeryPrivateKey();

	OSSLMontgomeryPrivateKey(const EVP_PKEY* inPKEY);

	// Destructor
	virtual ~OSSLMontgomeryPrivateKey();

	// The type
	static const char* type;

	// Check if the key is of the given type
	virtual bool isOfType(const char* inType);

	// Setters for the private key components
	virtual void setK(const ByteString& inK);
	virtual void setEC(const ByteString& inEC);

	// Encode into PKCS#8 DER
	virtual ByteString PKCS8Encode();

	// Decode from PKCS#8 BER
	virtual bool PKCS8Decode(const ByteString& ber);

	// Set from OpenSSL representation
	virtual void setFromOSSL(const EVP_PKEY* inPKEY);

	// Retrieve the OpenSSL representation of the key
	EVP_PKEY* getOSSLKey();

private:
	// Not copyable, the key owns its EVP_PKEY
	OSSLMontgomeryPrivateKey(const OSSLMontgomeryPrivateKey&);
	OSSLMontgomeryPrivateKey& operator=(const OSSLMontgomeryPrivateKey&);

	// The internal OpenSSL representation
	int nid;
	EVP_PKEY* pkey;

	// Create the OpenSSL representation of the key
	void createOSSLKey();
};

#endif // !_SOFTHSM_V2_OSSLMONTGOMERYPRIVATEKEY_H
