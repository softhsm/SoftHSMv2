/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLEVPMac.cpp

 OpenSSL MAC algorithm on top of the EVP_MAC interface
 *****************************************************************************/

#include "config.h"
#include "log.h"
#include "OSSLEVPMac.h"
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/params.h>

// Constructor
OSSLEVPMac::OSSLEVPMac(const char* inMacName, const char* inParamName)
{
	macName = inMacName;
	paramName = inParamName;
	curCTX = NULL;
}

// Destructor
OSSLEVPMac::~OSSLEVPMac()
{
	EVP_MAC_CTX_free(curCTX);
}

// Signing functions
bool OSSLEVPMac::signInit(const SymmetricKey* key)
{
	// Call the superclass initialiser
	if (!MacAlgorithm::signInit(key))
	{
		return false;
	}

	if (!init(key))
	{
		ByteString dummy;
		MacAlgorithm::signFinal(dummy);

		return false;
	}

	return true;
}

bool OSSLEVPMac::signUpdate(const ByteString& dataToSign)
{
	if (!MacAlgorithm::signUpdate(dataToSign))
	{
		return false;
	}

	if (!update(dataToSign))
	{
		ByteString dummy;
		MacAlgorithm::signFinal(dummy);

		return false;
	}

	return true;
}

bool OSSLEVPMac::signFinal(ByteString& signature)
{
	if (!MacAlgorithm::signFinal(signature))
	{
		return false;
	}

	return final(signature);
}

// Verification functions
bool OSSLEVPMac::verifyInit(const SymmetricKey* key)
{
	// Call the superclass initialiser
	if (!MacAlgorithm::verifyInit(key))
	{
		return false;
	}

	if (!init(key))
	{
		ByteString dummy;
		MacAlgorithm::verifyFinal(dummy);

		return false;
	}

	return true;
}

bool OSSLEVPMac::verifyUpdate(const ByteString& originalData)
{
	if (!MacAlgorithm::verifyUpdate(originalData))
	{
		return false;
	}

	if (!update(originalData))
	{
		ByteString dummy;
		MacAlgorithm::verifyFinal(dummy);

		return false;
	}

	return true;
}

bool OSSLEVPMac::verifyFinal(ByteString& signature)
{
	if (!MacAlgorithm::verifyFinal(signature))
	{
		return false;
	}

	ByteString macResult;
	if (!final(macResult))
	{
		return false;
	}

	return macResult == signature;
}

// Start the MAC with the key
bool OSSLEVPMac::init(const SymmetricKey* key)
{
	// Determine the hash or the cipher
	const char* algorithmName = getAlgorithmName();
	if (algorithmName == NULL)
	{
		ERROR_MSG("Invalid %s algorithm", macName);

		return false;
	}

	// Initialize the context
	EVP_MAC* mac = EVP_MAC_fetch(NULL, macName, NULL);
	if (mac == NULL)
	{
		ERROR_MSG("%s is not available (0x%08X)", macName, ERR_get_error());

		return false;
	}

	EVP_MAC_CTX_free(curCTX);
	curCTX = EVP_MAC_CTX_new(mac);
	EVP_MAC_free(mac);
	if (curCTX == NULL)
	{
		ERROR_MSG("Failed to allocate space for EVP_MAC_CTX");

		return false;
	}

	OSSL_PARAM params[] = {
		OSSL_PARAM_construct_utf8_string(paramName, const_cast<char*>(algorithmName), 0),
		OSSL_PARAM_construct_end()
	};

	if (!EVP_MAC_init(curCTX, key->getKeyBits().const_byte_str(), key->getKeyBits().size(), params))
	{
		ERROR_MSG("EVP_MAC_init failed for %s (0x%08X)", macName, ERR_get_error());

		EVP_MAC_CTX_free(curCTX);
		curCTX = NULL;

		return false;
	}

	return true;
}

// Add data to the MAC
bool OSSLEVPMac::update(const ByteString& data)
{
	if (data.size() == 0) return true;

	if (!EVP_MAC_update(curCTX, data.const_byte_str(), data.size()))
	{
		ERROR_MSG("EVP_MAC_update failed for %s", macName);

		EVP_MAC_CTX_free(curCTX);
		curCTX = NULL;

		return false;
	}

	return true;
}

// Finish the MAC
bool OSSLEVPMac::final(ByteString& mac)
{
	size_t outLen = EVP_MAC_CTX_get_mac_size(curCTX);
	mac.resize(outLen);

	bool rv = outLen > 0 && EVP_MAC_final(curCTX, &mac[0], &outLen, mac.size());
	if (!rv)
	{
		ERROR_MSG("EVP_MAC_final failed for %s", macName);
	}
	else
	{
		mac.resize(outLen);
	}

	EVP_MAC_CTX_free(curCTX);
	curCTX = NULL;

	return rv;
}
