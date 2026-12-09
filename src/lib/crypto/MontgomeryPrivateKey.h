/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 MontgomeryPrivateKey.h

 Montgomery (X25519/X448) private key class
 *****************************************************************************/

#ifndef _SOFTHSM_V2_MONTGOMERYPRIVATEKEY_H
#define _SOFTHSM_V2_MONTGOMERYPRIVATEKEY_H

#include "config.h"
#include "PrivateKey.h"

class MontgomeryPrivateKey : public PrivateKey
{
public:
	// The type
	static const char* type;

	// Check if the key is of the given type
	virtual bool isOfType(const char* inType);

	// Get the bit length
	virtual unsigned long getBitLength() const;

	// Get the output length, the size of the derived secret in bytes
	virtual unsigned long getOutputLength() const;

	// Setters for the private key components
	virtual void setK(const ByteString& inK);
	virtual void setEC(const ByteString& inEC);

	// Getters for the private key components
	virtual const ByteString& getK() const;
	virtual const ByteString& getEC() const;

	// Serialisation
	virtual ByteString serialise() const;
	virtual bool deserialise(ByteString& serialised);

protected:
	// The private scalar, raw
	ByteString k;

	// The curve
	ByteString ec;
};

#endif // !_SOFTHSM_V2_MONTGOMERYPRIVATEKEY_H
