/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 MontgomeryPublicKey.h

 Montgomery (X25519/X448) public key class
 *****************************************************************************/

#ifndef _SOFTHSM_V2_MONTGOMERYPUBLICKEY_H
#define _SOFTHSM_V2_MONTGOMERYPUBLICKEY_H

#include "config.h"
#include "PublicKey.h"

class MontgomeryPublicKey : public PublicKey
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

	// Setters for the public key components
	virtual void setEC(const ByteString& inEC);
	virtual void setA(const ByteString& inA);

	// Getters for the public key components
	virtual const ByteString& getEC() const;
	virtual const ByteString& getA() const;

	// Serialisation
	virtual ByteString serialise() const;
	virtual bool deserialise(ByteString& serialised);

protected:
	// The curve, and the public value as a DER encoded OCTET STRING (CKA_EC_POINT)
	ByteString ec, a;
};

#endif // !_SOFTHSM_V2_MONTGOMERYPUBLICKEY_H
