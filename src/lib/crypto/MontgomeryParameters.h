/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 MontgomeryParameters.h

 Montgomery (X25519/X448) curve parameters, only used for key generation
 *****************************************************************************/

#ifndef _SOFTHSM_V2_MONTGOMERYPARAMETERS_H
#define _SOFTHSM_V2_MONTGOMERYPARAMETERS_H

#include "config.h"
#include "ByteString.h"
#include "AsymmetricParameters.h"

class MontgomeryParameters : public AsymmetricParameters
{
public:
	// The type
	static const char* type;

	// Set the curve, a DER encoded OID or PrintableString curve name
	void setEC(const ByteString& inEC);

	// Get the curve
	const ByteString& getEC() const;

	// Are the parameters of the given type?
	virtual bool areOfType(const char* inType);

	// Serialisation
	virtual ByteString serialise() const;
	virtual bool deserialise(ByteString& serialised);

private:
	ByteString ec;
};

#endif // !_SOFTHSM_V2_MONTGOMERYPARAMETERS_H
