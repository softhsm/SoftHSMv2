/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 MontgomeryUtil.h

 Helpers for the Montgomery (X25519/X448) key types
 *****************************************************************************/

#ifndef _SOFTHSM_V2_MONTGOMERYUTIL_H
#define _SOFTHSM_V2_MONTGOMERYUTIL_H

#include "config.h"
#include "ByteString.h"

class MontgomeryUtil
{
public:
	enum CurveFamily { UnknownCurve, Edwards, Montgomery };

	// Classify a CKA_EC_PARAMS value, either a DER encoded OID or a curve name
	// as PrintableString, as Ed25519/Ed448 (Edwards) or X25519/X448 (Montgomery)
	static CurveFamily getCurveFamily(const ByteString& ecParams);
};

#endif // !_SOFTHSM_V2_MONTGOMERYUTIL_H
