/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 EDDSAUtil.h

 EdDSA convenience functions
 *****************************************************************************/

#ifndef _SOFTHSM_V2_EDDSAUTIL_H
#define _SOFTHSM_V2_EDDSAUTIL_H

#include "config.h"
#ifdef WITH_EDDSA
#include "EDDSAMechanismParam.h"
#include "MechanismParam.h"
#include "ByteString.h"
#include "cryptoki.h"

class EDDSAUtil
{
public:
	EDDSAUtil() = delete;

	// Curve families sharing the EDDSA key classes
	enum CurveFamily { UnknownCurve, Edwards, Montgomery };

	// Classify a CKA_EC_PARAMS value, either a DER encoded OID or a curve name
	// as PrintableString, as Ed25519/Ed448 (Edwards) or X25519/X448 (Montgomery)
	static CurveFamily getCurveFamily(const ByteString& ecParams);

	// Translate the CKM_EDDSA mechanism parameters, if any, into an EDDSAMechanismParam
	static CK_RV getEddsaParam(CK_MECHANISM_PTR pMechanism, EDDSAMechanismParam& eddsaParam, MechanismParam** mechanismParam);

	// Size in bytes of the keys of the CKK_EC_EDWARDS curve named by a DER encoded CKA_EC_PARAMS
	// (an OID or a curveName PrintableString): Ed25519, Ed448, X25519 or X448; 0 otherwise
	static CK_ULONG getKeyLength(const CK_BYTE* params, CK_ULONG paramsLen);

	// Validate the attributes of a CKK_EC_EDWARDS key given to C_CreateObject. The public key
	// point is stored as a DER octet string: a raw CKA_EC_POINT (PKCS#11 v3.1+) is wrapped
	// into ecPoint and its attribute in pTemplate is made to point to it.
	static CK_RV checkKeyTemplate(CK_OBJECT_CLASS objClass, CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount, ByteString& ecPoint);
};

#endif // !WITH_EDDSA
#endif // !_SOFTHSM_V2_EDDSAUTIL_H
