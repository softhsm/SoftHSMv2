/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 MLDSAUtil.h

 ML-DSA convenience functions
 *****************************************************************************/

#ifndef _SOFTHSM_V2_MLDSAUTIL_H
#define _SOFTHSM_V2_MLDSAUTIL_H

#include "config.h"
#ifdef WITH_ML_DSA
#include "MLDSAPrivateKey.h"
#include "MLDSAPublicKey.h"
#include "MLDSAParameters.h"
#include "MLDSAMechanismParam.h"
#include "CryptoFactory.h"
#include "ByteString.h"
#include "Token.h"
#include "OSObject.h"

class MLDSAUtil
{
public:
	MLDSAUtil() = delete;
	static CK_RV getMLDSAPrivateKey(MLDSAPrivateKey* privateKey, Token* token, OSObject* key);
	static CK_RV getMLDSAPublicKey(MLDSAPublicKey* publicKey, Token* token, OSObject* key);

	// Check that the seed has the right length and belongs to the private key value
	static CK_RV checkSeed(unsigned long parameterSet, const ByteString& seed, const ByteString& value);

	static bool setMLDSAPrivateKey(OSObject* key, const ByteString &ber, Token* token, bool isPrivate);

	static CK_RV setHedge(CK_HEDGE_TYPE inHedgeType, Hedge::Type* outHedgeType);

};

#endif // !WITH_ML_DSA
#endif // !_SOFTHSM_V2_MLDSAUTIL_H