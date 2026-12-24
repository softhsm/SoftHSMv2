/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 SLHDSAUtil.h

 SLH-DSA convenience functions
 *****************************************************************************/

#ifndef _SOFTHSM_V2_SLHDSAUTIL_H
#define _SOFTHSM_V2_SLHDSAUTIL_H

#include "config.h"
#ifdef WITH_SLH_DSA
#include "SLHDSAPrivateKey.h"
#include "SLHDSAPublicKey.h"
#include "SLHDSAParameters.h"
#include "SLHDSAMechanismParam.h"
#include "CryptoFactory.h"
#include "ByteString.h"
#include "Token.h"
#include "OSObject.h"

class SLHDSAUtil
{
public:
	/** Return whether current provider properties allow key management and signatures for this set. */
	static bool isParameterSetAvailable(unsigned long parameterSet);
	/** \brief Delete constructor */
	SLHDSAUtil() = delete;
	/** \brief Get the private key */
	static CK_RV getSLHDSAPrivateKey(SLHDSAPrivateKey* privateKey, Token* token, OSObject* key);
	/** \brief Get the public key */
	static CK_RV getSLHDSAPublicKey(SLHDSAPublicKey* publicKey, Token* token, OSObject* key);

	/** \brief Set the private key */
	static CK_RV setSLHDSAPrivateKey(OSObject* key, const ByteString &ber, Token* token, bool isPrivate);

	/** \brief Set the hedge type */
	static CK_RV setHedge(CK_HEDGE_TYPE inHedgeType, Hedge::Type* outHedgeType);

	/** \brief Set the hash mechanism for HashSLH-DSA */
	static CK_RV setHashOid(CK_MECHANISM_TYPE inHash, ByteString* outOid, size_t* outDigestLen);

};

#endif // WITH_SLH_DSA
#endif // !_SOFTHSM_V2_SLHDSAUTIL_H
