/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 EDDSAUtil.cpp

 EdDSA convenience functions
 *****************************************************************************/

#include "config.h"
#ifdef WITH_EDDSA
#include "EDDSAUtil.h"
#include "DerUtil.h"
#include "MontgomeryUtil.h"
#include "log.h"
#ifdef WITH_OPENSSL
#include <openssl/opensslv.h>
#endif

// Maximum context data length allowed by CK_EDDSA_PARAMS
static const CK_ULONG maxEddsaContextDataLen = 255;

/*static*/ CK_RV EDDSAUtil::getEddsaParam(CK_MECHANISM_PTR pMechanism, EDDSAMechanismParam& eddsaParam, MechanismParam** mechanismParam)
{
	if (pMechanism->pParameter == NULL_PTR)
	{
		if (pMechanism->ulParameterLen != 0)
		{
			ERROR_MSG("EDDSA: No parameters supplied but ulParameterLen is %lu", (unsigned long) pMechanism->ulParameterLen);
			return CKR_MECHANISM_PARAM_INVALID;
		}

		// No parameters means the pure variant without context data
		return CKR_OK;
	}

	if (pMechanism->ulParameterLen != sizeof(CK_EDDSA_PARAMS))
	{
		ERROR_MSG("EDDSA: ulParameterLen is %lu, expected %lu", (unsigned long) pMechanism->ulParameterLen, (unsigned long) sizeof(CK_EDDSA_PARAMS));
		return CKR_MECHANISM_PARAM_INVALID;
	}

	CK_EDDSA_PARAMS* ckEddsaParams = (CK_EDDSA_PARAMS*) pMechanism->pParameter;

	if (ckEddsaParams->ulContextDataLen > maxEddsaContextDataLen)
	{
		ERROR_MSG("EDDSA: ulContextDataLen is %lu, maximum is %lu", (unsigned long) ckEddsaParams->ulContextDataLen, (unsigned long) maxEddsaContextDataLen);
		return CKR_MECHANISM_PARAM_INVALID;
	}

	if (ckEddsaParams->ulContextDataLen > 0 && ckEddsaParams->pContextData == NULL_PTR)
	{
		ERROR_MSG("EDDSA: ulContextDataLen is %lu but pContextData is NULL", (unsigned long) ckEddsaParams->ulContextDataLen);
		return CKR_MECHANISM_PARAM_INVALID;
	}

#ifndef WITH_EDDSA_PREHASH
	if (ckEddsaParams->phFlag != CK_FALSE)
	{
		ERROR_MSG("EDDSA: Pre-hash is not supported by the crypto backend");
		return CKR_MECHANISM_PARAM_INVALID;
	}
#endif
#ifndef WITH_EDDSA_CONTEXT
	if (ckEddsaParams->ulContextDataLen > 0)
	{
		ERROR_MSG("EDDSA: Context data is not supported by the crypto backend");
		return CKR_MECHANISM_PARAM_INVALID;
	}
#endif

	eddsaParam.prehash = (ckEddsaParams->phFlag != CK_FALSE);
	if (ckEddsaParams->ulContextDataLen > 0)
	{
		eddsaParam.contextData = ByteString(ckEddsaParams->pContextData, ckEddsaParams->ulContextDataLen);
	}

	DEBUG_MSG("EDDSA: preHash=%s, contextDataLen=%lu", eddsaParam.prehash ? "true" : "false", (unsigned long) eddsaParam.contextData.size());

	*mechanismParam = &eddsaParam;

	return CKR_OK;
}
/*static*/ CK_ULONG EDDSAUtil::getKeyLength(const CK_BYTE* params, CK_ULONG paramsLen)
{
	static const CK_BYTE x25519Oid[] = { 0x2B, 0x65, 0x6E };
	static const CK_BYTE x448Oid[] = { 0x2B, 0x65, 0x6F };
	static const CK_BYTE ed25519Oid[] = { 0x2B, 0x65, 0x70 };
	static const CK_BYTE ed448Oid[] = { 0x2B, 0x65, 0x71 };

	// Short form tag, length and contents only
	if (params == NULL_PTR || paramsLen < 2 || params[1] >= 0x80 || params[1] != paramsLen - 2)
		return 0;

	const CK_BYTE* content = params + 2;
	CK_ULONG contentLen = params[1];
	if (params[0] == 0x06) // OBJECT IDENTIFIER
	{
		if (contentLen == sizeof(x25519Oid) && memcmp(content, x25519Oid, contentLen) == 0)
			return 32;
		if (contentLen == sizeof(x448Oid) && memcmp(content, x448Oid, contentLen) == 0)
			return 56;
		if (contentLen == sizeof(ed25519Oid) && memcmp(content, ed25519Oid, contentLen) == 0)
			return 32;
		if (contentLen == sizeof(ed448Oid) && memcmp(content, ed448Oid, contentLen) == 0)
			return 57;
	}
	else if (params[0] == 0x13) // PrintableString
	{
		if (contentLen == 10 && memcmp(content, "curve25519", contentLen) == 0)
			return 32;
		if (contentLen == 8 && memcmp(content, "curve448", contentLen) == 0)
			return 56;
		if (contentLen == 12 && memcmp(content, "edwards25519", contentLen) == 0)
			return 32;
		if (contentLen == 10 && memcmp(content, "edwards448", contentLen) == 0)
			return 57;
	}

	return 0;
}

/*static*/ CK_RV EDDSAUtil::checkKeyTemplate(CK_KEY_TYPE keyType, CK_OBJECT_CLASS objClass, CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount, ByteString& ecPoint)
{
	const CK_ATTRIBUTE* params = NULL_PTR;
	const CK_ATTRIBUTE* value = NULL_PTR;
	CK_ATTRIBUTE* point = NULL_PTR;
	for (CK_ULONG i = 0; i < ulCount; ++i)
	{
		if (pTemplate[i].type == CKA_EC_PARAMS)
			params = &pTemplate[i];
		else if (pTemplate[i].type == CKA_EC_POINT)
			point = &pTemplate[i];
		else if (pTemplate[i].type == CKA_VALUE)
			value = &pTemplate[i];
	}

	// Missing attributes are reported by the attribute checks of the object
	if (params == NULL_PTR)
		return CKR_OK;

	CK_ULONG keyLength = getKeyLength((const CK_BYTE*) params->pValue, params->ulValueLen);
	if (keyLength == 0)
	{
		INFO_MSG("CKA_EC_PARAMS does not name Ed25519, Ed448, X25519 or X448");
		return CKR_ATTRIBUTE_VALUE_INVALID;
	}

	// The CKK_EC_MONTGOMERY keys are X25519 and X448 keys only
	if (keyType == CKK_EC_MONTGOMERY &&
	    MontgomeryUtil::getCurveFamily(ByteString((const unsigned char*) params->pValue, params->ulValueLen)) != MontgomeryUtil::Montgomery)
	{
		INFO_MSG("CKA_EC_PARAMS does not name X25519 or X448");
		return CKR_ATTRIBUTE_VALUE_INVALID;
	}

#ifndef WITH_ED448
	// X448 comes with Ed448, not every library has them
	if (keyType == CKK_EC_MONTGOMERY && keyLength == 56)
	{
		INFO_MSG("X448 is not supported");
		return CKR_ATTRIBUTE_VALUE_INVALID;
	}
#endif

	// CKA_VALUE of a private key holds the RFC 8032 / RFC 7748 private key bytes
	if (objClass == CKO_PRIVATE_KEY && value != NULL_PTR && (value->pValue == NULL_PTR || value->ulValueLen != keyLength))
	{
		INFO_MSG("CKA_VALUE is not %lu bytes", (unsigned long) keyLength);
		return CKR_ATTRIBUTE_VALUE_INVALID;
	}

	if (objClass == CKO_PUBLIC_KEY && point != NULL_PTR)
	{
		const CK_BYTE* bytes = (const CK_BYTE*) point->pValue;
		if (bytes == NULL_PTR)
		{
			INFO_MSG("CKA_EC_POINT is missing");
			return CKR_ATTRIBUTE_VALUE_INVALID;
		}
		if (point->ulValueLen == keyLength)
		{
			// Raw point of PKCS#11 v3.1+
			ecPoint = DERUTIL::raw2Octet(ByteString(bytes, keyLength));
			point->pValue = (CK_VOID_PTR) ecPoint.const_byte_str();
			point->ulValueLen = ecPoint.size();
		}
		else if (point->ulValueLen != keyLength + 2 || bytes[0] != 0x04 || bytes[1] != keyLength)
		{
			INFO_MSG("CKA_EC_POINT is neither %lu raw bytes nor a DER octet string of them", (unsigned long) keyLength);
			return CKR_ATTRIBUTE_VALUE_INVALID;
		}
	}

	return CKR_OK;
}

#endif
