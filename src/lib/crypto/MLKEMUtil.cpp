/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 MLKEMUtil.cpp

 ML-KEM convenience functions
 *****************************************************************************/

#include "config.h"
#ifdef WITH_ML_KEM
#include "MLKEMUtil.h"
#include "MLKEMParameters.h"
#include "log.h"

/*static*/ CK_RV MLKEMUtil::getMLKEMPrivateKey(MLKEMPrivateKey* privateKey, Token* token, OSObject* key)
{
	if (privateKey == NULL) return CKR_ARGUMENTS_BAD;
	if (token == NULL) return CKR_ARGUMENTS_BAD;
	if (key == NULL) return CKR_ARGUMENTS_BAD;

	// Get the CKA_PRIVATE attribute, when the attribute is not present use default false
	bool isKeyPrivate = key->getBooleanValue(CKA_PRIVATE, false);

	// ML-KEM Private Key Attributes
	ByteString value;
	ByteString seed;
	if (isKeyPrivate)
	{
		bool bOK = true;
		bOK = bOK && token->decrypt(key->getByteStringValue(CKA_VALUE), value);
		bOK = bOK && token->decrypt(key->getByteStringValue(CKA_SEED), seed);
		if (!bOK)
			return CKR_GENERAL_ERROR;
	}
	else
	{
		value = key->getByteStringValue(CKA_VALUE);
		seed = key->getByteStringValue(CKA_SEED);
	}

	// The seed is optional
	if (seed.size() != 0 && seed.size() != MLKEMParameters::ML_KEM_SEED_LENGTH)
	{
		return CKR_ATTRIBUTE_VALUE_INVALID;
	}

	privateKey->setValue(value);
	privateKey->setSeed(seed);
	DEBUG_MSG("--getMLKEMPrivateKey() MLKEM private key parameter set: %lu", privateKey->getParameterSet());
	DEBUG_MSG("--getMLKEMPrivateKey() MLKEM private key value size: %lu", value.size());
	DEBUG_MSG("--getMLKEMPrivateKey() MLKEM private key seed size: %lu", seed.size());
	if (privateKey->getParameterSet() == 0UL)
	{
		return CKR_ATTRIBUTE_VALUE_INVALID;
	}

	return CKR_OK;
}

/*static*/ CK_RV MLKEMUtil::getMLKEMPublicKey(MLKEMPublicKey* publicKey, Token* token, OSObject* key)
{
	if (publicKey == NULL) return CKR_ARGUMENTS_BAD;
	if (token == NULL) return CKR_ARGUMENTS_BAD;
	if (key == NULL) return CKR_ARGUMENTS_BAD;

	// Get the CKA_PRIVATE attribute, when the attribute is not present use default false
	bool isKeyPrivate = key->getBooleanValue(CKA_PRIVATE, false);

	// ML-KEM Public Key Attributes
	ByteString value;
	if (isKeyPrivate)
	{
		bool bOK = true;
		bOK = bOK && token->decrypt(key->getByteStringValue(CKA_VALUE), value);
		if (!bOK)
			return CKR_GENERAL_ERROR;
	}
	else
	{
		value = key->getByteStringValue(CKA_VALUE);
	}

	publicKey->setValue(value);
	if (publicKey->getParameterSet() == 0UL)
	{
		return CKR_ATTRIBUTE_VALUE_INVALID;
	}

	return CKR_OK;
}

/*static*/ CK_RV MLKEMUtil::checkSeed(unsigned long parameterSet, const ByteString& seed, const ByteString& value)
{
	if (seed.size() != MLKEMParameters::ML_KEM_SEED_LENGTH)
	{
		INFO_MSG("CKA_SEED is not %lu bytes", MLKEMParameters::ML_KEM_SEED_LENGTH);
		return CKR_ATTRIBUTE_VALUE_INVALID;
	}

	AsymmetricAlgorithm* mlkem = CryptoFactory::i()->getAsymmetricAlgorithm(AsymAlgo::MLKEM);
	if (mlkem == NULL) return CKR_GENERAL_ERROR;
	MLKEMPrivateKey* priv = (MLKEMPrivateKey*)mlkem->newPrivateKey();
	if (priv == NULL)
	{
		CryptoFactory::i()->recycleAsymmetricAlgorithm(mlkem);
		return CKR_HOST_MEMORY;
	}

	CK_RV rv = CKR_OK;
	if (!priv->setFromSeed(parameterSet, seed))
	{
		rv = CKR_GENERAL_ERROR;
	}
	else if (priv->getValue() != value)
	{
		INFO_MSG("CKA_SEED does not belong to CKA_VALUE");
		rv = CKR_TEMPLATE_INCONSISTENT;
	}

	mlkem->recyclePrivateKey(priv);
	CryptoFactory::i()->recycleAsymmetricAlgorithm(mlkem);

	return rv;
}

/*static*/ bool MLKEMUtil::setMLKEMPrivateKey(OSObject* key, const ByteString &ber, Token* token, bool isPrivate)
{
	if (key == NULL)
	{
		return false;
	}

	AsymmetricAlgorithm* mlkem = CryptoFactory::i()->getAsymmetricAlgorithm(AsymAlgo::MLKEM);
	if (mlkem == NULL)
	{
		return false;
	}
	PrivateKey* priv = mlkem->newPrivateKey();
	if (priv == NULL)
	{
		CryptoFactory::i()->recycleAsymmetricAlgorithm(mlkem);
		return false;
	}
	if (!priv->PKCS8Decode(ber))
	{
		mlkem->recyclePrivateKey(priv);
		CryptoFactory::i()->recycleAsymmetricAlgorithm(mlkem);
		return false;
	}
	// ML-KEM Private Key Attributes
	ByteString seed;
	ByteString value;
	if (isPrivate)
	{
		if (token == NULL)
		{
			mlkem->recyclePrivateKey(priv);
			CryptoFactory::i()->recycleAsymmetricAlgorithm(mlkem);
			return false;
		}
		if (!token->encrypt(((MLKEMPrivateKey*)priv)->getSeed(), seed))
		{
			mlkem->recyclePrivateKey(priv);
			CryptoFactory::i()->recycleAsymmetricAlgorithm(mlkem);
			return false;
		}
		if (!token->encrypt(((MLKEMPrivateKey*)priv)->getValue(), value))
		{
			mlkem->recyclePrivateKey(priv);
			CryptoFactory::i()->recycleAsymmetricAlgorithm(mlkem);
			return false;
		}
	}
	else
	{
		seed = ((MLKEMPrivateKey*)priv)->getSeed();
		value = ((MLKEMPrivateKey*)priv)->getValue();
	}
	const unsigned long parameterSet = ((MLKEMPrivateKey*)priv)->getParameterSet();
	if (parameterSet == 0UL)
	{
		mlkem->recyclePrivateKey(priv);
		CryptoFactory::i()->recycleAsymmetricAlgorithm(mlkem);
		return false;
	}
	DEBUG_MSG("--setMLKEMPrivateKey() MLKEM private key parameter set: %lu", parameterSet);
	DEBUG_MSG("--setMLKEMPrivateKey() MLKEM private key value size: %lu", value.size());
	DEBUG_MSG("--setMLKEMPrivateKey() MLKEM private key seed size: %lu", seed.size());
	bool bOK = true;
	bOK = bOK && key->setAttribute(CKA_PARAMETER_SET, parameterSet);
	bOK = bOK && key->setAttribute(CKA_SEED, seed);
	bOK = bOK && key->setAttribute(CKA_VALUE, value);

	mlkem->recyclePrivateKey(priv);
	CryptoFactory::i()->recycleAsymmetricAlgorithm(mlkem);

	return bOK;
}

#endif