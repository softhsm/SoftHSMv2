MAINTAINERCLEANFILES = 		$(srcdir)/Makefile.in

AM_CPPFLAGS =			-I$(srcdir)/.. \
				-I$(srcdir)/../common \
				-I$(srcdir)/../data_mgr \
				-I$(srcdir)/../slot_mgr \
				-I$(srcdir)/../object_store \
				-I$(srcdir)/../pkcs11 \
				@CRYPTO_INCLUDES@

noinst_LTLIBRARIES =		libsofthsm_crypto.la
libsofthsm_crypto_la_SOURCES =	AESKey.cpp \
				AsymmetricAlgorithm.cpp \
				AsymmetricKeyPair.cpp \
				CryptoFactory.cpp \
				DerUtil.cpp \
				DESKey.cpp \
				DHParameters.cpp \
				DHPublicKey.cpp \
				DHPrivateKey.cpp \
				DSAParameters.cpp \
				DSAPublicKey.cpp \
				DSAPrivateKey.cpp \
				ECParameters.cpp \
				ECPublicKey.cpp \
				ECPrivateKey.cpp \
				EDPublicKey.cpp \
				EDPrivateKey.cpp \
				EDDSAMechanismParam.cpp \
				EDDSAUtil.cpp \
				GOSTPublicKey.cpp \
				GOSTPrivateKey.cpp \
				HashAlgorithm.cpp \
				MacAlgorithm.cpp \
				MontgomeryParameters.cpp \
				MontgomeryPrivateKey.cpp \
				MontgomeryPublicKey.cpp \
				MontgomeryUtil.cpp \
				MLDSAMechanismParam.cpp \
				MLDSAParameters.cpp \
				MLDSAPrivateKey.cpp \
				MLDSAPublicKey.cpp \
				MLDSAUtil.cpp \
				MLKEMParameters.cpp \
                MLKEMPrivateKey.cpp \
                MLKEMPublicKey.cpp \
                MLKEMUtil.cpp \
				RSAMechanismParam.cpp \
				SLHDSAMechanismParam.cpp \
				SLHDSAParameters.cpp \
				SLHDSAPrivateKey.cpp \
				SLHDSAPublicKey.cpp \
				SLHDSAUtil.cpp \
				RSAParameters.cpp \
				RSAPrivateKey.cpp \
				RSAPublicKey.cpp \
				RSAUtil.cpp \
				SymmetricAlgorithm.cpp \
				SymmetricKey.cpp
libsofthsm_crypto_la_LIBADD =	@CRYPTO_LIBS@

SUBDIRS =			test

EXTRA_DIST =			$(srcdir)/CMakeLists.txt \
				$(srcdir)/*.h \
				$(srcdir)/*.cpp \
				$(srcdir)/openssl3/*.h \
				$(srcdir)/openssl3/*.cpp \
				$(srcdir)/openssl1/*.h \
				$(srcdir)/openssl1/*.cpp \
				$(srcdir)/libressl/*.h \
				$(srcdir)/awslc/*.h \
				$(srcdir)/awslc/*.cpp \
				$(srcdir)/ossl_classic/*.h \
				$(srcdir)/ossl_classic/*.cpp

# Shared by all the implementations of the openssl backend
if WITH_OPENSSL
libsofthsm_crypto_la_SOURCES +=	OSSLAES.cpp \
				OSSLChaCha20Poly1305.cpp \
				OSSLCryptoFactory.cpp \
				OSSLDES.cpp \
				OSSLDH.cpp \
				OSSLDHKeyPair.cpp \
				OSSLDSA.cpp \
				OSSLDSAKeyPair.cpp \
				OSSLECDH.cpp \
				OSSLECDSA.cpp \
				OSSLECKeyPair.cpp \
				OSSLEDDSA.cpp \
				OSSLEDKeyPair.cpp \
				OSSLEDPrivateKey.cpp \
				OSSLEDPublicKey.cpp \
				OSSLMontgomeryKeyPair.cpp \
				OSSLMontgomeryPrivateKey.cpp \
				OSSLMontgomeryPublicKey.cpp \
				OSSLMontgomery.cpp \
				OSSLEVPHashAlgorithm.cpp \
				OSSLEVPSymmetricAlgorithm.cpp \
				OSSLCMAC.cpp \
				OSSLHMAC.cpp \
				OSSLMD5.cpp \
				OSSLRNG.cpp \
				OSSLRSA.cpp \
				OSSLRSAKeyPair.cpp \
				OSSLSHA1.cpp \
				OSSLSHA224.cpp \
				OSSLSHA256.cpp \
				OSSLSHA384.cpp \
				OSSLSHA512.cpp \
				OSSLSHA3_224.cpp \
				OSSLSHA3_256.cpp \
				OSSLSHA3_384.cpp \
				OSSLSHA3_512.cpp \
				OSSLUtil.cpp
if !WITH_OPENSSL_AWSLC
libsofthsm_crypto_la_SOURCES +=	OSSLAESWrap.cpp
endif
if WITH_EDDSA_CONTEXT
libsofthsm_crypto_la_SOURCES +=	openssl3/OSSLEDDSAInit.cpp
else
libsofthsm_crypto_la_SOURCES +=	OSSLEDDSAInit.cpp
endif
endif

# openssl-v3: the provider API of OpenSSL 3.0 and later
if WITH_OPENSSL_V3
libsofthsm_crypto_la_SOURCES +=	openssl3/OSSLBackend.cpp \
				openssl3/OSSLDHGen.cpp \
				openssl3/OSSLDHPrivateKey.cpp \
				openssl3/OSSLDHPublicKey.cpp \
				openssl3/OSSLDSAGen.cpp \
				openssl3/OSSLDSAPrivateKey.cpp \
				openssl3/OSSLDSAPublicKey.cpp \
				openssl3/OSSLECGen.cpp \
				openssl3/OSSLECPrivateKey.cpp \
				openssl3/OSSLECPublicKey.cpp \
				openssl3/OSSLEVPMac.cpp \
				openssl3/OSSLMLDSA.cpp \
				openssl3/OSSLMLDSAKeyPair.cpp \
				openssl3/OSSLMLDSAPrivateKey.cpp \
				openssl3/OSSLMLDSAPublicKey.cpp \
				openssl3/OSSLMLKEM.cpp \
				openssl3/OSSLMLKEMKeyPair.cpp \
				openssl3/OSSLMLKEMPrivateKey.cpp \
				openssl3/OSSLMLKEMPublicKey.cpp \
				openssl3/OSSLPKey.cpp \
				openssl3/OSSLRSAPrivateKey.cpp \
				openssl3/OSSLRSAPublicKey.cpp \
				openssl3/OSSLSLHDSA.cpp \
				openssl3/OSSLSLHDSAKeyPair.cpp \
				openssl3/OSSLSLHDSAPrivateKey.cpp \
				openssl3/OSSLSLHDSAPublicKey.cpp
endif

# Shared by the ones for the OpenSSL 1.1.1 API: v1, libressl and awslc
if WITH_OPENSSL_CLASSIC
libsofthsm_crypto_la_SOURCES +=	ossl_classic/OSSLDHGen.cpp \
				ossl_classic/OSSLDHPrivateKey.cpp \
				ossl_classic/OSSLDHPublicKey.cpp \
				ossl_classic/OSSLDSAGen.cpp \
				ossl_classic/OSSLDSAPrivateKey.cpp \
				ossl_classic/OSSLDSAPublicKey.cpp \
				ossl_classic/OSSLECGen.cpp \
				ossl_classic/OSSLECPrivateKey.cpp \
				ossl_classic/OSSLECPublicKey.cpp \
				ossl_classic/OSSLEVPCMacAlgorithm.cpp \
				ossl_classic/OSSLEVPMacAlgorithm.cpp \
				ossl_classic/OSSLRSAPrivateKey.cpp \
				ossl_classic/OSSLRSAPublicKey.cpp
endif

# openssl-v1: OpenSSL 1.1.1, or a later one with its deprecated API
if WITH_OPENSSL_V1
libsofthsm_crypto_la_SOURCES +=	openssl1/OSSLBackend.cpp \
				openssl1/OSSLGOST.cpp \
				openssl1/OSSLGOSTKeyPair.cpp \
				openssl1/OSSLGOSTPrivateKey.cpp \
				openssl1/OSSLGOSTPublicKey.cpp \
				openssl1/OSSLGOSTR3411.cpp
endif

# openssl-libressl
if WITH_OPENSSL_LIBRESSL
libsofthsm_crypto_la_SOURCES +=	ossl_classic/OSSLBackend.cpp
endif

# openssl-awslc
if WITH_OPENSSL_AWSLC
libsofthsm_crypto_la_SOURCES +=	awslc/OSSLAESWrap.cpp \
				ossl_classic/OSSLBackend.cpp
endif

# Compile with support of Botan
if WITH_BOTAN
libsofthsm_crypto_la_SOURCES +=	BotanAES.cpp \
				BotanChaCha20Poly1305.cpp \
				BotanCryptoFactory.cpp \
				BotanDES.cpp \
				BotanDH.cpp \
				BotanDHKeyPair.cpp \
				BotanDHPrivateKey.cpp \
				BotanDHPublicKey.cpp \
				BotanDSA.cpp \
				BotanDSAKeyPair.cpp \
				BotanDSAPrivateKey.cpp \
				BotanDSAPublicKey.cpp \
				BotanECDH.cpp \
				BotanECDHKeyPair.cpp \
				BotanECDHPrivateKey.cpp \
				BotanECDHPublicKey.cpp \
				BotanECDSA.cpp \
				BotanECDSAKeyPair.cpp \
				BotanECDSAPrivateKey.cpp \
				BotanECDSAPublicKey.cpp \
				BotanEDDSA.cpp \
				BotanEDKeyPair.cpp \
				BotanEDPrivateKey.cpp \
				BotanEDPublicKey.cpp \
				BotanMontgomeryKeyPair.cpp \
				BotanMontgomeryPrivateKey.cpp \
				BotanMontgomeryPublicKey.cpp \
				BotanMontgomery.cpp \
				BotanGOST.cpp \
				BotanGOSTKeyPair.cpp \
				BotanGOSTPrivateKey.cpp \
				BotanGOSTPublicKey.cpp \
				BotanGOSTR3411.cpp \
				BotanHashAlgorithm.cpp \
				BotanMAC.cpp \
				BotanMacAlgorithm.cpp \
				BotanMD5.cpp \
				BotanRNG.cpp \
				BotanRSA.cpp \
				BotanRSAKeyPair.cpp \
				BotanRSAPrivateKey.cpp \
				BotanRSAPublicKey.cpp \
				BotanSHA1.cpp \
				BotanSHA224.cpp \
				BotanSHA256.cpp \
				BotanSHA384.cpp \
				BotanSHA512.cpp \
				BotanSHA3_224.cpp \
				BotanSHA3_256.cpp \
				BotanSHA3_384.cpp \
				BotanSHA3_512.cpp \
				BotanSymmetricAlgorithm.cpp \
				BotanUtil.cpp \
				Botan_ecb.cpp
endif
