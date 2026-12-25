AC_DEFUN([ACX_CRYPTO_BACKEND],[

	# First check if we want to support ECC and GOST

	AC_ARG_ENABLE(ecc,
		AS_HELP_STRING([--enable-ecc],
			[Enable support for ECC (default detect)]
		),
		[enable_ecc="${enableval}"],
		[enable_ecc="detect"]
	)

	AC_ARG_ENABLE(gost,
		AS_HELP_STRING([--enable-gost],
			[Enable support for GOST (default detect)]
		),
		[enable_gost="${enableval}"],
		[enable_gost="detect"]
	)

	# Add Eddsa check

	AC_ARG_ENABLE(eddsa,
		AS_HELP_STRING([--enable-eddsa],
			[Enable support for EDDSA (default detect)]
		),
		[enable_eddsa="${enableval}"],
		[enable_eddsa="detect"]
	)

	# Add ML-DSA check

	AC_ARG_ENABLE(mldsa,
		AS_HELP_STRING([--enable-mldsa],
			[Enable support for ML-DSA (default detect)]
		),
		[enable_mldsa="${enableval}"],
		[enable_mldsa="detect"]
	)

	# Add SLH-DSA check

	AC_ARG_ENABLE(slhdsa,
		AS_HELP_STRING([--enable-slhdsa],
			[Enable support for SLH-DSA (default detect)]
		),
		[enable_slhdsa="${enableval}"],
		[enable_slhdsa="detect"]
	)

	# Add ML-KEM check

	AC_ARG_ENABLE(mlkem,
		AS_HELP_STRING([--enable-mlkem],
			[Enable support for ML-KEM (default detect)]
		),
		[enable_mlkem="${enableval}"],
		[enable_mlkem="detect"]
	)

	# Add SHA3 check

	AC_ARG_ENABLE(sha3,
		AS_HELP_STRING([--enable-sha3],
			[Enable support for SHA3 (default detect)]
		),
		[enable_sha3="${enableval}"],
		[enable_sha3="detect"]
	)

	# Option to disable usage engines

	AC_ARG_ENABLE(openssl-engines,
		AS_HELP_STRING([--disable-openssl-engines],
			[Disable OpenSSL engines usage]
		),
		[enable_openssl_engines="${enableval}"],
		[enable_openssl_engines="yes"]
	)

	# Then check what crypto library we want to use

	AC_ARG_WITH(crypto-backend,
		AS_HELP_STRING([--with-crypto-backend],
			[Select crypto backend (openssl|openssl-v3|openssl-v1|openssl-libressl|openssl-awslc|botan)]
		),
		[crypto_backend="${withval}"],
		[crypto_backend="openssl"]
	)

	AC_MSG_CHECKING(for crypto backend)

	# openssl takes the implementation that fits the library, a suffix
	# selects one of them
	crypto_openssl_api="yes"
	crypto_openssl_classic="no"
	crypto_openssl_backend=""
	crypto_backend_dirs=""
	case "${crypto_backend}" in
		openssl)          crypto_openssl_backend="detect";;
		openssl-v3)       crypto_openssl_backend="v3";;
		openssl-v1)       crypto_openssl_backend="v1";;
		openssl-libressl) crypto_openssl_backend="libressl";;
		openssl-awslc)    crypto_openssl_backend="awslc";;
		botan)            crypto_openssl_api="no";;
		*)
			AC_MSG_RESULT(Unknown)
			AC_MSG_ERROR([Crypto backend ${crypto_backend} not supported. Use openssl, openssl-v3, openssl-v1, openssl-libressl, openssl-awslc or botan.]);;
	esac
	if test "x${crypto_openssl_api}" = "xyes"; then
		AC_MSG_RESULT(OpenSSL)
	else
		AC_MSG_RESULT(Botan)
	fi

	enable_ed448="no"
	enable_eddsa_prehash="no"
	enable_eddsa_context="no"

	if test "x${crypto_openssl_api}" = "xyes"; then

		ACX_OPENSSL(1,1,1)
		ACX_OPENSSL_BACKEND

		CRYPTO_INCLUDES=$OPENSSL_INCLUDES
		CRYPTO_LIBS=$OPENSSL_LIBS

		# v3 uses the provider API of OpenSSL 3.0 or later, the others
		# share the code for the OpenSSL 1.1.1 API
		case "${crypto_openssl_backend}" in
			v3)       crypto_backend_dirs="openssl3";;
			v1)       crypto_backend_dirs="openssl1 ossl_classic";;
			libressl) crypto_backend_dirs="libressl ossl_classic";;
			awslc)    crypto_backend_dirs="awslc ossl_classic";;
		esac
		if test "x${crypto_openssl_backend}" != "xv3"; then
			crypto_openssl_classic="yes"
		fi
		AC_DEFINE_UNQUOTED([WITH_OPENSSL_BACKEND], ["${crypto_openssl_backend}"],
			[The implementation of the openssl crypto backend])

		if test "x${crypto_openssl_backend}" = "xv1"; then
			AC_DEFINE([OPENSSL_SUPPRESS_DEPRECATED], [1],
				[openssl-v1 is made of the API that OpenSSL 3.0 deprecates])
		fi

		if test "x${crypto_openssl_backend}" = "xawslc"; then
			AC_DEFINE([WITH_AWSLC], [1], [Compile with the openssl-awslc crypto backend])
		fi

		case "${enable_ecc}" in
			yes|detect) ACX_OPENSSL_ECC;;
		esac
		case "${enable_ecc}-${have_lib_openssl_ecc_support}" in
			yes-no) AC_MSG_ERROR([OpenSSL library has no ECC support]);;
			detect-*) enable_ecc="${have_lib_openssl_ecc_support}";;
		esac

		case "${enable_eddsa}" in
			yes|detect) ACX_OPENSSL_EDDSA;;
		esac
		case "${enable_eddsa}-${have_lib_openssl_ed25519_support}" in
			yes-no) AC_MSG_ERROR([OpenSSL library has no EDDSA support]);;
			detect-*) enable_eddsa="${have_lib_openssl_ed25519_support}";;
		esac
		if test "x${enable_eddsa}" = "xyes"; then
			enable_ed448="${have_lib_openssl_ed448_support}"
			if test "x${crypto_openssl_backend}" = "xv3"; then
				ACX_OPENSSL_EDDSA_INSTANCES
				enable_eddsa_prehash="${have_lib_openssl_eddsa_instances}"
				enable_eddsa_context="${have_lib_openssl_eddsa_instances}"
			fi
		fi

		have_lib_openssl_mldsa_support="no"
		case "${crypto_openssl_backend}-${enable_mldsa}" in
			v3-yes|v3-detect) ACX_OPENSSL_MLDSA;;
		esac
		case "${enable_mldsa}-${have_lib_openssl_mldsa_support}" in
			yes-no) AC_MSG_ERROR([ML-DSA needs the openssl-v3 crypto backend and OpenSSL 3.5 or later]);;
			detect-yes) enable_mldsa="yes";;
			detect-no) enable_mldsa="no";;
		esac

		have_lib_openssl_slhdsa_support="no"
		case "${crypto_openssl_backend}-${enable_slhdsa}" in
			v3-yes|v3-detect) ACX_OPENSSL_SLHDSA;;
		esac
		case "${enable_slhdsa}-${have_lib_openssl_slhdsa_support}" in
			yes-no) AC_MSG_ERROR([SLH-DSA needs the openssl-v3 crypto backend and OpenSSL 3.5 or later]);;
			detect-yes) enable_slhdsa="yes";;
			detect-no) enable_slhdsa="no";;
		esac

		have_lib_openssl_mlkem_support="no"
		case "${crypto_openssl_backend}-${enable_mlkem}" in
			v3-yes|v3-detect) ACX_OPENSSL_MLKEM;;
		esac
		case "${enable_mlkem}-${have_lib_openssl_mlkem_support}" in
			yes-no) AC_MSG_ERROR([ML-KEM needs the openssl-v3 crypto backend and OpenSSL 3.5 or later]);;
			detect-yes) enable_mlkem="yes";;
			detect-no) enable_mlkem="no";;
		esac

		case "${enable_sha3}" in
			yes|detect) ACX_OPENSSL_SHA3;;
		esac
		case "${enable_sha3}-${have_lib_openssl_sha3_support}" in
			yes-no) AC_MSG_ERROR([OpenSSL library has no SHA3 support (requires OpenSSL >= 1.1.1 or LibreSSL >= 3.8.0)]);;
			detect-*) enable_sha3="${have_lib_openssl_sha3_support}";;
		esac

		# GOST comes from an engine
		have_lib_openssl_gost_support="no"
		case "${crypto_openssl_backend}-${enable_gost}" in
			v1-yes|v1-detect) ACX_OPENSSL_GOST;;
			v1-*) ;;
			*-yes) AC_MSG_ERROR([GOST is only supported by the openssl-v1 and botan crypto backends]);;
		esac
		case "${enable_gost}-${have_lib_openssl_gost_support}" in
			yes-no) AC_MSG_ERROR([OpenSSL library has no GOST support]);;
			detect-*) enable_gost="${have_lib_openssl_gost_support}";;
		esac

		if test "x${crypto_openssl_backend}" = "xawslc"; then
			ACX_AWSLC_AESWRAP
		else
			ACX_OPENSSL_EVPAESWRAP
		fi

		# Only openssl-v1 uses engines
		if test "x${crypto_openssl_backend}" = "xv1"; then
			AC_MSG_CHECKING(for OpenSSL engines support)
			if test "x${enable_openssl_engines}" = "xyes"; then
				ACX_OPENSSL_ENGINES
				if test "x${have_lib_openssl_engines_support}" = "xyes"; then
					AC_MSG_RESULT([yes])
				else
					AC_MSG_RESULT([no])
					AC_DEFINE_UNQUOTED([WITHOUT_OPENSSL_ENGINES], [1],
						[Compile without OpenSSL engines support as it is unavailable])
				fi
			else
				AC_MSG_RESULT([disabled])
				AC_DEFINE([WITHOUT_OPENSSL_ENGINES], [1],
					[Compile without OpenSSL engines support as it is disabled])
			fi
		fi

		AC_DEFINE_UNQUOTED(
			[WITH_RAW_PSS],
			[1],
			[Compile with raw RSA PKCS PSS]
		)
		AC_DEFINE_UNQUOTED(
			[WITH_OPENSSL],
			[],
			[Compile with OpenSSL support]
		)

	else

		ACX_BOTAN(2,11,0)

		CRYPTO_INCLUDES=$BOTAN_CFLAGS
		CRYPTO_LIBS=$BOTAN_LIBS

		case "${enable_ecc}" in
			yes|detect) ACX_BOTAN_ECC;;
		esac
		case "${enable_ecc}-${have_lib_botan_ecc_support}" in
			yes-no) AC_MSG_ERROR([Botan library has no ECC support]);;
			detect-*) enable_ecc="${have_lib_botan_ecc_support}";;
		esac

		case "${enable_eddsa}" in
			yes|detect) ACX_BOTAN_EDDSA;;
		esac
		case "${enable_eddsa}-${have_lib_botan_eddsa_support}" in
			yes-no) AC_MSG_ERROR([Botan library has no EDDSA support]);;
			detect-*) enable_eddsa="${have_lib_botan_eddsa_support}";;
		esac
		# Botan 2 has no context data and the backend has no Ed448
		enable_eddsa_prehash="${enable_eddsa}"

		if test	"x${enable_mldsa}" = "xyes"; then
            AC_MSG_ERROR([Botan does not support ML-DSA])
        fi

		if test	"x${enable_slhdsa}" = "xyes"; then
            AC_MSG_ERROR([Botan does not support SLH-DSA])
        fi

        if test "x${enable_mlkem}" = "xyes"; then
            AC_MSG_ERROR([Botan does not support ML-KEM])
        fi

		# Botan has supported SHA3 since well before its minimum required
		# version, so no version detection is needed.
		case "${enable_sha3}" in
			detect) enable_sha3="yes";;
		esac

		case "${enable_gost}" in
			yes|detect) ACX_BOTAN_GOST;;
		esac
		case "${enable_gost}-${have_lib_botan_gost_support}" in
			yes-no) AC_MSG_ERROR([Botan library has no GOST support]);;
			detect-*) enable_gost="${have_lib_botan_gost_support}";;
		esac

		ACX_BOTAN_RFC5649
		ACX_BOTAN_RAWPSS

		AC_DEFINE_UNQUOTED(
			[WITH_BOTAN],
			[],
			[Compile with Botan support]
		)

	fi

	AC_MSG_CHECKING(for ECC support)
	if test "x${enable_ecc}" = "xyes"; then
		AC_MSG_RESULT(yes)
		AC_DEFINE_UNQUOTED(
			[WITH_ECC],
			[],
			[Compile with ECC support]
		)
	else
		AC_MSG_RESULT(no)
	fi
	AM_CONDITIONAL([WITH_ECC], [test "x${enable_ecc}" = "xyes"])

	AC_MSG_CHECKING(for GOST support)
	if test "x${enable_gost}" = "xyes"; then
		AC_MSG_RESULT(yes)
		AC_DEFINE_UNQUOTED(
			[WITH_GOST],
			[],
			[Compile with GOST support]
		)
	else
		AC_MSG_RESULT(no)
	fi
	AM_CONDITIONAL([WITH_GOST], [test "x${enable_gost}" = "xyes"])

	AC_MSG_CHECKING(for EDDSA support)
	if test "x${enable_eddsa}" = "xyes"; then
		AC_MSG_RESULT(yes)
		AC_DEFINE_UNQUOTED(
			[WITH_EDDSA],
			[],
			[Compile with EDDSA support]
		)
	else
		AC_MSG_RESULT(no)
	fi
	AM_CONDITIONAL([WITH_EDDSA], [test "x${enable_eddsa}" = "xyes"])

	AC_MSG_CHECKING(for Ed448 and X448 support)
	if test "x${enable_ed448}" = "xyes"; then
		AC_MSG_RESULT(yes)
		AC_DEFINE_UNQUOTED(
			[WITH_ED448],
			[],
			[Compile with Ed448 and X448 support]
		)
	else
		AC_MSG_RESULT(no)
	fi

	AC_MSG_CHECKING(for EDDSA pre-hash support)
	if test "x${enable_eddsa_prehash}" = "xyes"; then
		AC_MSG_RESULT(yes)
		AC_DEFINE_UNQUOTED(
			[WITH_EDDSA_PREHASH],
			[],
			[Compile with EDDSA pre-hash support]
		)
	else
		AC_MSG_RESULT(no)
	fi

	AC_MSG_CHECKING(for EDDSA context data support)
	if test "x${enable_eddsa_context}" = "xyes"; then
		AC_MSG_RESULT(yes)
		AC_DEFINE_UNQUOTED(
			[WITH_EDDSA_CONTEXT],
			[],
			[Compile with EDDSA context data support]
		)
	else
		AC_MSG_RESULT(no)
	fi
	AM_CONDITIONAL([WITH_EDDSA_CONTEXT], [test "x${enable_eddsa_context}" = "xyes"])

	AC_MSG_CHECKING(for ML-DSA support)
	if test "x${enable_mldsa}" = "xyes"; then
		AC_MSG_RESULT(yes)
		AC_DEFINE_UNQUOTED(
			[WITH_ML_DSA],
			[],
			[Compile with ML-DSA support]
		)
	else
		AC_MSG_RESULT(no)
	fi
	AM_CONDITIONAL([WITH_ML_DSA], [test "x${enable_mldsa}" = "xyes"])

	AC_MSG_CHECKING(for SLH-DSA support)
	if test "x${enable_slhdsa}" = "xyes"; then
		AC_MSG_RESULT(yes)
		AC_DEFINE_UNQUOTED(
			[WITH_SLH_DSA],
			[],
			[Compile with SLH-DSA support]
		)
	else
		AC_MSG_RESULT(no)
	fi
	AM_CONDITIONAL([WITH_SLH_DSA], [test "x${enable_slhdsa}" = "xyes"])

	AC_MSG_CHECKING(for ML-KEM support)
	if test "x${enable_mlkem}" = "xyes"; then
		AC_MSG_RESULT(yes)
		AC_DEFINE_UNQUOTED(
			[WITH_ML_KEM],
			[],
			[Compile with ML-KEM support]
		)
	else
		AC_MSG_RESULT(no)
	fi
	AM_CONDITIONAL([WITH_ML_KEM], [test "x${enable_mlkem}" = "xyes"])

	AC_MSG_CHECKING(for SHA3 support)
	if test "x${enable_sha3}" = "xyes"; then
		AC_MSG_RESULT(yes)
		AC_DEFINE_UNQUOTED(
			[WITH_SHA3],
			[],
			[Compile with SHA3 support]
		)
	else
		AC_MSG_RESULT(no)
	fi
	AM_CONDITIONAL([WITH_SHA3], [test "x${enable_sha3}" = "xyes"])


	# The sources of the backend are in subdirectories of the crypto library
	for crypto_backend_dir in ${crypto_backend_dirs}; do
		CRYPTO_INCLUDES="${CRYPTO_INCLUDES} -I\$(top_srcdir)/src/lib/crypto/${crypto_backend_dir}"
	done

	AC_SUBST(CRYPTO_INCLUDES)
	AC_SUBST(CRYPTO_LIBS)
	AM_CONDITIONAL([WITH_OPENSSL], [test "x${crypto_openssl_api}" = "xyes"])
	AM_CONDITIONAL([WITH_OPENSSL_CLASSIC], [test "x${crypto_openssl_classic}" = "xyes"])
	AM_CONDITIONAL([WITH_OPENSSL_V3], [test "x${crypto_openssl_backend}" = "xv3"])
	AM_CONDITIONAL([WITH_OPENSSL_V1], [test "x${crypto_openssl_backend}" = "xv1"])
	AM_CONDITIONAL([WITH_OPENSSL_LIBRESSL], [test "x${crypto_openssl_backend}" = "xlibressl"])
	AM_CONDITIONAL([WITH_OPENSSL_AWSLC], [test "x${crypto_openssl_backend}" = "xawslc"])
	AM_CONDITIONAL([WITH_BOTAN], [test "x${crypto_backend}" = "xbotan"])

])
