project(softhsm2utiltest)

add_executable(aeskeyreadtest aeskeyreadtest.cpp ${CMAKE_CURRENT_SOURCE_DIR}/../softhsm2-util-aes.cpp)
target_include_directories(aeskeyreadtest PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/.. ${CMAKE_CURRENT_SOURCE_DIR}/../../../lib/pkcs11 ${CMAKE_SOURCE_DIR})
add_test(NAME ${PROJECT_NAME}-aes-key-read COMMAND aeskeyreadtest)
set_tests_properties(${PROJECT_NAME}-aes-key-read PROPERTIES SKIP_RETURN_CODE 77)

add_test(
	NAME ${PROJECT_NAME}-aes-import
	COMMAND ${CMAKE_COMMAND} -E env
			top_builddir=${CMAKE_BINARY_DIR}
			top_srcdir=${CMAKE_SOURCE_DIR}
			srcdir=${CMAKE_CURRENT_SOURCE_DIR}
			builddir=${CMAKE_CURRENT_BINARY_DIR}
			bash ${CMAKE_CURRENT_SOURCE_DIR}/aes-import-key-test.sh
)

add_test(
	NAME ${PROJECT_NAME}-ed25519
	COMMAND ${CMAKE_COMMAND} -E env
			top_builddir=${CMAKE_BINARY_DIR}
			top_srcdir=${CMAKE_SOURCE_DIR}
			srcdir=${CMAKE_CURRENT_SOURCE_DIR}
			builddir=${CMAKE_CURRENT_BINARY_DIR}
			bash ${CMAKE_CURRENT_SOURCE_DIR}/ed25519-import-key-test.sh
)

add_test(
	NAME ${PROJECT_NAME}-x25519
	COMMAND ${CMAKE_COMMAND} -E env
			top_builddir=${CMAKE_BINARY_DIR}
			top_srcdir=${CMAKE_SOURCE_DIR}
			srcdir=${CMAKE_CURRENT_SOURCE_DIR}
			builddir=${CMAKE_CURRENT_BINARY_DIR}
			bash ${CMAKE_CURRENT_SOURCE_DIR}/x25519-import-key-test.sh
)

add_test(
	NAME ${PROJECT_NAME}-ed448
	COMMAND ${CMAKE_COMMAND} -E env
			top_builddir=${CMAKE_BINARY_DIR}
			top_srcdir=${CMAKE_SOURCE_DIR}
			srcdir=${CMAKE_CURRENT_SOURCE_DIR}
			builddir=${CMAKE_CURRENT_BINARY_DIR}
			bash ${CMAKE_CURRENT_SOURCE_DIR}/ed448-import-key-test.sh
)

add_test(
	NAME ${PROJECT_NAME}-x448
	COMMAND ${CMAKE_COMMAND} -E env
			top_builddir=${CMAKE_BINARY_DIR}
			top_srcdir=${CMAKE_SOURCE_DIR}
			srcdir=${CMAKE_CURRENT_SOURCE_DIR}
			builddir=${CMAKE_CURRENT_BINARY_DIR}
			bash ${CMAKE_CURRENT_SOURCE_DIR}/x448-import-key-test.sh
)

add_test(
	NAME ${PROJECT_NAME}-ml-dsa
	COMMAND ${CMAKE_COMMAND} -E env
			top_builddir=${CMAKE_BINARY_DIR}
			top_srcdir=${CMAKE_SOURCE_DIR}
			srcdir=${CMAKE_CURRENT_SOURCE_DIR}
			builddir=${CMAKE_CURRENT_BINARY_DIR}
			bash ${CMAKE_CURRENT_SOURCE_DIR}/mldsa44-import-key-test.sh
)

add_test(
		NAME ${PROJECT_NAME}-ml-kem
		COMMAND ${CMAKE_COMMAND} -E env
		top_builddir=${CMAKE_BINARY_DIR}
		top_srcdir=${CMAKE_SOURCE_DIR}
		srcdir=${CMAKE_CURRENT_SOURCE_DIR}
		builddir=${CMAKE_CURRENT_BINARY_DIR}
		bash ${CMAKE_CURRENT_SOURCE_DIR}/mlkem512-import-key-test.sh
)

add_test(
		NAME ${PROJECT_NAME}-p11prov
		COMMAND ${CMAKE_COMMAND} -E env
		top_builddir=${CMAKE_BINARY_DIR}
		top_srcdir=${CMAKE_SOURCE_DIR}
		srcdir=${CMAKE_CURRENT_SOURCE_DIR}
		builddir=${CMAKE_CURRENT_BINARY_DIR}
		bash ${CMAKE_CURRENT_SOURCE_DIR}/p11prov-test.sh
)

add_test(
		NAME ${PROJECT_NAME}-p11engine
		COMMAND ${CMAKE_COMMAND} -E env
		top_builddir=${CMAKE_BINARY_DIR}
		top_srcdir=${CMAKE_SOURCE_DIR}
		srcdir=${CMAKE_CURRENT_SOURCE_DIR}
		builddir=${CMAKE_CURRENT_BINARY_DIR}
		bash ${CMAKE_CURRENT_SOURCE_DIR}/p11engine-test.sh
)

# Make tests returning code 77 considered as skipped, to avoid marking the test suite as failed when running on an unsupported OpenSSL version or with a Botan-based SoftHSM2.
set_tests_properties(${PROJECT_NAME}-ml-dsa PROPERTIES SKIP_RETURN_CODE 77)
set_tests_properties(${PROJECT_NAME}-ml-kem PROPERTIES SKIP_RETURN_CODE 77)
set_tests_properties(${PROJECT_NAME}-p11prov PROPERTIES SKIP_RETURN_CODE 77)
set_tests_properties(${PROJECT_NAME}-ed25519 PROPERTIES SKIP_RETURN_CODE 77)
set_tests_properties(${PROJECT_NAME}-x25519 PROPERTIES SKIP_RETURN_CODE 77)
set_tests_properties(${PROJECT_NAME}-ed448 PROPERTIES SKIP_RETURN_CODE 77)
set_tests_properties(${PROJECT_NAME}-x448 PROPERTIES SKIP_RETURN_CODE 77)
set_tests_properties(${PROJECT_NAME}-p11engine PROPERTIES SKIP_RETURN_CODE 77)
