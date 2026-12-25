# Krysh overlay of vcpkg's sqlcipher port, used only by clients/ios/scripts/build_xcframework.sh.
# The upstream port generates the SQLite amalgamation with nmake and is limited to Windows.
# Here the amalgamation is generated on the macOS host with the autoconf build, and the
# compile/install step is the upstream CMakeLists.txt, so the library matches the Windows build
# (same SQLCipher version, OpenSSL crypto provider, SQLITE_HAS_CODEC, SQLITE_TEMP_STORE=2).

vcpkg_from_github(
    OUT_SOURCE_PATH SOURCE_PATH
    REPO sqlcipher/sqlcipher
    REF "v${VERSION}"
    SHA512 023b2fc7248fe38b758ef93dd8436677ff0f5d08b1061e7eab0adb9e38ad92d523e0ab69016ee69bd35c1fd53c10f61e99b01f7a2987a1f1d492e1f7216a0a9c
    HEAD_REF master
)

find_program(TCLSH NAMES tclsh8.6 tclsh REQUIRED)
find_program(MAKE_CMD NAMES make gmake REQUIRED)
find_program(SH_CMD NAMES sh REQUIRED)

# The amalgamation is plain C source, so it is generated with the host toolchain
# (configure only builds small host helpers such as lemon); it is then cross-compiled below.
set(AMALG_DIR "${CURRENT_BUILDTREES_DIR}/amalgamation-${TARGET_TRIPLET}")
file(REMOVE_RECURSE "${AMALG_DIR}")
file(MAKE_DIRECTORY "${AMALG_DIR}")

message(STATUS "Generating SQLCipher amalgamation for ${TARGET_TRIPLET}")
vcpkg_execute_required_process(
    COMMAND "${CMAKE_COMMAND}" -E env --unset=CC --unset=CFLAGS --unset=SDKROOT
        "${SH_CMD}" "${SOURCE_PATH}/configure"
            --disable-tcl
            --with-crypto-lib=none
            "TCLSH_CMD=${TCLSH}"
            "CFLAGS=-DSQLITE_HAS_CODEC -DSQLITE_TEMP_STORE=2"
    WORKING_DIRECTORY "${AMALG_DIR}"
    LOGNAME amalgamation-configure-${TARGET_TRIPLET}
)
vcpkg_execute_required_process(
    COMMAND "${CMAKE_COMMAND}" -E env --unset=CC --unset=CFLAGS --unset=SDKROOT
        "${MAKE_CMD}" sqlite3.c sqlite3.h
    WORKING_DIRECTORY "${AMALG_DIR}"
    LOGNAME amalgamation-make-${TARGET_TRIPLET}
)

file(COPY "${AMALG_DIR}/sqlite3.c" "${AMALG_DIR}/sqlite3.h" DESTINATION "${SOURCE_PATH}")
if(EXISTS "${AMALG_DIR}/sqlite3ext.h")
    file(COPY "${AMALG_DIR}/sqlite3ext.h" DESTINATION "${SOURCE_PATH}")
else()
    file(COPY "${SOURCE_PATH}/src/sqlite3ext.h" DESTINATION "${SOURCE_PATH}")
endif()
message(STATUS "Generating SQLCipher amalgamation for ${TARGET_TRIPLET} done")

file(COPY "${CMAKE_CURRENT_LIST_DIR}/CMakeLists.txt" DESTINATION "${SOURCE_PATH}")

vcpkg_cmake_configure(
    SOURCE_PATH "${SOURCE_PATH}"
    OPTIONS
        -DSQLCIPHER_VERSION=${VERSION}
        -DSQLITE3_SKIP_TOOLS=ON
)

vcpkg_cmake_install()
vcpkg_cmake_config_fixup(PACKAGE_NAME ${PORT} CONFIG_PATH share/${PORT})

file(REMOVE_RECURSE "${CURRENT_PACKAGES_DIR}/debug/share")

configure_file(
    "${CMAKE_CURRENT_LIST_DIR}/sqlcipher-config.in.cmake"
    "${CURRENT_PACKAGES_DIR}/share/${PORT}/sqlcipher-config.cmake"
    @ONLY
)

file(INSTALL "${SOURCE_PATH}/LICENSE.md" DESTINATION "${CURRENT_PACKAGES_DIR}/share/${PORT}" RENAME copyright)

vcpkg_fixup_pkgconfig()
