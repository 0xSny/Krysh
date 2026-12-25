find_package(unofficial-sodium CONFIG REQUIRED)
find_package(sqlcipher CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(libssh2 CONFIG REQUIRED)

include(${CMAKE_SOURCE_DIR}/third_party/libvterm.cmake)

add_library(krysh_core STATIC
  src/core/uuid.cpp
  src/crypto/crypto_engine.cpp
  src/model/entities.cpp
  src/storage/vault_store.cpp
  src/sync/offline_bundle.cpp
  src/terminal/terminal_screen.cpp
  src/ssh/known_hosts_verifier.cpp
  src/ssh/ssh_session.cpp
  src/ssh/sftp_client.cpp
  src/ssh/port_forward.cpp
  src/ssh/ssh_key_utils.cpp
  src/ssh/ssh_exec.cpp
  src/ssh/ssh_config_import.cpp
  src/c_api.cpp
)

add_library(krysh::core ALIAS krysh_core)

target_include_directories(krysh_core
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

target_compile_definitions(krysh_core
  PUBLIC
    KRYSH_STATIC=1
  PRIVATE
    SQLITE_HAS_CODEC=1
    SODIUM_STATIC=1
)

target_link_libraries(krysh_core
  PUBLIC
    unofficial-sodium::sodium
    sqlcipher::sqlcipher
    nlohmann_json::nlohmann_json
    OpenSSL::Crypto
    libssh2::libssh2
  PRIVATE
    libvterm
)

if(WIN32)
  target_link_libraries(krysh_core PUBLIC ws2_32)
endif()

if(MSVC)
  target_compile_options(krysh_core PRIVATE
    $<$<COMPILE_LANGUAGE:CXX>:/utf-8 /W4 /permissive- /Zc:__cplusplus>
    $<$<COMPILE_LANGUAGE:C>:/utf-8 /W4>
  )
else()
  target_compile_options(krysh_core PRIVATE
    -Wall -Wextra -Wpedantic
  )
endif()

if(KRYSH_BUILD_TESTS)
  find_package(Catch2 3 CONFIG REQUIRED)

  add_executable(krysh_core_tests
    tests/test_uuid.cpp
    tests/test_crypto.cpp
    tests/test_vault_store.cpp
    tests/test_offline_sync.cpp
    tests/test_c_api.cpp
    tests/test_terminal.cpp
    tests/test_ssh_known_hosts.cpp
    tests/test_port_forward.cpp
    tests/test_ssh_key_and_script.cpp
    tests/test_ssh_config_import.cpp
    tests/test_ssh_waker.cpp
  )

  target_link_libraries(krysh_core_tests
    PRIVATE
      krysh::core
      Catch2::Catch2WithMain
  )

  if(MSVC)
    target_compile_options(krysh_core_tests PRIVATE /utf-8 /W4 /permissive- /Zc:__cplusplus)
  else()
    target_compile_options(krysh_core_tests PRIVATE -Wall -Wextra -Wpedantic)
  endif()

  add_test(NAME krysh_core_tests COMMAND krysh_core_tests)

  # Pure C compilation smoke test to guarantee c_api.h has zero C++ leakage
  add_executable(krysh_c_abi_smoke
    tests/c_abi_smoke.c
  )

  target_link_libraries(krysh_c_abi_smoke
    PRIVATE
      krysh::core
  )

  set_target_properties(krysh_c_abi_smoke PROPERTIES
    LINKER_LANGUAGE CXX
  )

  if(MSVC)
    target_compile_options(krysh_c_abi_smoke PRIVATE /utf-8 /W4)
  else()
    target_compile_options(krysh_c_abi_smoke PRIVATE -Wall -Wextra -Wpedantic)
  endif()

  add_test(NAME krysh_c_abi_smoke COMMAND krysh_c_abi_smoke)
endif()
