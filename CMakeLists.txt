cmake_minimum_required(VERSION 3.28)

project(Krysh
  VERSION 0.1.0
  DESCRIPTION "Native cross-platform SSH client with zero-knowledge E2EE vault"
  LANGUAGES C CXX
)

option(KRYSH_BUILD_TESTS "Build Krysh unit and C ABI tests" ON)
option(KRYSH_BUILD_WINDOWS_CLIENT "Build Windows Qt6 client (M1)" OFF)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(KRYSH_BUILD_TESTS)
  enable_testing()
endif()

add_subdirectory(core)

if(KRYSH_BUILD_WINDOWS_CLIENT AND WIN32)
  add_subdirectory(clients/windows)
endif()
