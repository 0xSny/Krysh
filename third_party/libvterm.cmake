include(FetchContent)

FetchContent_Declare(
  libvterm
  URL https://github.com/neovim/libvterm/archive/934bc2fbf21800ac3458a499df8820ca5fb45fd3.tar.gz
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)

FetchContent_GetProperties(libvterm)
if(NOT libvterm_POPULATED)
  FetchContent_Populate(libvterm)
endif()

add_library(libvterm STATIC
  ${libvterm_SOURCE_DIR}/src/encoding.c
  ${libvterm_SOURCE_DIR}/src/keyboard.c
  ${libvterm_SOURCE_DIR}/src/mouse.c
  ${libvterm_SOURCE_DIR}/src/parser.c
  ${libvterm_SOURCE_DIR}/src/pen.c
  ${libvterm_SOURCE_DIR}/src/screen.c
  ${libvterm_SOURCE_DIR}/src/state.c
  ${libvterm_SOURCE_DIR}/src/unicode.c
  ${libvterm_SOURCE_DIR}/src/vterm.c
)

set_target_properties(libvterm PROPERTIES
  C_STANDARD 99
  C_STANDARD_REQUIRED ON
)

target_include_directories(libvterm
  PUBLIC
    $<BUILD_INTERFACE:${libvterm_SOURCE_DIR}/include>
  PRIVATE
    ${libvterm_SOURCE_DIR}/src
)

if(MSVC)
  target_compile_definitions(libvterm PRIVATE _CRT_SECURE_NO_WARNINGS)
  target_compile_options(libvterm PRIVATE /utf-8 /W0)
else()
  target_compile_options(libvterm PRIVATE -w)
endif()
