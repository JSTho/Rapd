# blst v0.3.17 (https://github.com/supranational/blst, commit 54e6e55674722fc2797ebb4bbb71b26d881eb4b8),
# the BLS12-381 signature library that the proof of stake code uses. Apache License 2.0, see LICENSE.
#
# Copied from the release without changes: src/ (without src/asm, the generators of the assembly
# files), build/assembly.S with build/elf, build/coff and build/mach-o, bindings/blst.h and
# bindings/blst_aux.h. The release's directory build/ is named assembly/ here, because this
# repository's .gitignore leaves out every directory named build. The library is built the way
# its own build.sh does it: one C file and one assembly file.

set(blst_sources
  src/server.c
  assembly/assembly.S)

add_library(blst STATIC ${blst_sources})
set_property(TARGET blst PROPERTY FOLDER "external")
set_property(TARGET blst PROPERTY POSITION_INDEPENDENT_CODE ON)

# __BLST_PORTABLE__: the code picks the ADX or the plain multiplication at run time, so that a binary
# built on a newer processor still runs on an older one.
target_compile_definitions(blst PRIVATE __BLST_PORTABLE__)

# blst has assembly for x86_64 and aarch64 and falls back to C on 32-bit targets by itself.
# Every other 64-bit target has to be told.
if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64|aarch64|arm64|ARM64)$" AND CMAKE_SIZEOF_VOID_P EQUAL 8)
  target_compile_definitions(blst PRIVATE __BLST_NO_ASM__)
endif()

# The flags of blst's build.sh. The warnings of the rest of the tree are not meant for this code.
target_compile_options(blst PRIVATE -O2 -fno-builtin -w)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
  target_compile_options(blst PRIVATE -mno-avx)
endif()

target_include_directories(blst SYSTEM PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/bindings")
