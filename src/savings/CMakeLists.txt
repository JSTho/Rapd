# Copyright (c) 2026, The Rapd Project
#
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without modification, are
# permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice, this list of
#    conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice, this list
#    of conditions and the following disclaimer in the documentation and/or other
#    materials provided with the distribution.
#
# 3. Neither the name of the copyright holder nor the names of its contributors may be
#    used to endorse or promote products derived from this software without specific
#    prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
# EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
# THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
# SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
# PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
# STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
# THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

# The savings account (a Monero wallet beside the Rapd wallet) and the swaps between the two.

# Swaps talk to a Haveno daemon over gRPC. gRPC and protobuf are optional: without them the wallet is built
# without swaps (-DBUILD_SWAPS=ON makes their absence an error, OFF leaves swaps out).
set(BUILD_SWAPS "AUTO" CACHE STRING "Build the wallet's swaps through a Haveno daemon (needs gRPC and protobuf): AUTO, ON or OFF")
set(swap_generated_sources)
set(swap_libraries)
if(STATIC AND BUILD_SWAPS STREQUAL "AUTO")
  # gRPC as static libraries is a build of its own: only when it is asked for
  message(STATUS "Wallet swaps through Haveno: no (a static build: -DBUILD_SWAPS=ON builds them, with gRPC's static libraries)")
elseif(NOT BUILD_SWAPS STREQUAL "OFF")
  find_package(PkgConfig QUIET)
  if(PKG_CONFIG_FOUND)
    pkg_check_modules(SWAP_GRPC QUIET grpc++ protobuf)
  endif()
  find_program(SWAP_PROTOC protoc)
  find_program(SWAP_GRPC_CPP_PLUGIN grpc_cpp_plugin)
  if(SWAP_GRPC_FOUND AND SWAP_PROTOC AND SWAP_GRPC_CPP_PLUGIN)
    set(swap_proto "${CMAKE_CURRENT_SOURCE_DIR}/proto/haveno_api.proto")
    set(swap_generated_dir "${CMAKE_CURRENT_BINARY_DIR}/generated")
    file(MAKE_DIRECTORY "${swap_generated_dir}")
    set(swap_generated_sources
      "${swap_generated_dir}/haveno_api.pb.cc"
      "${swap_generated_dir}/haveno_api.grpc.pb.cc")
    add_custom_command(
      OUTPUT ${swap_generated_sources} "${swap_generated_dir}/haveno_api.pb.h" "${swap_generated_dir}/haveno_api.grpc.pb.h"
      COMMAND "${SWAP_PROTOC}" "--proto_path=${CMAKE_CURRENT_SOURCE_DIR}/proto" "--cpp_out=${swap_generated_dir}"
              "--grpc_out=${swap_generated_dir}" "--plugin=protoc-gen-grpc=${SWAP_GRPC_CPP_PLUGIN}" "${swap_proto}"
      DEPENDS "${swap_proto}"
      COMMENT "Generating the Haveno interface from haveno_api.proto"
      VERBATIM)
    # generated code: not held to the project's warnings
    set_source_files_properties(${swap_generated_sources} PROPERTIES GENERATED TRUE COMPILE_FLAGS "-w")
    if(STATIC)
      set(swap_libraries ${SWAP_GRPC_STATIC_LDFLAGS})
    elseif(SWAP_GRPC_LINK_LIBRARIES)
      set(swap_libraries ${SWAP_GRPC_LINK_LIBRARIES})
    else()
      # CMake before 3.12 gives no full paths
      set(swap_libraries ${SWAP_GRPC_LDFLAGS})
    endif()
    message(STATUS "Wallet swaps through Haveno: yes (gRPC ${SWAP_GRPC_grpc++_VERSION})")
  elseif(BUILD_SWAPS STREQUAL "ON")
    message(FATAL_ERROR "BUILD_SWAPS=ON needs gRPC and protobuf with their compilers (Debian/Ubuntu: libgrpc++-dev protobuf-compiler-grpc libprotobuf-dev)")
  else()
    message(STATUS "Wallet swaps through Haveno: no (gRPC or protobuf not found)")
  endif()
else()
  message(STATUS "Wallet swaps through Haveno: no (BUILD_SWAPS=OFF)")
endif()

set(savings_sources
  amounts.cpp
  child_process.cpp
  files.cpp
  haveno_client.cpp
  monero_wallet_rpc.cpp
  savings_keys.cpp
  savings_wallet.cpp
  staking_keys.cpp
  swap_engine.cpp)

set(savings_headers)

rapidly_find_all_headers(savings_private_headers "${CMAKE_CURRENT_SOURCE_DIR}")

rapidly_private_headers(savings ${savings_private_headers})
rapidly_add_library(savings
  ${savings_sources}
  ${swap_generated_sources}
  ${savings_headers}
  ${savings_private_headers})
target_link_libraries(savings
  PUBLIC
    cryptonote_basic
    mnemonics
    cncrypto
    common
    epee
    ${Boost_FILESYSTEM_LIBRARY}
    ${Boost_SYSTEM_LIBRARY}
    ${Boost_THREAD_LIBRARY}
    ${swap_libraries}
  PRIVATE
    ${EXTRA_LIBRARIES})
if(swap_generated_sources)
  target_compile_definitions(obj_savings PRIVATE HAVE_HAVENO_SWAP)
  target_include_directories(obj_savings SYSTEM PRIVATE "${swap_generated_dir}" ${SWAP_GRPC_INCLUDE_DIRS})
endif()
