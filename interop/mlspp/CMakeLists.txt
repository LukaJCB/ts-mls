cmake_minimum_required(VERSION 3.16)
project(ts_mls_interop LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_NO_PACKAGE_REGISTRY ON)
set(DISABLE_PQ ON CACHE BOOL "Build the shared classical ciphersuites")
set(DISABLE_GREASE ON CACHE BOOL "Disable MLS++ GREASE generation")
add_subdirectory("${MLSPP_SOURCE_DIR}" mlspp)

set(CMAKE_FIND_PACKAGE_PREFER_CONFIG ON)
find_package(Protobuf REQUIRED)
find_package(gRPC CONFIG REQUIRED)
find_package(gflags REQUIRED)
find_package(ICU REQUIRED COMPONENTS uc data)

# Use the same pinned protocol as the Go runner, without the upstream client's
# ExternalProject fetching a floating revision of mls-implementations.
set(PROTO "${MLS_IMPLEMENTATIONS_SOURCE_DIR}/interop/proto/mls_client.proto")
set(GENERATED
    "${CMAKE_CURRENT_BINARY_DIR}/mls_client.pb.cc"
    "${CMAKE_CURRENT_BINARY_DIR}/mls_client.pb.h"
    "${CMAKE_CURRENT_BINARY_DIR}/mls_client.grpc.pb.cc"
    "${CMAKE_CURRENT_BINARY_DIR}/mls_client.grpc.pb.h")
add_custom_command(
    OUTPUT ${GENERATED}
    COMMAND protobuf::protoc
    ARGS --cpp_out "${CMAKE_CURRENT_BINARY_DIR}"
         --grpc_out "${CMAKE_CURRENT_BINARY_DIR}"
         --plugin=protoc-gen-grpc=$<TARGET_FILE:gRPC::grpc_cpp_plugin>
         -I "${MLS_IMPLEMENTATIONS_SOURCE_DIR}/interop/proto" "${PROTO}"
    DEPENDS "${PROTO}")
file(GLOB CLIENT_SOURCES "${MLSPP_SOURCE_DIR}/cmd/interop/src/*.cpp")
add_executable(mlspp_client ${CLIENT_SOURCES} ${GENERATED})
target_include_directories(mlspp_client PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
target_link_libraries(mlspp_client PRIVATE
    gflags ICU::uc ICU::data gRPC::grpc++ protobuf::libprotobuf
    mlspp mls_vectors tls_syntax)
