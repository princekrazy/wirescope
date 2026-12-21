
cmake_minimum_required(VERSION 3.20)

project(WireScope
    VERSION 1.0.0
    DESCRIPTION "A lightweight network traffic analyzer"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Main application
add_executable(wirescope
    src/main.cpp
    src/packet_decoder.cpp
    src/ipv4_decoder.cpp
    src/transport_decoder.cpp
    src/traffic_stats.cpp
    src/capture.cpp
    src/ipv6_decoder.cpp
)

target_include_directories(wirescope PRIVATE
    ${PROJECT_SOURCE_DIR}/include
)

# Npcap SDK configuration
set(NPCAP_SDK_PATH "C:/npcap-sdk-1.17")

find_path(NPCAP_INCLUDE_DIR
    NAMES pcap.h
    PATHS "${NPCAP_SDK_PATH}/Include"
    REQUIRED
)

find_library(NPCAP_WPCAP_LIBRARY
    NAMES wpcap
    PATHS "${NPCAP_SDK_PATH}/Lib/x64"
    REQUIRED
)

find_library(NPCAP_PACKET_LIBRARY
    NAMES Packet
    PATHS "${NPCAP_SDK_PATH}/Lib/x64"
    REQUIRED
)

target_include_directories(wirescope PRIVATE
    ${NPCAP_INCLUDE_DIR}
)

target_link_libraries(wirescope PRIVATE
    ${NPCAP_WPCAP_LIBRARY}
    ${NPCAP_PACKET_LIBRARY}
)

# Compiler warnings
if(MSVC)
    target_compile_options(wirescope PRIVATE /W4)
else()
    target_compile_options(wirescope PRIVATE -Wall -Wextra -Wpedantic)
endif()

# Automated tests
enable_testing()

# Packet decoder tests
add_executable(wirescope_tests
    tests/packet_decoder_tests.cpp
    src/packet_decoder.cpp
    src/ipv4_decoder.cpp
    src/transport_decoder.cpp
)

target_include_directories(wirescope_tests PRIVATE
    ${PROJECT_SOURCE_DIR}/include
)

# Traffic statistics tests
add_executable(wirescope_stats_tests
    tests/traffic_stats_tests.cpp
    src/traffic_stats.cpp
    src/ipv4_decoder.cpp
)

target_include_directories(wirescope_stats_tests PRIVATE
    ${PROJECT_SOURCE_DIR}/include
)

# Test compiler warnings
if(MSVC)
    target_compile_options(wirescope_tests PRIVATE /W4)
    target_compile_options(wirescope_stats_tests PRIVATE /W4)
else()
    target_compile_options(wirescope_tests PRIVATE -Wall -Wextra -Wpedantic)
    target_compile_options(wirescope_stats_tests PRIVATE -Wall -Wextra -Wpedantic)
endif()

# Register tests
add_test(
    NAME WireScopePacketTests
    COMMAND wirescope_tests
)

add_test(
    NAME WireScopeTrafficStatsTests
    COMMAND wirescope_stats_tests
)

# IPv6 decoder tests
add_executable(wirescope_ipv6_tests
    tests/ipv6_decoder_tests.cpp
    src/ipv6_decoder.cpp
     src/transport_decoder.cpp
)

target_include_directories(wirescope_ipv6_tests PRIVATE
    ${PROJECT_SOURCE_DIR}/include
)

# Register IPv6 tests
add_test(
    NAME WireScopeIPv6Tests
    COMMAND wirescope_ipv6_tests
)