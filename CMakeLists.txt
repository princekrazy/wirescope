
cmake_minimum_required(VERSION 3.20)

project(WireScope
    VERSION 1.0.0
    DESCRIPTION "A lightweight network traffic analyzer"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)


add_executable(wirescope
    src/main.cpp
    src/packet_decoder.cpp
    src/ipv4_decoder.cpp
    src/transport_decoder.cpp
    src/traffic_stats.cpp
)


target_include_directories(wirescope
    PRIVATE
        ${PROJECT_SOURCE_DIR}/include
)

if(MSVC)
    target_compile_options(wirescope PRIVATE /W4)
else()
    target_compile_options(wirescope PRIVATE -Wall -Wextra -Wpedantic)
endif()
