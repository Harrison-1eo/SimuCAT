cmake_minimum_required(VERSION 3.22)

project(SimuCAT
    VERSION 0.1.0
    DESCRIPTION "Open-Source Universal EtherCAT Virtual Bus & Configuration Engine"
    LANGUAGES CXX C
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(SIMUCAT_BUILD_TESTS "Build SimuCAT unit and integration tests" ON)
option(SIMUCAT_ENABLE_ASAN "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(SIMUCAT_ENABLE_UBSAN "Enable UndefinedBehaviorSanitizer only" OFF)
option(SIMUCAT_FETCH_DEPS "Allow CMake FetchContent to download optional third-party libraries" OFF)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(Dependencies)

add_library(simucat_warnings INTERFACE)
if(MSVC)
    target_compile_options(simucat_warnings INTERFACE /W4)
else()
    target_compile_options(simucat_warnings INTERFACE
        -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion
    )
    if(SIMUCAT_ENABLE_ASAN)
        target_compile_options(simucat_warnings INTERFACE -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
        target_link_options(simucat_warnings INTERFACE -fsanitize=address,undefined)
    elseif(SIMUCAT_ENABLE_UBSAN)
        target_compile_options(simucat_warnings INTERFACE -fsanitize=undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
        target_link_options(simucat_warnings INTERFACE -fsanitize=undefined)
    endif()
endif()

add_subdirectory(libs/ecat_proto)
add_subdirectory(libs/ecat_esi)
add_subdirectory(libs/ecat_sii)
add_subdirectory(libs/ecat_sim)
add_subdirectory(apps/simucat_cli)

if(SIMUCAT_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests/unit)
endif()
