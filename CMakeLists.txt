cmake_minimum_required(VERSION 3.25)

project(SimuCAT
    VERSION 0.1.0
    DESCRIPTION "Open-Source Universal EtherCAT Virtual Bus & Configuration Engine"
    LANGUAGES CXX C
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Match the Makefile's early, actionable compiler gate.  Otherwise an old
# libstdc++ (for example Ubuntu 20.04 GCC 9) configures successfully and then
# fails with a wall of missing-<span> errors.  GCC 10+/Clang 11+ recommended.
include(CheckCXXSourceCompiles)
set(CMAKE_REQUIRED_QUIET TRUE)
check_cxx_source_compiles(
    "#include <charconv>\n#include <span>\nint main() { std::span<int> s; double d = 0; const char t[] = \"1.5\"; auto r = std::from_chars(t, t + 3, d); (void)s; (void)r; return 0; }"
    SIMUCAT_COMPILER_CXX20_OK)
if(NOT SIMUCAT_COMPILER_CXX20_OK)
    message(FATAL_ERROR
        "SimuCAT requires C++20 <span> plus floating-point std::from_chars "
        "(GCC 11+/Clang 14+; GCC 10 and Ubuntu 20.04 GCC 9 are unsupported)")
endif()

include(GNUInstallDirs)

# ---------------------------------------------------------------------------
# Build identification returned by `simucat --version`.
#
# The *package* version stays PROJECT_VERSION (0.1.0): CPack, the installed
# SimuCATConfigVersion.cmake and the exported simucat:: targets are derived
# from it and must not carry build noise.  The *build* version additionally
# records the git short sha and the configure time so a deployed binary can be
# traced back to the commit it was built from.
#
#   git checkout -> 0.1.0+6aa8201 (built 2026-12-27T18:30:00Z)
#   no git / not a repo / `git` missing -> 0.1.0+unknown (built ...)
#
# Container/CI runs frequently execute as root against a bind-mounted or
# copied tree owned by another UID; plain `git rev-parse` then fails with
# "detected dubious ownership" and silently yields `+unknown`.  rev-parse is
# a read-only query, so it is invoked with `-c safe.directory=*` (scoped to
# this one call; nothing is written to any git config) to still resolve the
# sha in that case.
#
# The timestamp is the configure time (UTC), so re-run the configure step to
# refresh it.  Reproducible builds can pin it through the standard
# SOURCE_DATE_EPOCH environment variable, which string(TIMESTAMP) honours.
# ---------------------------------------------------------------------------
set(SIMUCAT_GIT_SHA "unknown")
find_package(Git QUIET)
if(GIT_FOUND)
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" -c safe.directory=* rev-parse --short HEAD
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
        RESULT_VARIABLE SIMUCAT_GIT_RESULT
        OUTPUT_VARIABLE SIMUCAT_GIT_SHA_OUT
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET)
    if(SIMUCAT_GIT_RESULT EQUAL 0 AND NOT SIMUCAT_GIT_SHA_OUT STREQUAL "")
        set(SIMUCAT_GIT_SHA "${SIMUCAT_GIT_SHA_OUT}")
    endif()
endif()
string(TIMESTAMP SIMUCAT_BUILD_TIMESTAMP "%Y-%m-%dT%H:%M:%SZ" UTC)
set(SIMUCAT_VERSION "${PROJECT_VERSION}+${SIMUCAT_GIT_SHA} (built ${SIMUCAT_BUILD_TIMESTAMP})")
message(STATUS "SimuCAT build version: ${SIMUCAT_VERSION}")

option(SIMUCAT_BUILD_TESTS "Build SimuCAT unit and integration tests" ON)
option(SIMUCAT_ENABLE_ASAN "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(SIMUCAT_ENABLE_UBSAN "Enable UndefinedBehaviorSanitizer only" OFF)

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

# Export the language requirement as part of the installed interface.  A
# directory-level CMAKE_CXX_STANDARD is deliberately not propagated to CMake
# consumers of the installed targets.
foreach(simucat_public_target IN ITEMS ecat_proto ecat_esi ecat_sii ecat_sim)
    target_compile_features(${simucat_public_target} PUBLIC cxx_std_20)
endforeach()

install(TARGETS ecat_proto ecat_esi ecat_sii ecat_sim
        EXPORT SimuCATTargets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(TARGETS simucat_cli RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(DIRECTORY libs/ecat_proto/include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY libs/ecat_esi/include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY libs/ecat_sii/include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY libs/ecat_sim/include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY devices/ DESTINATION ${CMAKE_INSTALL_DATADIR}/simucat/devices)
install(FILES README.md LICENSE NOTICE THIRD_PARTY_NOTICES.md
        PHASE1_AUDIT_REPORT.md PHASE1_REVIEW_2026-12-25.md
        PHASE1_RELEASE_REPORT_2026-12-25.md simucat_design_manual.md
        DESTINATION ${CMAKE_INSTALL_DOCDIR})
# Keep source-relative documentation links and probe evidence together in one
# installed docs tree (do not install a second copy at the doc root).
install(DIRECTORY docs/ DESTINATION ${CMAKE_INSTALL_DOCDIR}/docs
        PATTERN "real-probe-*-2026-12-23.log" EXCLUDE
        PATTERN "real-probe-hold20.log" EXCLUDE)
install(EXPORT SimuCATTargets
        FILE SimuCATTargets.cmake
        NAMESPACE simucat::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/SimuCAT)

include(CMakePackageConfigHelpers)
configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/SimuCATConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/SimuCATConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/SimuCAT)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/SimuCATConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/SimuCATConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/SimuCATConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/SimuCAT)

set(CPACK_PACKAGE_NAME "simucat")
set(CPACK_PACKAGE_VENDOR "SimuCAT contributors")
set(CPACK_PACKAGE_CONTACT "SimuCAT contributors")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "EtherCAT virtual bus and configuration engine")
set(CPACK_PACKAGE_DESCRIPTION "Phase 1 EtherCAT virtual bus and configuration engine (3-axis Lexium 18ME CSP)")
set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
set(CPACK_RESOURCE_FILE_README "${CMAKE_CURRENT_SOURCE_DIR}/README.md")
set(CPACK_SOURCE_IGNORE_FILES
    "/build/" "/[.]git/" "/[.]github/" "/[.]vscode/" "/[.]idea/"
    "/.*[.]pcap$" "/.*[.]bin$" "/compile_commands[.]json$")
include(CPack)

if(SIMUCAT_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests/unit)
endif()
