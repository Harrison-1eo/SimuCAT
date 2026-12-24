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
include(GNUInstallDirs)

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
        PHASE1_AUDIT_REPORT.md simucat_design_manual.md
        docs/hardware-verification.md
        docs/real-probe-hold-2026-12-25.log
        docs/real-probe-step1000-2026-12-25.log
        DESTINATION ${CMAKE_INSTALL_DOCDIR})
# Keep source-relative documentation links working in installed trees too.
install(DIRECTORY docs/ DESTINATION ${CMAKE_INSTALL_DOCDIR}/docs)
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
