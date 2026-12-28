add_executable(simucat_cli
    src/main.cpp
    src/cli_util.cpp
    src/tui.cpp
)

set_target_properties(simucat_cli PROPERTIES OUTPUT_NAME simucat)
# SIMUCAT_VERSION is computed by the top-level CMakeLists.txt: package version
# plus git short sha and configure timestamp.  Fall back to the bare project
# version if this directory is ever configured on its own.
if(NOT SIMUCAT_VERSION)
    set(SIMUCAT_VERSION "${PROJECT_VERSION}")
endif()

target_compile_definitions(simucat_cli PRIVATE
    SIMUCAT_INSTALL_DATADIR="${CMAKE_INSTALL_FULL_DATADIR}/simucat"
    SIMUCAT_VERSION="${SIMUCAT_VERSION}"
)

target_link_libraries(simucat_cli PRIVATE
    simucat::ecat_sim
    simucat::ecat_sii
    simucat::ecat_esi
    simucat::ecat_proto
    simucat_warnings
)
