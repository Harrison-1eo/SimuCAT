add_executable(simucat_cli
    src/main.cpp
)

set_target_properties(simucat_cli PROPERTIES OUTPUT_NAME simucat)
target_compile_definitions(simucat_cli PRIVATE
    SIMUCAT_INSTALL_DATADIR="${CMAKE_INSTALL_FULL_DATADIR}/simucat"
    SIMUCAT_VERSION="${PROJECT_VERSION}"
)

target_link_libraries(simucat_cli PRIVATE
    simucat::ecat_sim
    simucat::ecat_sii
    simucat::ecat_esi
    simucat::ecat_proto
    simucat_warnings
)
