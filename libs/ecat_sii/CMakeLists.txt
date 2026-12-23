add_library(ecat_sii STATIC
    src/sii_compiler.cpp
)

add_library(simucat::ecat_sii ALIAS ecat_sii)

target_include_directories(ecat_sii PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_link_libraries(ecat_sii PUBLIC
    simucat::ecat_proto
    simucat::ecat_esi
    PRIVATE $<BUILD_INTERFACE:simucat_warnings>
)
