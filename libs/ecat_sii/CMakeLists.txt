add_library(ecat_sii STATIC
    src/sii_compiler.cpp
)

add_library(simucat::ecat_sii ALIAS ecat_sii)

target_include_directories(ecat_sii PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(ecat_sii PUBLIC
    simucat::ecat_proto
    simucat::ecat_esi
    simucat_warnings
)
