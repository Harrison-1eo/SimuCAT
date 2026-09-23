add_library(ecat_esi STATIC
    src/xml_dom.cpp
    src/esi_parser.cpp
)

add_library(simucat::ecat_esi ALIAS ecat_esi)

target_include_directories(ecat_esi PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(ecat_esi PUBLIC simucat_warnings)
