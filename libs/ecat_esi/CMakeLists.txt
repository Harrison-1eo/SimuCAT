add_library(ecat_esi STATIC
    src/xml_dom.cpp
    src/esi_parser.cpp
)

add_library(simucat::ecat_esi ALIAS ecat_esi)

target_include_directories(ecat_esi PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_link_libraries(ecat_esi PRIVATE $<BUILD_INTERFACE:simucat_warnings>)
