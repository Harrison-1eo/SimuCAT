add_library(ecat_proto STATIC
    src/ecat_frame.cpp
    src/pcap_recorder.cpp
)

add_library(simucat::ecat_proto ALIAS ecat_proto)

target_include_directories(ecat_proto PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_link_libraries(ecat_proto PRIVATE $<BUILD_INTERFACE:simucat_warnings>)
