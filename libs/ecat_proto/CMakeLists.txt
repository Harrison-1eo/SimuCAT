add_library(ecat_proto STATIC
    src/ecat_frame.cpp
    src/pcap_recorder.cpp
)

add_library(simucat::ecat_proto ALIAS ecat_proto)

target_include_directories(ecat_proto PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(ecat_proto PUBLIC simucat_warnings)
