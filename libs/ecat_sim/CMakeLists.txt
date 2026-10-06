add_library(ecat_sim STATIC
    src/transport.cpp
    src/esc_core.cpp
    src/mailbox_router.cpp
    src/coe_engine.cpp
    src/cia402_servo.cpp
    src/topology_graph.cpp
    src/topology_loader.cpp
    src/mini_master.cpp
)

add_library(simucat::ecat_sim ALIAS ecat_sim)

target_include_directories(ecat_sim PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(ecat_sim PUBLIC
    simucat::ecat_proto
    simucat::ecat_esi
    simucat::ecat_sii
    Threads::Threads
    simucat_warnings
)
