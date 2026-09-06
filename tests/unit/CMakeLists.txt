set(SIMUCAT_UNIT_TESTS
    test_ecat_proto
    test_ecat_esi_sii
    test_esc_fmmu_dc
    test_coe_sdo
    test_cia402_servo
    test_transport_and_e2e
)

foreach(test_name ${SIMUCAT_UNIT_TESTS})
    add_executable(${test_name} ${test_name}.cpp)
    target_include_directories(${test_name} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(${test_name} PRIVATE
        simucat::ecat_sim
        simucat::ecat_sii
        simucat::ecat_esi
        simucat::ecat_proto
        simucat_warnings
    )
    add_test(NAME ${test_name} COMMAND ${test_name}
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    )
endforeach()
