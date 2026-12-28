set(SIMUCAT_UNIT_TESTS
    test_ecat_proto
    test_ecat_esi_sii
    test_esc_fmmu_dc
    test_coe_sdo
    test_cia402_servo
    test_transport_and_e2e
    test_hardening
    test_release_gates
    test_config_hardening
    test_coe_servo_hardening
    test_transport_hardening
    test_esc_hardening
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

if(UNIX)
    add_test(NAME cli_contract
        COMMAND bash ${CMAKE_SOURCE_DIR}/tests/integration/cli_contract.sh
                $<TARGET_FILE:simucat_cli> ${CMAKE_SOURCE_DIR}
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    )
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    add_test(NAME pcap_auditor_contract
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_SOURCE_DIR}/tests/integration/test_pcap_auditor.py
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    )
endif()
