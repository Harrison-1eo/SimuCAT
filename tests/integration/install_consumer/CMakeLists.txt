cmake_minimum_required(VERSION 3.25)
project(SimuCATConsumer LANGUAGES CXX)

# Deliberately do not set a C++ standard here.  Consumers must inherit it from
# the installed SimuCAT targets; this is the regression for the exported
# compile-feature contract.

find_package(SimuCAT CONFIG REQUIRED)

add_executable(simucat-consumer main.cpp)
target_link_libraries(simucat-consumer PRIVATE simucat::ecat_sim)
