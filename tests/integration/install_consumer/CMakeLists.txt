cmake_minimum_required(VERSION 3.25)
project(SimuCATConsumer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(SimuCAT CONFIG REQUIRED)

add_executable(simucat-consumer main.cpp)
target_link_libraries(simucat-consumer PRIVATE simucat::ecat_sim)
