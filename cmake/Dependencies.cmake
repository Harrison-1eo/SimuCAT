# SimuCAT Dependency Configuration
#
# Phase 1 core libraries (ecat_proto, ecat_esi, ecat_sii, ecat_sim) are intentionally
# self-contained standard C++20 with zero mandatory external dependencies so offline
# builds on macOS, WSL2, and Linux succeed immediately.
#
# When SIMUCAT_FETCH_DEPS=ON (e.g., Phase 2/3 or CI with Catch2/spdlog/etc.),
# optional third-party libraries can be fetched via FetchContent.

include(FetchContent)

find_package(Threads REQUIRED)

if(SIMUCAT_FETCH_DEPS)
    FetchContent_Declare(
        Catch2
        GIT_REPOSITORY https://github.com/catchorg/Catch2.git
        GIT_TAG v3.7.1
    )
    FetchContent_MakeAvailable(Catch2)
endif()
