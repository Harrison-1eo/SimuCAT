# SimuCAT Dependency Configuration
#
# The Phase 1 core libraries (ecat_proto, ecat_esi, ecat_sii, ecat_sim) are
# intentionally self-contained C++20 with zero mandatory third-party
# dependencies so builds work offline.  Threads is the only platform library
# requirement.  Development/test tools (SOEM, tshark) are installed by the
# documented Docker/test environment, not fetched by CMake.

find_package(Threads REQUIRED)
