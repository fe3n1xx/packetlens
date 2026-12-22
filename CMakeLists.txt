cmake_minimum_required(VERSION 3.19)
project(packetlens VERSION 0.3.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(PACKETLENS_FUZZ "Build the fuzz targets (needs Clang)" OFF)
if(PACKETLENS_FUZZ)
    if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        message(FATAL_ERROR
            "PACKETLENS_FUZZ needs Clang. "
            "Configure a new build directory with -DCMAKE_CXX_COMPILER=clang++.")
    endif()
    # For every target, because all of them link to the instrumented library.
    # UBSan only prints an error and continues without -fno-sanitize-recover.
    # Non-PIE avoids random ASan startup failures, as in the CI test builds.
    add_compile_options(
        -fsanitize=fuzzer-no-link,address,undefined
        -fno-sanitize-recover=all -fno-omit-frame-pointer -fno-pie)
    add_link_options(-fsanitize=fuzzer-no-link,address,undefined -no-pie)
endif()

if(NOT EXISTS "${PROJECT_SOURCE_DIR}/external/fmt/CMakeLists.txt")
    message(FATAL_ERROR "fmt is missing. Run: git submodule update --init --recursive")
endif()
add_subdirectory(external/fmt EXCLUDE_FROM_ALL)

set(PACKETLENS_WARNINGS -Wall -Wextra -Wpedantic)

# Everything except main.cpp, shared by the program and the tests.
add_library(packetlens_core STATIC
    src/packetlens/application.cpp
    src/packetlens/capture/pcap_source.cpp
    src/packetlens/capture/pcap_writer.cpp
    src/packetlens/capture/socket_source.cpp
    src/packetlens/cli/cli.cpp
    src/packetlens/decode/decoder.cpp
    src/packetlens/flow_table.cpp
    src/packetlens/output/summary_formatter.cpp
    src/packetlens/output/text_formatter.cpp
    src/packetlens/process.cpp
    src/packetlens/statistics.cpp
    src/packetlens/stop_signal.cpp
)
target_include_directories(packetlens_core PUBLIC ${PROJECT_SOURCE_DIR}/include)
# PRIVATE: no public header includes fmt.
target_link_libraries(packetlens_core PRIVATE fmt::fmt)
target_compile_options(packetlens_core PRIVATE ${PACKETLENS_WARNINGS})

add_executable(packetlens src/main.cpp)
target_link_libraries(packetlens PRIVATE packetlens_core)
target_compile_definitions(packetlens PRIVATE
    PACKETLENS_VERSION="${PROJECT_VERSION}"
)
target_compile_options(packetlens PRIVATE ${PACKETLENS_WARNINGS})

include(CTest)
if(BUILD_TESTING)
    if(NOT EXISTS "${PROJECT_SOURCE_DIR}/external/Catch2/CMakeLists.txt")
        message(FATAL_ERROR
            "Catch2 is missing. Run: git submodule update --init --recursive "
            "or configure with -DBUILD_TESTING=OFF.")
    endif()
    add_subdirectory(external/Catch2 EXCLUDE_FROM_ALL)
    add_subdirectory(tests)
endif()

if(PACKETLENS_FUZZ)
    add_subdirectory(fuzz)
endif()

# Installation rules
include(GNUInstallDirs)

configure_file(
    ${PROJECT_SOURCE_DIR}/docs/packetlens.1.in
    ${PROJECT_BINARY_DIR}/packetlens.1
    @ONLY
)

install(
    TARGETS packetlens
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(
    FILES ${PROJECT_BINARY_DIR}/packetlens.1
    DESTINATION ${CMAKE_INSTALL_MANDIR}/man1
)

# Debian package configuration
set(CPACK_GENERATOR "DEB")
set(CPACK_PACKAGE_NAME "packetlens")
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY
    "A command-line packet analyzer"
)
set(CPACK_PACKAGE_CONTACT "Konrad Trubiło <konradtrubilo.kt@gmail.com>")
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_DEBIAN_PACKAGE_SECTION "net")
set(CPACK_DEBIAN_PACKAGE_PRIORITY "optional")
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)

include(CPack)
