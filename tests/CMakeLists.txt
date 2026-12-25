add_executable(packetlens_tests
    cli/cli_tests.cpp
    decode/decoder_tests.cpp
    detail/byte_utils_tests.cpp
    capture/pcap_source_tests.cpp
    capture/pcap_writer_tests.cpp
    flow_table_tests.cpp
    output/summary_formatter_tests.cpp
    output/text_formatter_tests.cpp
    process_tests.cpp
    statistics_tests.cpp
    stop_signal_tests.cpp
)
target_link_libraries(packetlens_tests PRIVATE packetlens_core Catch2::Catch2WithMain)
target_compile_options(packetlens_tests PRIVATE ${PACKETLENS_WARNINGS})

include(${PROJECT_SOURCE_DIR}/external/Catch2/extras/Catch.cmake)
catch_discover_tests(packetlens_tests)

# Replace only this executable's socket calls, so lifecycle tests need no privileges.
# --wrap also applies to the calls made from packetlens_core.
add_executable(socket_source_tests capture/socket_source_tests.cpp)
target_link_libraries(socket_source_tests PRIVATE packetlens_core Catch2::Catch2WithMain)
target_compile_options(socket_source_tests PRIVATE ${PACKETLENS_WARNINGS})
target_link_options(socket_source_tests PRIVATE
    -Wl,--wrap=socket -Wl,--wrap=if_nametoindex -Wl,--wrap=bind
    -Wl,--wrap=getsockname -Wl,--wrap=setsockopt -Wl,--wrap=recvmsg
    -Wl,--wrap=close -Wl,--wrap=poll
)
catch_discover_tests(socket_source_tests)

# End-to-end checks of the packetlens program itself.
add_test(NAME cli.read_pcap
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        -DEXPECTED_EXIT=0
        -DEXPECTED_STDOUT_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.expected.txt
        -DEXPECTED_STDERR=^$
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
add_test(NAME cli.read_pcap_ethernet
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        -DEXTRA_ARGUMENTS=--ethernet
        -DEXPECTED_EXIT=0
        -DEXPECTED_STDOUT_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp_ethernet.expected.txt
        -DEXPECTED_STDERR=^$
    -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
add_test(NAME cli.read_pcap_summary
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        -DEXTRA_ARGUMENTS=--summary
        -DEXPECTED_EXIT=0
        -DEXPECTED_STDOUT_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp_summary.expected.txt
        -DEXPECTED_STDERR=^$
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
# Both packets are cut to 96 bytes, like a capture made with "tcpdump -s 96".
add_test(NAME cli.read_shortened_pcap
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/shortened.pcap
        -DEXPECTED_EXIT=0
        -DEXPECTED_STDOUT_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/shortened.expected.txt
        -DEXPECTED_STDERR=^$
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
# UDP with one tag, UDP with two tags, and TCP with one tag.
add_test(NAME cli.read_vlan_pcap
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/vlan.pcap
        -DEXPECTED_EXIT=0
        -DEXPECTED_STDOUT_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/vlan.expected.txt
        -DEXPECTED_STDERR=^$
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
add_test(NAME cli.read_vlan_pcap_summary
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/vlan.pcap
        -DEXTRA_ARGUMENTS=--summary
        -DEXPECTED_EXIT=0
        -DEXPECTED_STDOUT_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/vlan_summary.expected.txt
        -DEXPECTED_STDERR=^$
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
add_test(NAME cli.read_missing_file
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_BINARY_DIR}/missing.pcap
        -DEXPECTED_EXIT=1
        "-DEXPECTED_STDERR=^error: .*missing\\.pcap"
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
# getopt must not print its own message before ours.
add_test(NAME cli.unknown_option
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DARGUMENTS=--unknown
        -DEXPECTED_EXIT=1
        "-DEXPECTED_STDERR=^error: unknown option: --unknown"
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
# /dev/full accepts no data, like a full disk.
add_test(NAME cli.full_disk
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        -DWRITE_STDOUT_TO=/dev/full
        -DEXPECTED_EXIT=1
        "-DEXPECTED_STDERR=^error: failed to write output"
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
# Tests run in parallel, so each one writes to a file that no other test uses.
add_test(NAME cli.write_pcap
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        -DWRITE=${CMAKE_CURRENT_BINARY_DIR}/write_pcap.pcap
        -DEXPECTED_EXIT=0
        -DEXPECTED_STDOUT_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.expected.txt
        -DEXPECTED_WRITTEN_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.expected.txt
        -DEXPECTED_STDERR=^$
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
add_test(NAME cli.write_shortened_pcap
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/shortened.pcap
        -DWRITE=${CMAKE_CURRENT_BINARY_DIR}/write_shortened_pcap.pcap
        -DEXPECTED_EXIT=0
        -DEXPECTED_STDOUT_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/shortened.expected.txt
        -DEXPECTED_WRITTEN_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/shortened.expected.txt
        -DEXPECTED_STDERR=^$
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
add_test(NAME cli.write_pcap_summary
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        -DEXTRA_ARGUMENTS=--summary
        -DWRITE=${CMAKE_CURRENT_BINARY_DIR}/write_pcap_summary.pcap
        -DEXPECTED_EXIT=0
        -DEXPECTED_STDOUT_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp_summary.expected.txt
        -DEXPECTED_WRITTEN_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.expected.txt
        -DEXPECTED_STDERR=^$
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
# broken.expected.txt has the first two of the three packets.
add_test(NAME cli.write_pcap_count
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        -DEXTRA_ARGUMENTS=--count=2
        -DWRITE=${CMAKE_CURRENT_BINARY_DIR}/write_pcap_count.pcap
        -DEXPECTED_EXIT=0
        -DEXPECTED_STDOUT_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/broken.expected.txt
        -DEXPECTED_WRITTEN_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/broken.expected.txt
        -DEXPECTED_STDERR=^$
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
add_test(NAME cli.write_pcap_count_summary
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        "-DEXTRA_ARGUMENTS=--count=2;--summary"
        -DWRITE=${CMAKE_CURRENT_BINARY_DIR}/write_pcap_count_summary.pcap
        -DEXPECTED_EXIT=0
        -DEXPECTED_STDOUT_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp_count_summary.expected.txt
        -DEXPECTED_WRITTEN_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/broken.expected.txt
        -DEXPECTED_STDERR=^$
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
# The file ends in the middle of its third packet.
add_test(NAME cli.write_broken_pcap
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/broken.pcap
        -DWRITE=${CMAKE_CURRENT_BINARY_DIR}/write_broken_pcap.pcap
        -DEXPECTED_EXIT=1
        -DEXPECTED_STDOUT_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/broken.expected.txt
        -DEXPECTED_WRITTEN_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/broken.expected.txt
        "-DEXPECTED_STDERR=^error: .*broken\\.pcap: truncated PCAP packet data"
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
# The packets fit in the buffer, so the error appears only when the file is closed.
add_test(NAME cli.write_full_disk
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        -DEXTRA_ARGUMENTS=--write=/dev/full
        -DEXPECTED_EXIT=1
        -DEXPECTED_STDOUT_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.expected.txt
        "-DEXPECTED_STDERR=^error: /dev/full: failed to write file"
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
add_test(NAME cli.write_full_disk_summary
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        "-DEXTRA_ARGUMENTS=--summary;--write=/dev/full"
        -DEXPECTED_EXIT=1
        -DEXPECTED_STDOUT_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp_summary.expected.txt
        "-DEXPECTED_STDERR=^error: /dev/full: failed to write file"
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
add_test(NAME cli.write_to_input
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_BINARY_DIR}/write_to_input.pcap
        -DWRITE=${CMAKE_CURRENT_BINARY_DIR}/write_to_input.pcap
        -DUNCHANGED=${CMAKE_CURRENT_BINARY_DIR}/write_to_input.pcap
        -DUNCHANGED_COPY_OF=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        -DEXPECTED_EXIT=1
        "-DEXPECTED_STDERR=^error: .*write_to_input\\.pcap: cannot write to the file that is being read"
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
add_test(NAME cli.write_to_input_symlink
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_BINARY_DIR}/write_to_input_symlink.pcap
        -DWRITE=${CMAKE_CURRENT_BINARY_DIR}/write_to_input_symlink_output.pcap
        -DLINK_TO_INPUT=symbolic
        -DUNCHANGED=${CMAKE_CURRENT_BINARY_DIR}/write_to_input_symlink.pcap
        -DUNCHANGED_COPY_OF=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        -DEXPECTED_EXIT=1
        "-DEXPECTED_STDERR=^error: .*write_to_input_symlink_output\\.pcap: cannot write to the file that is being read"
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
add_test(NAME cli.write_to_input_hard_link
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_BINARY_DIR}/write_to_input_hard_link.pcap
        -DWRITE=${CMAKE_CURRENT_BINARY_DIR}/write_to_input_hard_link_output.pcap
        -DLINK_TO_INPUT=hard
        -DUNCHANGED=${CMAKE_CURRENT_BINARY_DIR}/write_to_input_hard_link.pcap
        -DUNCHANGED_COPY_OF=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        -DEXPECTED_EXIT=1
        "-DEXPECTED_STDERR=^error: .*write_to_input_hard_link_output\\.pcap: cannot write to the file that is being read"
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
# An existing output file is replaced only after the source is open.
add_test(NAME cli.write_missing_input
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_BINARY_DIR}/missing.pcap
        -DWRITE=${CMAKE_CURRENT_BINARY_DIR}/write_missing_input.pcap
        -DUNCHANGED=${CMAKE_CURRENT_BINARY_DIR}/write_missing_input.pcap
        -DUNCHANGED_COPY_OF=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        -DEXPECTED_EXIT=1
        "-DEXPECTED_STDERR=^error: .*missing\\.pcap: failed to open file"
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
add_test(NAME cli.write_invalid_input
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.expected.txt
        -DWRITE=${CMAKE_CURRENT_BINARY_DIR}/write_invalid_input.pcap
        -DUNCHANGED=${CMAKE_CURRENT_BINARY_DIR}/write_invalid_input.pcap
        -DUNCHANGED_COPY_OF=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        -DEXPECTED_EXIT=1
        "-DEXPECTED_STDERR=^error: .*sample_udp\\.expected\\.txt: invalid PCAP magic number"
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
# Fails without root privileges too, but then because the socket cannot be created.
add_test(NAME cli.write_missing_interface
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DARGUMENTS=--interface=missing0
        -DWRITE=${CMAKE_CURRENT_BINARY_DIR}/write_missing_interface.pcap
        -DUNCHANGED=${CMAKE_CURRENT_BINARY_DIR}/write_missing_interface.pcap
        -DUNCHANGED_COPY_OF=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        -DEXPECTED_EXIT=1
        "-DEXPECTED_STDERR=^error: "
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
