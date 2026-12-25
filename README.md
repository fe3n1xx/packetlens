# PacketLens

A command-line packet sniffer for Linux, written in C++20. Captures traffic from
a network interface using raw sockets and prints Ethernet, IPv4, TCP, and UDP
header information.

## Features

- Live packet capture from a selected network interface.
- Classic PCAP 2.4 input with Ethernet frames.
- Saving packets to a PCAP file.
- Ethernet II and IPv4 header decoding, also after one or two VLAN tags.
- TCP ports, flags, sequence numbers, options (mss, sackOK, wscale, ts), and UDP datagram lengths.
- ICMP echo, destination unreachable and time exceeded messages.
- Summary of a capture with the largest flows.
- Optional packet count limit.

The current version is `0.3.0`.

## Requirements

- Linux
- C++20 compiler
- CMake 3.19 or newer
- Git

Live capture requires root privileges or `CAP_NET_RAW`.

## Install

Build and install the Debian package on Ubuntu or Debian:

```sh
sudo apt update
sudo apt install -y cmake g++ dpkg-dev git

git clone --recurse-submodules https://github.com/ktrubilo9/packetlens.git
cd packetlens

cmake -S . -B build-deb \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_TESTING=OFF

cmake --build build-deb --parallel
cd build-deb
cpack -G DEB

sudo apt install ./packetlens_*.deb
```

Verify the installation:

```sh
packetlens --version
man packetlens
```

Live packet capture requires root privileges or `CAP_NET_RAW`.

## Build

```sh
git clone --recurse-submodules https://github.com/ktrubilo9/packetlens.git
cd packetlens
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel
```

For an existing clone, fetch fmt and Catch2 with `git submodule update --init --recursive`.
To build without tests, add `-DBUILD_TESTING=OFF` to the CMake configuration command.

## Usage

Capture 10 packets from an interface:

```sh
sudo ./build/packetlens --interface eth0 --count 10
```

Replace `eth0` with your interface name. Omit `--count` to capture until interrupted
with Ctrl+C. The first Ctrl+C stops the capture cleanly, and a second one ends the program
at once.

Read a capture file (no root privileges required):

```sh
./build/packetlens --read tests/fixtures/sample_udp.pcap
```

Output:

```text
22:13:20.000000 IP 192.0.2.1.40000 > 198.51.100.2.9000: UDP, length 17
22:13:20.100000 IP 192.0.2.1.40001 > 198.51.100.2.9000: UDP, length 17
22:13:20.200000 IP 192.0.2.1.40002 > 198.51.100.2.9000: UDP, length 17
```

Each line shows the UTC timestamp to microsecond precision, source and destination
IPv4 addresses and ports, protocol, and UDP payload length in bytes.

A TCP line shows the flags in square brackets: `F` FIN, `S` SYN, `R` RST, `P` PSH,
`.` ACK, and `U` URG, or `[none]`:

```text
22:13:20.000000 IP 192.0.2.1.49153 > 198.51.100.2.443: TCP, flags [S.], seq 1, ack 2
```

A packet with a VLAN tag shows its VLAN ID. With two tags, the outer one comes first:

```text
22:13:20.100000 VLAN 100 VLAN 5 IP 192.0.2.1.40001 > 198.51.100.2.9000: UDP, length 17
```

A mark at the end of a line means that the packet was not fully decoded:

| Mark | Meaning |
| --- | --- |
| `[truncated]` | The capture stored only the first part of the packet |
| `[malformed]` | The packet has an impossible header field or length |
| `[later fragment]` | An IP fragment without the TCP or UDP header |

Show totals and the 10 largest flows instead of packets:

```sh
./build/packetlens --read tests/fixtures/sample_udp.pcap --summary
```

```text
Packets                        3
Original bytes               180
Captured bytes               180

Protocols
  UDP                          3

Decode results
  Complete                     3

Top flows by original bytes (3 of 3)
           Bytes         Packets  Flow
              60               1  UDP 192.0.2.1.40000 > 198.51.100.2.9000
              60               1  UDP 192.0.2.1.40001 > 198.51.100.2.9000
              60               1  UDP 192.0.2.1.40002 > 198.51.100.2.9000
```

A flow is one direction of a TCP or UDP connection, so a connection with replies has two.
Original bytes include those that a shortened capture did not store. A live capture prints
its summary after `--count` packets or when you press Ctrl+C.

Save the packets to a PCAP file while they are shown:

```sh
sudo ./build/packetlens --interface eth0 --write capture.pcap
```

The file contains every processed packet, even if it could not be decoded, with its exact time
and original length. `--write` works with `--summary`, `--count` and `--read` too.
An existing file is replaced, but not if it is the file given to `--read`: that is an error.

| Option | Description |
| --- | --- |
| `-i, --interface <name>` | Network interface to capture from |
| `-r, --read <file>` | Read Ethernet packets from a classic PCAP file |
| `-w, --write <file>` | Save the packets to a classic PCAP file |
| `-c, --count <number>` | Stop after N packets; 0 means unlimited |
| `-e, --ethernet` | Show source and destination MAC addresses after the timestamp |
| `-s, --summary` | Show totals and the top 10 flows instead of packets |
| `-h, --help` | Show help |
| `-V, --version` | Show version |

## Tests

Tests use Catch2 and synthetic packet data. No network access or root privileges
are required to run them.

```sh
ctest --test-dir build --output-on-failure
```

Run parser or decoder tests separately:

```sh
./build/tests/packetlens_tests '[cli]'
./build/tests/packetlens_tests '[decoder]'
```

GitHub Actions builds and runs the tests on Ubuntu with AddressSanitizer and
UndefinedBehaviorSanitizer.

## Fuzzing

A fuzzer runs the decoder and the PCAP reader with millions of changed inputs and looks
for crashes, memory errors and broken rules. It needs Clang with libFuzzer.

```sh
cmake -S . -B cmake-build-fuzz -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DCMAKE_CXX_COMPILER=clang++ -DPACKETLENS_FUZZ=ON -DBUILD_TESTING=OFF
cmake --build cmake-build-fuzz --parallel
```

Run each target for one minute:

```sh
cd cmake-build-fuzz/fuzz
./decoder_fuzz -max_total_time=60 -timeout=10 decoder_corpus
./pcap_source_fuzz -max_total_time=60 -timeout=10 pcap_source_corpus ../../tests/fixtures
```

Without `-max_total_time` a target runs until it finds a crash or you press Ctrl+C.
The starting inputs come from `tests/fixtures`: the build writes each packet to
`decoder_corpus`. The fuzzer saves new inputs only in the first directory.

A crash stops the target and saves the input as `crash-<hash>` in the current directory.
A hang is saved as `timeout-<hash>`, and too much memory use as `oom-<hash>`.
To repeat the crash, give that file to the same target:

```sh
./decoder_fuzz -timeout=10 crash-<hash>
```

GitHub Actions also runs each target for one minute. If one fails, download the input from
the `fuzz-failures` artifact of that run. The file name starts with `decoder-` or `pcap-`, its target.

## Limitations

- BPF filters, text output to a file, JSON output, and quiet/verbose modes are not implemented.
  Their reserved command-line options are rejected with an explicit error.
- IPv6 and ARP are identified but their headers are not decoded.
- At most two VLAN tags are decoded. The summary does not separate flows by VLAN.
- In a live capture, the kernel usually removes the VLAN tag before PacketLens reads the packet.
  The VLAN ID is then not shown, and a file saved with `--write` does not contain the tag.
- Checksum validation and IP fragment reassembly are not supported.
- PCAPNG is not supported; captured PCAP frames are limited to 65,536 bytes.
- Only Ethernet and loopback interfaces are supported; interfaces without Ethernet headers (such as TUN devices) are rejected.

