#include <packetlens/output/text_formatter.hpp>
#include <catch2/catch_test_macros.hpp>
#include <chrono>
#include <string>

using namespace packetlens;

TEST_CASE("Formatter prints UDP endpoints and payload length in UTC", "[formatter]") {
    RawFrame frame;
    frame.timestamp = std::chrono::system_clock::time_point{
        std::chrono::seconds{1700000000} + std::chrono::microseconds{100000}};
    DecodedPacket packet;
    packet.ethernet = EthernetInfo{};
    packet.ipv4 = IPv4Info{};
    packet.ipv4->source = {192, 0, 2, 1};
    packet.ipv4->destination = {198, 51, 100, 2};
    packet.transport = UdpInfo{40001, 9000, 25};
    CHECK(TextFormatter::format(frame, packet) ==
          "22:13:20.100000 IP 192.0.2.1.40001 > 198.51.100.2.9000: UDP, length 17");
}

TEST_CASE("Formatter prints TCP unsigned sequence numbers", "[formatter]") {
    RawFrame frame;
    frame.timestamp = std::chrono::system_clock::time_point{};
    DecodedPacket packet;
    packet.ethernet = EthernetInfo{};
    packet.ipv4 = IPv4Info{};
    packet.ipv4->source = {192, 0, 2, 1};
    packet.ipv4->destination = {198, 51, 100, 2};
    packet.transport = TcpInfo{49153, 443, 0xffffffffu, 0x80000000u, 20};
    CHECK(TextFormatter::format(frame, packet) ==
          "00:00:00.000000 IP 192.0.2.1.49153 > 198.51.100.2.443: TCP, flags [none], seq 4294967295, ack 2147483648");
}

TEST_CASE("Formatter prints TCP flags in bit order", "[formatter]") {
    RawFrame frame;
    frame.timestamp = std::chrono::system_clock::time_point{};
    DecodedPacket packet;
    packet.ethernet = EthernetInfo{};
    packet.ipv4 = IPv4Info{};
    packet.ipv4->source = {192, 0, 2, 1};
    packet.ipv4->destination = {198, 51, 100, 2};

    struct Case { std::uint8_t flags; std::string text; };
    for (const auto& [flags, text] : {
             Case{0x00, "none"}, Case{0x01, "F"}, Case{0x02, "S"}, Case{0x04, "R"},
             Case{0x08, "P"}, Case{0x10, "."}, Case{0x20, "U"},
             Case{0x12, "S."}, Case{0x18, "P."}, Case{0x11, "F."}, Case{0x3f, "FSRP.U"},
             // ECE and CWR are not shown.
             Case{0xc2, "S"}, Case{0xff, "FSRP.U"}}) {
        CAPTURE(flags);
        packet.transport = TcpInfo{49153, 443, 1, 2, 20, flags};
        CHECK(TextFormatter::format(frame, packet) ==
              "00:00:00.000000 IP 192.0.2.1.49153 > 198.51.100.2.443: TCP, flags [" + text +
              "], seq 1, ack 2");
    }
}

TEST_CASE("Formatter handles missing layers without assuming packet validity", "[formatter]") {
    RawFrame frame;
    frame.timestamp = std::chrono::system_clock::time_point{};
    frame.data.resize(10);
    DecodedPacket packet;
    CHECK(TextFormatter::format(frame, packet) ==
          "00:00:00.000000 [incomplete Ethernet header], captured 10 bytes");
    packet.ethernet = EthernetInfo{};
    packet.ethernet->ether_type = 0x88cc;
    CHECK(TextFormatter::format(frame, packet) ==
          "00:00:00.000000 Ethernet, ethertype 0x88cc, captured 10 bytes");
    packet.ipv4 = IPv4Info{};
    packet.ipv4->source = {192, 0, 2, 1};
    packet.ipv4->destination = {198, 51, 100, 2};
    packet.ipv4->protocol = 47;
    packet.ipv4->total_length = 28;
    CHECK(TextFormatter::format(frame, packet) ==
          "00:00:00.000000 IP 192.0.2.1 > 198.51.100.2: proto 47, length 28");
}

TEST_CASE("Formatter names ARP, IPv6 and ICMP packets", "[formatter]") {
    RawFrame frame;
    frame.timestamp = std::chrono::system_clock::time_point{};
    frame.data.resize(42);
    DecodedPacket packet;
    packet.ethernet = EthernetInfo{};
    SECTION("ARP") {
        packet.network_protocol = NetworkProtocol::ARP;
        CHECK(TextFormatter::format(frame, packet) ==
              "00:00:00.000000 ARP, captured 42 bytes");
    }
    SECTION("IPv6") {
        packet.network_protocol = NetworkProtocol::IPv6;
        CHECK(TextFormatter::format(frame, packet) ==
              "00:00:00.000000 IPv6, captured 42 bytes");
    }
    SECTION("ICMP") {
        packet.network_protocol = NetworkProtocol::IPv4;
        packet.transport_protocol = TransportProtocol::ICMP;
        packet.ipv4 = IPv4Info{};
        packet.ipv4->source = {192, 0, 2, 1};
        packet.ipv4->destination = {198, 51, 100, 2};
        packet.ipv4->protocol = 1;
        packet.ipv4->total_length = 28;
        CHECK(TextFormatter::format(frame, packet) ==
              "00:00:00.000000 IP 192.0.2.1 > 198.51.100.2: ICMP, length 28");
    }
}

TEST_CASE("Formatter prints ICMP message kinds", "[formatter]") {
    RawFrame frame;
    frame.timestamp = std::chrono::system_clock::time_point{};
    DecodedPacket packet;
    packet.ethernet = EthernetInfo{};
    packet.network_protocol = NetworkProtocol::IPv4;
    packet.transport_protocol = TransportProtocol::ICMP;
    packet.ipv4 = IPv4Info{};
    packet.ipv4->source = {192, 0, 2, 1};
    packet.ipv4->destination = {198, 51, 100, 2};
    packet.ipv4->protocol = 1;

    SECTION("echo request shows identifier and sequence") {
        packet.transport = IcmpInfo{8, 0, 7, 1};
        packet.ipv4->total_length = 84;
        CHECK(TextFormatter::format(frame, packet) ==
              "00:00:00.000000 IP 192.0.2.1 > 198.51.100.2: ICMP echo request, id 7, seq 1, length 84");
    }
    SECTION("echo reply shows identifier and sequence") {
        packet.transport = IcmpInfo{0, 0, 7, 1};
        packet.ipv4->total_length = 84;
        CHECK(TextFormatter::format(frame, packet) ==
              "00:00:00.000000 IP 192.0.2.1 > 198.51.100.2: ICMP echo reply, id 7, seq 1, length 84");
    }
    SECTION("destination unreachable shows the code") {
        packet.transport = IcmpInfo{3, 3, 0, 0};
        packet.ipv4->total_length = 56;
        CHECK(TextFormatter::format(frame, packet) ==
              "00:00:00.000000 IP 192.0.2.1 > 198.51.100.2: ICMP destination unreachable, code 3, length 56");
    }
    SECTION("time exceeded shows the code") {
        packet.transport = IcmpInfo{11, 1, 0, 0};
        packet.ipv4->total_length = 56;
        CHECK(TextFormatter::format(frame, packet) ==
              "00:00:00.000000 IP 192.0.2.1 > 198.51.100.2: ICMP time exceeded, code 1, length 56");
    }
    SECTION("types outside the table are shown as numbers") {
        packet.transport = IcmpInfo{13, 0, 0, 0};
        packet.ipv4->total_length = 40;
        CHECK(TextFormatter::format(frame, packet) ==
              "00:00:00.000000 IP 192.0.2.1 > 198.51.100.2: ICMP type 13, code 0, length 40");
    }
}

TEST_CASE("Formatter marks packets that were not fully decoded", "[formatter]") {
    const std::string line = "00:00:00.000000 IP 192.0.2.1 > 198.51.100.2: proto 6, length 40";
    RawFrame frame;
    frame.timestamp = std::chrono::system_clock::time_point{};
    DecodedPacket packet;
    packet.ethernet = EthernetInfo{};
    packet.ipv4 = IPv4Info{};
    packet.ipv4->source = {192, 0, 2, 1};
    packet.ipv4->destination = {198, 51, 100, 2};
    packet.ipv4->protocol = 6;
    packet.ipv4->total_length = 40;
    const auto format = [&](DecodeStatus status) {
        packet.status = status;
        return TextFormatter::format(frame, packet);
    };
    CHECK(format(DecodeStatus::Complete) == line);
    CHECK(format(DecodeStatus::Unsupported) == line);
    CHECK(format(DecodeStatus::Truncated) == line + " [truncated]");
    CHECK(format(DecodeStatus::Malformed) == line + " [malformed]");
    CHECK(format(DecodeStatus::LaterFragment) == line + " [later fragment]");
}

TEST_CASE("Formatter adds the mark after every kind of line", "[formatter]") {
    RawFrame frame;
    frame.timestamp = std::chrono::system_clock::time_point{};
    frame.data.resize(10);
    DecodedPacket packet;
    packet.status = DecodeStatus::Truncated;
    SECTION("incomplete Ethernet header") {
        CHECK(TextFormatter::format(frame, packet) ==
              "00:00:00.000000 [incomplete Ethernet header], captured 10 bytes [truncated]");
    }
    SECTION("incomplete IPv4 header") {
        packet.ethernet = EthernetInfo{};
        packet.ethernet->ether_type = 0x0800;
        CHECK(TextFormatter::format(frame, packet) ==
              "00:00:00.000000 Ethernet, ethertype 0x0800, captured 10 bytes [truncated]");
    }
    SECTION("TCP") {
        packet.ethernet = EthernetInfo{};
        packet.ipv4 = IPv4Info{};
        packet.ipv4->source = {192, 0, 2, 1};
        packet.ipv4->destination = {198, 51, 100, 2};
        packet.transport = TcpInfo{49153, 443, 1, 1, 20};
        CHECK(TextFormatter::format(frame, packet) ==
              "00:00:00.000000 IP 192.0.2.1.49153 > 198.51.100.2.443: TCP, flags [none], seq 1, ack 1 [truncated]");
    }
}

TEST_CASE("Formatter optionally shows Ethernet addresses after the timestamp", "[formatter]") {
    RawFrame frame;
    frame.timestamp = std::chrono::system_clock::time_point{};
    frame.data.resize(42);
    DecodedPacket packet;
    packet.ethernet = EthernetInfo{};
    packet.ethernet->source = {2, 0, 0, 0, 0, 1};
    packet.ethernet->destination = {2, 0, 0, 0, 0, 2};
    packet.ipv4 = IPv4Info{};
    packet.ipv4->source = {192, 0, 2, 1};
    packet.ipv4->destination = {198, 51, 100, 2};
    packet.transport = UdpInfo{40000, 9000, 25};

    CHECK(TextFormatter::format(frame, packet, FormatOptions{true}) ==
          "00:00:00.000000 02:00:00:00:00:01 > 02:00:00:00:00:02 "
          "IP 192.0.2.1.40000 > 198.51.100.2.9000: UDP, length 17");
    CHECK(TextFormatter::format(frame, packet) ==
          "00:00:00.000000 IP 192.0.2.1.40000 > 198.51.100.2.9000: UDP, length 17");

    SECTION("an incomplete Ethernet header never gains addresses") {
        packet.ethernet.reset();
        CHECK(TextFormatter::format(frame, packet, FormatOptions{true}) ==
              "00:00:00.000000 [incomplete Ethernet header], captured 42 bytes");
    }
}

TEST_CASE("Formatter prints VLAN IDs before the network protocol", "[formatter][vlan]") {
    RawFrame frame;
    frame.timestamp = std::chrono::system_clock::time_point{};
    frame.data.resize(46);
    DecodedPacket packet;
    packet.ethernet = EthernetInfo{};
    packet.ethernet->source = {2, 0, 0, 0, 0, 1};
    packet.ethernet->destination = {2, 0, 0, 0, 0, 2};
    packet.ethernet->vlan_ids = {5};

    SECTION("IPv4") {
        packet.ipv4 = IPv4Info{};
        packet.ipv4->source = {192, 0, 2, 1};
        packet.ipv4->destination = {198, 51, 100, 2};
        packet.transport = UdpInfo{40000, 9000, 25};
        const std::string udp = "IP 192.0.2.1.40000 > 198.51.100.2.9000: UDP, length 17";
        CHECK(TextFormatter::format(frame, packet) == "00:00:00.000000 VLAN 5 " + udp);

        packet.ethernet->vlan_ids = {100, 5};
        CHECK(TextFormatter::format(frame, packet) == "00:00:00.000000 VLAN 100 VLAN 5 " + udp);
        CHECK(TextFormatter::format(frame, packet, FormatOptions{true}) ==
              "00:00:00.000000 02:00:00:00:00:01 > 02:00:00:00:00:02 VLAN 100 VLAN 5 " + udp);
    }
    SECTION("ARP") {
        packet.network_protocol = NetworkProtocol::ARP;
        CHECK(TextFormatter::format(frame, packet) ==
              "00:00:00.000000 VLAN 5 ARP, captured 46 bytes");
    }
    SECTION("IPv6") {
        packet.network_protocol = NetworkProtocol::IPv6;
        CHECK(TextFormatter::format(frame, packet) ==
              "00:00:00.000000 VLAN 5 IPv6, captured 46 bytes");
    }
    SECTION("second tag cut by the capture") {
        packet.ethernet->ether_type = 0x8100;
        packet.status = DecodeStatus::Truncated;
        CHECK(TextFormatter::format(frame, packet) ==
              "00:00:00.000000 VLAN 5 Ethernet, ethertype 0x8100, captured 46 bytes [truncated]");
    }
}

TEST_CASE("Formatter prints known TCP options in header order", "[formatter]") {
    RawFrame frame;
    frame.timestamp = std::chrono::system_clock::time_point{};
    DecodedPacket packet;
    packet.ethernet = EthernetInfo{};
    packet.ipv4 = IPv4Info{};
    packet.ipv4->source = {192, 0, 2, 1};
    packet.ipv4->destination = {198, 51, 100, 2};
    const std::string line = "00:00:00.000000 IP 192.0.2.1.49153 > 198.51.100.2.443: TCP, flags [none], seq 1, ack 0";
    auto tcp = TcpInfo{49153, 443, 1, 0, 32};

    tcp.options = {TcpMss{1460}, TcpSackPermitted{}, TcpWindowScale{7}};
    packet.transport = tcp;
    CHECK(TextFormatter::format(frame, packet) == line + ", options [mss 1460, sackOK, wscale 7]");

    tcp.options = {TcpTimestamps{100, 200}};
    packet.transport = tcp;
    CHECK(TextFormatter::format(frame, packet) == line + ", options [ts 100 200]");

    tcp.options = {TcpWindowScale{14}, TcpTimestamps{4294967295u, 2147483648u}, TcpMss{65535}};
    packet.transport = tcp;
    CHECK(TextFormatter::format(frame, packet) ==
          line + ", options [wscale 14, ts 4294967295 2147483648, mss 65535]");

    // The mark follows the options it applies to.
    tcp.options = {TcpMss{1460}};
    packet.transport = tcp;
    packet.status = DecodeStatus::Malformed;
    CHECK(TextFormatter::format(frame, packet) == line + ", options [mss 1460] [malformed]");
    packet.status = DecodeStatus::Truncated;
    CHECK(TextFormatter::format(frame, packet) == line + ", options [mss 1460] [truncated]");

    tcp.options.clear();
    packet.transport = tcp;
    packet.status = DecodeStatus::Complete;
    CHECK(TextFormatter::format(frame, packet) == line);
}
