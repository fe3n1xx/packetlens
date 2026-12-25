#include <packetlens/decode/decoder.hpp>
#include <packetlens/output/text_formatter.hpp>

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <variant>
#include <vector>

namespace {
using namespace packetlens;

void write16(RawFrame& frame, std::size_t offset, std::uint16_t value) {
    frame.data.at(offset) = static_cast<std::uint8_t>(value >> 8);
    frame.data.at(offset + 1) = static_cast<std::uint8_t>(value);
}

RawFrame ethernet(std::uint16_t type = 0x0800) {
    RawFrame frame;
    frame.data = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0, 0};
    write16(frame, 12, type);
    return frame;
}

RawFrame ipv4(std::uint8_t protocol, std::size_t payload_size,
              std::size_t header_size = 20) {
    auto frame = ethernet();
    frame.data.resize(14 + header_size + payload_size);
    frame.data[14] = static_cast<std::uint8_t>(0x40 | (header_size / 4));
    write16(frame, 16, static_cast<std::uint16_t>(header_size + payload_size));
    frame.data[22] = 64;
    frame.data[23] = protocol;
    frame.data[26] = 192; frame.data[27] = 0; frame.data[28] = 2; frame.data[29] = 1;
    frame.data[30] = 198; frame.data[31] = 51; frame.data[32] = 100; frame.data[33] = 2;
    return frame;
}

RawFrame tcp(std::size_t ip_header_size = 20, std::size_t tcp_header_size = 20) {
    auto frame = ipv4(6, tcp_header_size, ip_header_size);
    const auto start = 14 + ip_header_size;
    write16(frame, start, 0xc001);
    write16(frame, start + 2, 443);
    // Distinct high bytes exercise unsigned, big-endian 32-bit reads.
    frame.data[start + 4] = 0x89; frame.data[start + 5] = 0xab;
    frame.data[start + 6] = 0xcd; frame.data[start + 7] = 0xef;
    frame.data[start + 8] = 0xfe; frame.data[start + 9] = 0xdc;
    frame.data[start + 10] = 0xba; frame.data[start + 11] = 0x98;
    frame.data[start + 12] = static_cast<std::uint8_t>((tcp_header_size / 4) << 4);
    return frame;
}

RawFrame udp(std::size_t payload_size = 4) {
    auto frame = ipv4(17, 8 + payload_size);
    write16(frame, 34, 5353);
    write16(frame, 36, 0xabcd);
    write16(frame, 38, static_cast<std::uint16_t>(8 + payload_size));
    return frame;
}

RawFrame icmp(std::uint8_t type = 8, std::uint8_t code = 0,
             std::uint16_t identifier = 7, std::uint16_t sequence = 1) {
    auto frame = ipv4(1, 8);
    const auto start = 14 + 20;
    frame.data[start] = type;
    frame.data[start + 1] = code;
    write16(frame, start + 4, identifier);
    write16(frame, start + 6, sequence);
    return frame;
}

// Puts a tag after the MAC addresses, in front of the tags that are already there.
RawFrame with_tag(RawFrame frame, std::uint16_t value, std::uint16_t type = 0x8100) {
    frame.data.insert(frame.data.begin() + 12, 4, 0);
    write16(frame, 12, type);
    write16(frame, 14, value);
    return frame;
}

DecodedPacket decode(const RawFrame& frame) { return Decoder{}.decode(frame); }

bool has_tcp(const DecodedPacket& packet) {
    return std::holds_alternative<TcpInfo>(packet.transport);
}

bool has_udp(const DecodedPacket& packet) {
    return std::holds_alternative<UdpInfo>(packet.transport);
}

bool has_icmp(const DecodedPacket& packet) {
    return std::holds_alternative<IcmpInfo>(packet.transport);
}

bool has_no_transport(const DecodedPacket& packet) {
    return std::holds_alternative<std::monostate>(packet.transport);
}
}

TEST_CASE("Decoder rejects every truncated Ethernet header", "[decoder][ethernet]") {
    for (std::size_t length = 0; length < 14; ++length) {
        CAPTURE(length);
        auto frame = ethernet();
        frame.data.resize(length);
        const auto packet = decode(frame);
        CHECK_FALSE(packet.ethernet);
        CHECK_FALSE(packet.ipv4);
        CHECK(has_no_transport(packet));
        CHECK(packet.network_protocol == NetworkProtocol::Unknown);
        CHECK(packet.transport_protocol == TransportProtocol::None);
    }
}

TEST_CASE("Decoder reads Ethernet addresses and classifies EtherTypes", "[decoder][ethernet]") {
    for (const auto type : {0x0800, 0x86dd, 0x0806, 0x88b5}) {
        CAPTURE(type);
        const auto packet = decode(ethernet(static_cast<std::uint16_t>(type)));
        REQUIRE(packet.ethernet);
        CHECK(packet.ethernet->destination == (std::array<std::uint8_t, 6>{0, 1, 2, 3, 4, 5}));
        CHECK(packet.ethernet->source == (std::array<std::uint8_t, 6>{6, 7, 8, 9, 10, 11}));
        CHECK(packet.ethernet->ether_type == type);
        CHECK(packet.ethernet->vlan_ids.empty());
        const auto expected = type == 0x0800 ? NetworkProtocol::IPv4 :
                              type == 0x86dd ? NetworkProtocol::IPv6 :
                              type == 0x0806 ? NetworkProtocol::ARP : NetworkProtocol::Unknown;
        CHECK(packet.network_protocol == expected);
        CHECK_FALSE(packet.ipv4);
        CHECK(has_no_transport(packet));
    }
}

TEST_CASE("Decoder reads one VLAN tag", "[decoder][vlan]") {
    for (const auto type : {0x8100, 0x88a8}) {
        // The upper 4 bits do not belong to the ID.
        for (const auto value : {0x0005, 0xf005}) {
            CAPTURE(type, value);
            const auto packet = decode(with_tag(tcp(), static_cast<std::uint16_t>(value),
                                                static_cast<std::uint16_t>(type)));
            REQUIRE(packet.ethernet);
            CHECK(packet.ethernet->destination == (std::array<std::uint8_t, 6>{0, 1, 2, 3, 4, 5}));
            CHECK(packet.ethernet->source == (std::array<std::uint8_t, 6>{6, 7, 8, 9, 10, 11}));
            CHECK(packet.ethernet->vlan_ids == std::vector<std::uint16_t>{5});
            CHECK(packet.ethernet->ether_type == 0x0800);
            REQUIRE(packet.ipv4);
            CHECK(packet.ipv4->source == (std::array<std::uint8_t, 4>{192, 0, 2, 1}));
            REQUIRE(has_tcp(packet));
            CHECK(std::get<TcpInfo>(packet.transport).source_port == 49153);
            CHECK(packet.status == DecodeStatus::Complete);
        }
    }
}

TEST_CASE("Decoder reads two VLAN tags, the outer one first", "[decoder][vlan]") {
    const auto packet = decode(with_tag(with_tag(udp(), 5), 100, 0x88a8));
    REQUIRE(packet.ethernet);
    CHECK(packet.ethernet->vlan_ids == (std::vector<std::uint16_t>{100, 5}));
    CHECK(packet.ethernet->ether_type == 0x0800);
    REQUIRE(has_udp(packet));
    CHECK(std::get<UdpInfo>(packet.transport).source_port == 5353);
    CHECK(packet.status == DecodeStatus::Complete);
}

TEST_CASE("Decoder stops at a third VLAN tag", "[decoder][vlan]") {
    const auto packet = decode(with_tag(with_tag(with_tag(udp(), 5), 100), 200));
    REQUIRE(packet.ethernet);
    CHECK(packet.ethernet->vlan_ids == (std::vector<std::uint16_t>{200, 100}));
    CHECK(packet.ethernet->ether_type == 0x8100);
    CHECK(packet.network_protocol == NetworkProtocol::Unknown);
    CHECK_FALSE(packet.ipv4);
    CHECK(packet.status == DecodeStatus::Unsupported);
}

TEST_CASE("Decoder classifies the EtherType after a VLAN tag", "[decoder][vlan]") {
    for (const auto type : {0x86dd, 0x0806, 0x88b5}) {
        CAPTURE(type);
        const auto packet = decode(with_tag(ethernet(static_cast<std::uint16_t>(type)), 5));
        REQUIRE(packet.ethernet);
        CHECK(packet.ethernet->vlan_ids == std::vector<std::uint16_t>{5});
        CHECK(packet.ethernet->ether_type == type);
        CHECK(packet.network_protocol == (type == 0x86dd ? NetworkProtocol::IPv6 :
                                          type == 0x0806 ? NetworkProtocol::ARP :
                                                           NetworkProtocol::Unknown));
        CHECK(packet.status == DecodeStatus::Unsupported);
    }
}

TEST_CASE("Decoder keeps the complete VLAN tags at every cut position", "[decoder][vlan][truncated]") {
    const auto complete = with_tag(with_tag(udp(), 5), 100, 0x88a8);
    // The two tags end at byte 22.
    for (std::size_t length = 14; length < 22; ++length) {
        for (const bool shortened : {true, false}) {
            CAPTURE(length, shortened);
            auto frame = complete;
            frame.data.resize(length);
            frame.original_length = shortened ? complete.data.size() : length;
            const auto packet = decode(frame);
            REQUIRE(packet.ethernet);
            CHECK(packet.ethernet->source == (std::array<std::uint8_t, 6>{6, 7, 8, 9, 10, 11}));
            CHECK(packet.ethernet->vlan_ids == (length < 18 ? std::vector<std::uint16_t>{}
                                                            : std::vector<std::uint16_t>{100}));
            CHECK(packet.ethernet->ether_type == (length < 18 ? 0x88a8 : 0x8100));
            CHECK(packet.network_protocol == NetworkProtocol::Unknown);
            CHECK_FALSE(packet.ipv4);
            CHECK(packet.status == (shortened ? DecodeStatus::Truncated : DecodeStatus::Malformed));
        }
    }
}

TEST_CASE("VLAN tags do not count as bytes of the IPv4 packet", "[decoder][vlan][status]") {
    auto frame = with_tag(with_tag(udp(), 5), 100);
    // One byte more than the packet had on the network, so it is not a shortened capture.
    write16(frame, 24, 33);
    const auto packet = decode(frame);
    CHECK_FALSE(packet.ipv4);
    CHECK(packet.status == DecodeStatus::Malformed);
}

TEST_CASE("Decoder reads IPv4 and TCP fields in network byte order", "[decoder][ipv4][tcp]") {
    const auto packet = decode(tcp());
    REQUIRE(packet.ipv4);
    CHECK(packet.ipv4->source == (std::array<std::uint8_t, 4>{192, 0, 2, 1}));
    CHECK(packet.ipv4->destination == (std::array<std::uint8_t, 4>{198, 51, 100, 2}));
    CHECK(packet.ipv4->ttl == 64);
    CHECK(packet.ipv4->protocol == 6);
    CHECK(packet.ipv4->header_length == 20);
    CHECK(packet.ipv4->total_length == 40);
    REQUIRE(has_tcp(packet));
    CHECK(packet.transport_protocol == TransportProtocol::TCP);
    CHECK(std::get<TcpInfo>(packet.transport).source_port == 49153);
    CHECK(std::get<TcpInfo>(packet.transport).destination_port == 443);
    CHECK(std::get<TcpInfo>(packet.transport).sequence_number == 0x89abcdefu);
    CHECK(std::get<TcpInfo>(packet.transport).acknowledgment_number == 0xfedcba98u);
    CHECK(std::get<TcpInfo>(packet.transport).header_length == 20);
    CHECK_FALSE(has_udp(packet));
}

TEST_CASE("Decoder reads every value of the TCP flags", "[decoder][tcp]") {
    // With options, the flags are still byte 13 of the TCP header.
    for (const auto ip_length : {20u, 24u}) {
        for (const auto tcp_length : {20u, 24u}) {
            for (unsigned flags = 0; flags <= 0xff; ++flags) {
                CAPTURE(ip_length, tcp_length, flags);
                auto frame = tcp(ip_length, tcp_length);
                frame.data[14 + ip_length + 13] = static_cast<std::uint8_t>(flags);
                const auto packet = decode(frame);
                REQUIRE(has_tcp(packet));
                CHECK(std::get<TcpInfo>(packet.transport).flags == flags);
                CHECK(std::get<TcpInfo>(packet.transport).header_length == tcp_length);
            }
        }
    }
}

TEST_CASE("Decoder respects IPv4 and TCP options", "[decoder][ipv4][tcp]") {
    for (const auto ip_length : {20u, 24u, 60u}) {
        for (const auto tcp_length : {20u, 24u, 60u}) {
            CAPTURE(ip_length, tcp_length);
            const auto packet = decode(tcp(ip_length, tcp_length));
            REQUIRE(packet.ipv4);
            CHECK(packet.ipv4->header_length == ip_length);
            REQUIRE(has_tcp(packet));
            CHECK(std::get<TcpInfo>(packet.transport).header_length == tcp_length);
            CHECK(std::get<TcpInfo>(packet.transport).source_port == 49153);
            CHECK(std::get<TcpInfo>(packet.transport).sequence_number == 0x89abcdefu);
        }
    }
}

TEST_CASE("Decoder rejects truncated IPv4 headers", "[decoder][ipv4]") {
    for (std::size_t length = 0; length < 20; ++length) {
        CAPTURE(length);
        auto frame = tcp();
        frame.data.resize(14 + length);
        const auto packet = decode(frame);
        CHECK(packet.ethernet);
        CHECK_FALSE(packet.ipv4);
        CHECK_FALSE(has_tcp(packet));
    }
}

TEST_CASE("Decoder rejects malformed IPv4 lengths and versions", "[decoder][ipv4]") {
    auto frame = tcp();
    SECTION("wrong version") { frame.data[14] = 0x65; }
    SECTION("IHL below five") { frame.data[14] = 0x44; }
    SECTION("IHL beyond captured bytes") { frame.data[14] = 0x4f; }
    SECTION("total length below header length") { write16(frame, 16, 19); }
    SECTION("total length exceeds captured bytes") { write16(frame, 16, 41); }
    const auto packet = decode(frame);
    CHECK(packet.ethernet);
    CHECK_FALSE(packet.ipv4);
    CHECK(has_no_transport(packet));
}

TEST_CASE("Decoder rejects truncated TCP headers", "[decoder][tcp]") {
    for (std::size_t length = 0; length < 20; ++length) {
        CAPTURE(length);
        const auto packet = decode(ipv4(6, length));
        REQUIRE(packet.ipv4);
        CHECK_FALSE(has_tcp(packet));
        CHECK(packet.transport_protocol == TransportProtocol::None);
    }
}

TEST_CASE("Decoder rejects invalid TCP data offsets", "[decoder][tcp]") {
    for (const auto offset : {0x00, 0x40, 0x60, 0xf0}) {
        CAPTURE(offset);
        auto frame = tcp();
        frame.data[46] = static_cast<std::uint8_t>(offset);
        const auto packet = decode(frame);
        REQUIRE(packet.ipv4);
        CHECK_FALSE(has_tcp(packet));
    }
}

TEST_CASE("Decoder reads UDP headers with and without payload", "[decoder][udp]") {
    for (const auto payload_length : {0u, 4u, 64u}) {
        CAPTURE(payload_length);
        const auto packet = decode(udp(payload_length));
        REQUIRE(has_udp(packet));
        CHECK(packet.transport_protocol == TransportProtocol::UDP);
        CHECK(std::get<UdpInfo>(packet.transport).source_port == 5353);
        CHECK(std::get<UdpInfo>(packet.transport).destination_port == 43981);
        CHECK(std::get<UdpInfo>(packet.transport).length == 8 + payload_length);
        CHECK_FALSE(has_tcp(packet));
    }
}

TEST_CASE("Decoder rejects truncated UDP headers", "[decoder][udp]") {
    for (std::size_t length = 0; length < 8; ++length) {
        CAPTURE(length);
        const auto packet = decode(ipv4(17, length));
        REQUIRE(packet.ipv4);
        CHECK_FALSE(has_udp(packet));
        CHECK(packet.transport_protocol == TransportProtocol::None);
    }
}

TEST_CASE("Decoder rejects invalid UDP lengths", "[decoder][udp]") {
    for (const auto length : {0, 7, 13, 65535}) {
        CAPTURE(length);
        auto frame = udp();
        write16(frame, 38, static_cast<std::uint16_t>(length));
        CHECK_FALSE(has_udp(decode(frame)));
    }
}

TEST_CASE("Ethernet padding cannot supply missing transport bytes", "[decoder][ipv4]") {
    SECTION("TCP header outside IPv4 total length") {
        auto frame = tcp();
        write16(frame, 16, 20);
        CHECK_FALSE(has_tcp(decode(frame)));
    }
    SECTION("UDP payload outside IPv4 total length") {
        auto frame = udp();
        write16(frame, 16, 28);
        CHECK_FALSE(has_udp(decode(frame)));
    }
    SECTION("padding after a complete datagram is ignored") {
        auto frame = udp();
        frame.data.resize(100, 0xff);
        const auto packet = decode(frame);
        REQUIRE(has_udp(packet));
        CHECK(std::get<UdpInfo>(packet.transport).length == 12);
    }
}

TEST_CASE("Decoder does not interpret non-initial fragments as transport headers", "[decoder][ipv4]") {
    for (const auto protocol : {6, 17}) {
        for (const auto flags_offset : {0x0001, 0x2001, 0x1fff}) {
            CAPTURE(protocol, flags_offset);
            auto frame = protocol == 6 ? tcp() : udp();
            write16(frame, 20, static_cast<std::uint16_t>(flags_offset));
            const auto packet = decode(frame);
            REQUIRE(packet.ipv4);
            CHECK(has_no_transport(packet));
            CHECK(packet.transport_protocol == TransportProtocol::None);
        }
    }
}

TEST_CASE("Decoder reads transport headers from initial IPv4 fragments", "[decoder][ipv4]") {
    SECTION("TCP first fragment containing a complete header") {
        auto frame = tcp();
        frame.data.resize(14 + 20 + 24);
        write16(frame, 16, 44);
        write16(frame, 20, 0x2000);
        REQUIRE(has_tcp(decode(frame)));
    }
    SECTION("UDP length describes the whole datagram rather than this fragment") {
        auto frame = udp(8); // 16 fragment payload bytes, a multiple of eight.
        write16(frame, 20, 0x2000);
        write16(frame, 38, 32);
        const auto packet = decode(frame);
        REQUIRE(has_udp(packet));
        CHECK(std::get<UdpInfo>(packet.transport).length == 32);
        CHECK(packet.transport_protocol == TransportProtocol::UDP);
    }
    SECTION("MF does not make an undersized UDP length valid") {
        auto frame = udp(8);
        write16(frame, 20, 0x2000);
        write16(frame, 38, 7);
        CHECK_FALSE(has_udp(decode(frame)));
    }
    SECTION("DF flag does not prevent ordinary decoding") {
        auto frame = udp();
        write16(frame, 20, 0x4000);
        REQUIRE(has_udp(decode(frame)));
    }
}

TEST_CASE("Decoder classifies ICMP and unknown IPv4 protocols", "[decoder][ipv4]") {
    CHECK(decode(ipv4(1, 8)).transport_protocol == TransportProtocol::ICMP);
    CHECK(has_icmp(decode(ipv4(1, 8))));
    CHECK(decode(ipv4(253, 8)).transport_protocol == TransportProtocol::Unknown);
}

TEST_CASE("Decoder reads ICMP type, code and echo fields", "[decoder][icmp]") {
    const auto echo_request = decode(icmp(8, 0, 0x1234, 0xabcd));
    REQUIRE(has_icmp(echo_request));
    CHECK(echo_request.transport_protocol == TransportProtocol::ICMP);
    CHECK(echo_request.status == DecodeStatus::Complete);
    const auto& request = std::get<IcmpInfo>(echo_request.transport);
    CHECK(request.type == 8);
    CHECK(request.code == 0);
    CHECK(request.identifier == 0x1234);
    CHECK(request.sequence == 0xabcd);

    const auto echo_reply = decode(icmp(0, 0, 7, 1));
    REQUIRE(has_icmp(echo_reply));
    CHECK(std::get<IcmpInfo>(echo_reply.transport).type == 0);
    CHECK(std::get<IcmpInfo>(echo_reply.transport).identifier == 7);
    CHECK(std::get<IcmpInfo>(echo_reply.transport).sequence == 1);

    // The identifier/sequence bytes mean something else in other messages,
    // so only echo types carry them into the result.
    const auto unreachable = decode(icmp(3, 3, 0x1234, 0xabcd));
    REQUIRE(has_icmp(unreachable));
    const auto& error = std::get<IcmpInfo>(unreachable.transport);
    CHECK(error.type == 3);
    CHECK(error.code == 3);
    CHECK(error.identifier == 0);
    CHECK(error.sequence == 0);

    const auto unknown = decode(icmp(13, 0));
    REQUIRE(has_icmp(unknown));
    CHECK(std::get<IcmpInfo>(unknown.transport).type == 13);

    SECTION("ICMP header shorter than eight bytes is malformed") {
        const auto packet = decode(ipv4(1, 4));
        CHECK(packet.transport_protocol == TransportProtocol::ICMP);
        CHECK(packet.status == DecodeStatus::Malformed);
        CHECK(has_no_transport(packet));
    }
}

TEST_CASE("Decoder has no state between calls and does not mutate input", "[decoder]") {
    Decoder decoder;
    const auto frame = tcp();
    const auto original = frame.data;
    REQUIRE(has_tcp(decoder.decode(frame)));
    CHECK(frame.data == original);
    const auto packet = decoder.decode(RawFrame{});
    CHECK_FALSE(packet.ethernet);
    CHECK_FALSE(packet.ipv4);
    CHECK(has_no_transport(packet));
}

namespace {
DecodeStatus status(RawFrame frame, std::size_t original_length = 0) {
    frame.original_length = original_length;
    return decode(frame).status;
}
}

TEST_CASE("Decoder reports complete packets", "[decoder][status]") {
    CHECK(status(tcp()) == DecodeStatus::Complete);
    CHECK(status(udp()) == DecodeStatus::Complete);
    CHECK(status(tcp(), 54) == DecodeStatus::Complete);
}

TEST_CASE("Decoder reports protocols it does not decode", "[decoder][status]") {
    for (const auto type : {0x86dd, 0x0806, 0x88b5}) {
        CAPTURE(type);
        CHECK(status(ethernet(static_cast<std::uint16_t>(type))) == DecodeStatus::Unsupported);
    }
    CHECK(status(ipv4(253, 8)) == DecodeStatus::Unsupported);
}

TEST_CASE("Decoder reports later fragments", "[decoder][status]") {
    auto frame = udp();
    write16(frame, 20, 0x0001);
    CHECK(status(frame) == DecodeStatus::LaterFragment);
}

TEST_CASE("Decoder tells shortened packets from broken ones", "[decoder][status]") {
    // The same missing bytes mean a shortened capture only if the packet had them.
    auto frame = tcp();
    SECTION("Ethernet header") {
        frame.data.resize(10);
        CHECK(status(frame, 54) == DecodeStatus::Truncated);
        CHECK(status(frame, 14) == DecodeStatus::Truncated);
        CHECK(status(frame, 13) == DecodeStatus::Malformed);
        CHECK(status(frame) == DecodeStatus::Malformed);
    }
    SECTION("IPv4 header") {
        frame.data.resize(14 + 10);
        CHECK(status(frame, 54) == DecodeStatus::Truncated);
        CHECK(status(frame, 34) == DecodeStatus::Truncated);
        CHECK(status(frame, 33) == DecodeStatus::Malformed);
        CHECK(status(frame) == DecodeStatus::Malformed);
    }
    SECTION("IPv4 options") {
        frame.data[14] = 0x4f; // 60-byte header in a 54-byte frame.
        write16(frame, 16, 60);
        CHECK(status(frame, 74) == DecodeStatus::Truncated);
        CHECK(status(frame, 73) == DecodeStatus::Malformed);
        CHECK(status(frame) == DecodeStatus::Malformed);
    }
    SECTION("IPv4 payload") {
        frame.data.resize(14 + 30);
        CHECK(status(frame, 54) == DecodeStatus::Truncated);
        CHECK(status(frame, 53) == DecodeStatus::Malformed);
        CHECK(status(frame) == DecodeStatus::Malformed);
    }
}

TEST_CASE("Decoder reports impossible header fields", "[decoder][status]") {
    auto frame = tcp();
    SECTION("wrong IP version") { frame.data[14] = 0x65; }
    SECTION("IHL below five") { frame.data[14] = 0x44; }
    SECTION("total length below header length") { write16(frame, 16, 19); }
    SECTION("IPv4 options beyond total length") { frame.data[14] = 0x4f; }
    SECTION("TCP header outside IPv4 total length") { write16(frame, 16, 30); }
    SECTION("TCP data offset below five") { frame.data[46] = 0x40; }
    SECTION("TCP data offset beyond the packet") { frame.data[46] = 0x60; }
    SECTION("UDP header outside IPv4 total length") { frame = ipv4(17, 4); }
    SECTION("UDP length below eight") { frame = udp(); write16(frame, 38, 7); }
    SECTION("UDP length beyond the packet") { frame = udp(); write16(frame, 38, 13); }
    // A longer original packet must not turn these into shortened captures.
    CHECK(status(frame) == DecodeStatus::Malformed);
    CHECK(status(frame, 1514) == DecodeStatus::Malformed);
}

namespace {
// Keeps the first bytes of a frame, like a capture with a small snapshot length.
RawFrame shorten(const RawFrame& frame, std::size_t length) {
    RawFrame result;
    // A new vector lets AddressSanitizer catch reads past the captured bytes.
    result.data = {frame.data.begin(), frame.data.begin() + static_cast<std::ptrdiff_t>(length)};
    result.original_length = frame.data.size();
    return result;
}
}

TEST_CASE("Decoder reads captured headers at every cut position", "[decoder][truncated]") {
    struct Packet { RawFrame frame; bool is_tcp; std::size_t ports_end; };
    auto tcp_frame = tcp(24, 24);
    tcp_frame.data.resize(tcp_frame.data.size() + 10);
    write16(tcp_frame, 16, 58);
    // The fixed TCP and UDP headers end at 14 + 24 + 20 and 14 + 20 + 8 bytes.
    for (const auto& [frame, is_tcp, ports_end] : {Packet{tcp_frame, true, 58}, Packet{udp(10), false, 42}}) {
        for (std::size_t length = 0; length < frame.data.size(); ++length) {
            CAPTURE(is_tcp, length);
            const auto packet = decode(shorten(frame, length));
            CHECK(packet.status == DecodeStatus::Truncated);
            CHECK(packet.ethernet.has_value() == (length >= 14));
            CHECK(packet.ipv4.has_value() == (length >= 34));
            CHECK(has_tcp(packet) == (is_tcp && length >= ports_end));
            CHECK(has_udp(packet) == (!is_tcp && length >= ports_end));
        }
        CHECK(decode(shorten(frame, frame.data.size())).status == DecodeStatus::Complete);
    }
}

TEST_CASE("Decoder reads ICMP only once its whole header is captured", "[decoder][icmp][truncated]") {
    const auto frame = icmp(8, 0, 7, 1);
    for (std::size_t length = 0; length < frame.data.size(); ++length) {
        CAPTURE(length);
        const auto packet = decode(shorten(frame, length));
        CHECK(packet.status == DecodeStatus::Truncated);
        CHECK(packet.ethernet.has_value() == (length >= 14));
        CHECK(packet.ipv4.has_value() == (length >= 34));
        CHECK((packet.transport_protocol == TransportProtocol::ICMP) == (length >= 34));
        CHECK(has_icmp(packet) == (length >= 42));
    }
    const auto complete = decode(shorten(frame, frame.data.size()));
    CHECK(complete.status == DecodeStatus::Complete);
    REQUIRE(has_icmp(complete));
    CHECK(std::get<IcmpInfo>(complete.transport).identifier == 7);
    CHECK(std::get<IcmpInfo>(complete.transport).sequence == 1);
}

TEST_CASE("Decoder reads correct values from a shortened packet", "[decoder][truncated]") {
    const auto tcp_packet = decode(shorten(tcp(20, 24), 54)); // TCP options are missing.
    REQUIRE(tcp_packet.ipv4);
    CHECK(tcp_packet.ipv4->source == (std::array<std::uint8_t, 4>{192, 0, 2, 1}));
    CHECK(tcp_packet.ipv4->total_length == 44);
    REQUIRE(has_tcp(tcp_packet));
    CHECK(std::get<TcpInfo>(tcp_packet.transport).destination_port == 443);
    CHECK(std::get<TcpInfo>(tcp_packet.transport).header_length == 24);

    const auto udp_packet = decode(shorten(udp(100), 42));
    REQUIRE(has_udp(udp_packet));
    CHECK(std::get<UdpInfo>(udp_packet.transport).source_port == 5353);
    CHECK(std::get<UdpInfo>(udp_packet.transport).length == 108);
}

TEST_CASE("Decoder still finds broken fields in a shortened packet", "[decoder][truncated]") {
    SECTION("total length beyond the original packet") {
        auto frame = shorten(tcp(20, 24), 54);
        write16(frame, 16, 45);
        const auto packet = decode(frame);
        CHECK(packet.status == DecodeStatus::Malformed);
        CHECK_FALSE(packet.ipv4);
    }
    SECTION("TCP data offset beyond the original packet") {
        auto frame = shorten(tcp(20, 24), 54);
        frame.data[46] = 0x70;
        const auto packet = decode(frame);
        CHECK(packet.status == DecodeStatus::Malformed);
        CHECK(has_no_transport(packet));
    }
    SECTION("UDP length beyond the original packet") {
        auto frame = shorten(udp(100), 42);
        write16(frame, 38, 109);
        const auto packet = decode(frame);
        CHECK(packet.status == DecodeStatus::Malformed);
        CHECK(has_no_transport(packet));
    }
}

TEST_CASE("Decoder reports other reasons before a shortened payload", "[decoder][truncated]") {
    auto fragment = shorten(udp(100), 42);
    write16(fragment, 20, 0x0001);
    CHECK(decode(fragment).status == DecodeStatus::LaterFragment);

    const auto icmp = decode(shorten(ipv4(1, 100), 42));
    CHECK(icmp.status == DecodeStatus::Truncated);
    CHECK(icmp.transport_protocol == TransportProtocol::ICMP);
    REQUIRE(has_icmp(icmp));
    CHECK(std::get<IcmpInfo>(icmp.transport).type == 0);
}

namespace {
// A TCP packet with these option bytes, padded with zeros (end of list) to a multiple of four,
// followed by the payload.
RawFrame tcp_with_options(const std::vector<std::uint8_t>& options,
                          const std::vector<std::uint8_t>& payload = {}) {
    const auto header_size = 20 + (options.size() + 3) / 4 * 4;
    auto frame = tcp(20, header_size);
    std::copy(options.begin(), options.end(), frame.data.begin() + 54);
    frame.data.insert(frame.data.end(), payload.begin(), payload.end());
    write16(frame, 16, static_cast<std::uint16_t>(20 + header_size + payload.size()));
    return frame;
}

// Payloads that would read as options, valid or broken, if the walk passed the end of the header.
const std::vector<std::vector<std::uint8_t>> kPayloads = {
    {}, {2, 4, 0x05, 0xb4}, {0xfe, 0}, {0xfe, 0xff, 1, 1}, {1, 3, 3, 7}};

const TcpInfo& tcp_info(const DecodedPacket& packet) { return std::get<TcpInfo>(packet.transport); }

// The options of a Linux connection start: mss, sackOK, timestamps, padding, wscale.
const std::vector<std::uint8_t> kSynOptions = {
    2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 100, 0, 0, 0, 200, 1, 3, 3, 7};
const std::vector<TcpOption> kSynDecoded = {
    TcpMss{1460}, TcpSackPermitted{}, TcpTimestamps{100, 200}, TcpWindowScale{7}};
// Where each option of kSynOptions ends, counted from the start of the options.
const std::vector<std::size_t> kSynOptionEnds = {4, 6, 16, 20};
}

TEST_CASE("Decoder reads the TCP options of a connection start", "[decoder][tcp][options]") {
    // A SYN with a 32-byte header: mss, sackOK, padding, wscale and the end of the list.
    auto frame = tcp_with_options({2, 4, 0x05, 0xb4, 4, 2, 1, 3, 3, 7, 0, 0});
    write16(frame, 38, 0); write16(frame, 40, 1);
    write16(frame, 42, 0); write16(frame, 44, 0);
    frame.data[47] = 0x02; // SYN
    const auto packet = decode(frame);
    CHECK(packet.status == DecodeStatus::Complete);
    REQUIRE(has_tcp(packet));
    CHECK(tcp_info(packet).header_length == 32);
    CHECK(tcp_info(packet).options ==
          (std::vector<TcpOption>{TcpMss{1460}, TcpSackPermitted{}, TcpWindowScale{7}}));
    CHECK(TextFormatter::format(frame, packet) ==
          "00:00:00.000000 IP 192.0.2.1.49153 > 198.51.100.2.443: TCP, flags [S], seq 1, ack 0, "
          "options [mss 1460, sackOK, wscale 7]");

    for (const auto& payload : kPayloads) {
        CAPTURE(payload);
        const auto linux_syn = decode(tcp_with_options(kSynOptions, payload));
        CHECK(linux_syn.status == DecodeStatus::Complete);
        REQUIRE(has_tcp(linux_syn));
        CHECK(tcp_info(linux_syn).header_length == 40);
        CHECK(tcp_info(linux_syn).options == kSynDecoded);
    }
}

TEST_CASE("Decoder reads each known TCP option", "[decoder][tcp][options]") {
    struct Case { std::vector<std::uint8_t> bytes; TcpOption option; };
    // Distinct bytes catch a wrong byte order.
    for (const auto& [bytes, option] : {
             Case{{2, 4, 0x05, 0xb4}, TcpMss{1460}},
             Case{{2, 4, 0xff, 0x01}, TcpMss{0xff01}},
             Case{{3, 3, 7}, TcpWindowScale{7}},
             Case{{3, 3, 14}, TcpWindowScale{14}},
             Case{{3, 3, 0xff}, TcpWindowScale{255}},
             Case{{4, 2}, TcpSackPermitted{}},
             Case{{8, 10, 0, 0, 0, 100, 0, 0, 0, 200}, TcpTimestamps{100, 200}},
             Case{{8, 10, 0x81, 0x02, 0x03, 0x04, 0xf5, 0x06, 0x07, 0x08},
                  TcpTimestamps{0x81020304u, 0xf5060708u}}}) {
        for (const auto& payload : kPayloads) {
            CAPTURE(bytes, payload);
            const auto packet = decode(tcp_with_options(bytes, payload));
            CHECK(packet.status == DecodeStatus::Complete);
            REQUIRE(has_tcp(packet));
            CHECK(tcp_info(packet).options == std::vector<TcpOption>{option});
            CHECK(tcp_info(packet).source_port == 49153);
            CHECK(tcp_info(packet).sequence_number == 0x89abcdefu);
        }
    }
}

TEST_CASE("Decoder skips padding, the end of the list and unknown TCP options", "[decoder][tcp][options]") {
    struct Case { std::vector<std::uint8_t> bytes; std::vector<TcpOption> options; };
    for (const auto& [bytes, options] : {
             Case{{1, 1, 1, 1}, {}},
             Case{{0, 0, 0, 0}, {}},
             // Nothing after the end of the list is read, not even a broken option.
             Case{{0, 2, 4, 0x05, 0xb4, 0, 0, 0}, {}},
             Case{{0, 0xfe, 0, 0}, {}},
             Case{{1, 2, 4, 0x05, 0xb4, 1, 1, 1}, {TcpMss{1460}}},
             // Unknown kinds are skipped by their own length, whatever it is.
             Case{{0xfe, 2, 3, 3, 7, 0}, {TcpWindowScale{7}}},
             Case{{0xfe, 3, 0xff, 3, 3, 7}, {TcpWindowScale{7}}},
             Case{{30, 6, 2, 4, 0x05, 0xb4, 2, 4, 0x05, 0xb4}, {TcpMss{1460}}},
             Case{{5, 10, 1, 2, 3, 4, 5, 6, 7, 8, 4, 2}, {TcpSackPermitted{}}},
             Case{{0xfe, 4, 0xaa, 0xaa}, {}},
             Case{{0xfe, 40, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                   0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                   0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa}, {}}}) {
        for (const auto& payload : kPayloads) {
            CAPTURE(bytes, payload);
            const auto frame = tcp_with_options(bytes, payload);
            const auto packet = decode(frame);
            CHECK(packet.status == DecodeStatus::Complete);
            REQUIRE(has_tcp(packet));
            CHECK(tcp_info(packet).options == options);
            if (options.empty()) {
                // Without known options the line is the same as without any options.
                CHECK(TextFormatter::format(frame, packet) ==
                      "00:00:00.000000 IP 192.0.2.1.49153 > 198.51.100.2.443: "
                      "TCP, flags [none], seq 2309737967, ack 4275878552");
            }
        }
    }
}

TEST_CASE("Decoder reports broken TCP options and keeps the header", "[decoder][tcp][options]") {
    // Each broken option follows a valid mss, which is kept.
    for (const auto& broken : std::vector<std::vector<std::uint8_t>>{
             {0xfe, 0, 0, 0},           // length 0
             {0xfe, 1, 0, 0},           // length 1
             {2, 0, 0, 0},              // length 0 of a known kind
             {4, 1, 0, 0},              // length 1 of a known kind
             {0xfe, 5, 0, 0},           // past the end of the header
             {0xfe, 0xff, 0, 0},
             {8, 10, 0, 0},             // timestamps past the end of the header
             {1, 1, 1, 2},              // no room for the length
             {1, 1, 1, 0xfe},
             {2, 3, 0x05, 0},           // known kinds with a wrong length
             {2, 5, 0x05, 0xb4, 0, 0, 0, 0},
             {3, 2, 0, 0},
             {3, 4, 7, 0},
             {4, 3, 0, 0},
             {8, 8, 0, 0, 0, 100, 0, 0},
             {8, 11, 0, 0, 0, 100, 0, 0, 0, 200, 0, 0}}) {
        CAPTURE(broken);
        auto bytes = std::vector<std::uint8_t>{2, 4, 0x05, 0xb4};
        bytes.insert(bytes.end(), broken.begin(), broken.end());
        for (const auto original_length : {std::size_t{0}, std::size_t{1514}}) {
            CAPTURE(original_length);
            auto frame = tcp_with_options(bytes);
            frame.original_length = original_length;
            const auto packet = decode(frame);
            CHECK(packet.status == DecodeStatus::Malformed);
            REQUIRE(has_tcp(packet));
            CHECK(packet.transport_protocol == TransportProtocol::TCP);
            CHECK(tcp_info(packet).source_port == 49153);
            CHECK(tcp_info(packet).destination_port == 443);
            CHECK(tcp_info(packet).sequence_number == 0x89abcdefu);
            CHECK(tcp_info(packet).acknowledgment_number == 0xfedcba98u);
            CHECK(tcp_info(packet).options == std::vector<TcpOption>{TcpMss{1460}});
        }
    }
}

TEST_CASE("Decoder keeps TCP options cut by the capture at every position", "[decoder][tcp][options][truncated]") {
    const auto frame = tcp_with_options(kSynOptions);
    // The options start after 14 + 20 + 20 bytes.
    for (std::size_t length = 54; length < frame.data.size(); ++length) {
        CAPTURE(length);
        const auto packet = decode(shorten(frame, length));
        CHECK(packet.status == DecodeStatus::Truncated);
        REQUIRE(has_tcp(packet));
        CHECK(tcp_info(packet).source_port == 49153);
        CHECK(tcp_info(packet).sequence_number == 0x89abcdefu);
        CHECK(tcp_info(packet).header_length == 40);
        // Every option captured whole is kept.
        std::vector<TcpOption> expected;
        for (std::size_t i = 0; i < kSynDecoded.size(); ++i) {
            if (54 + kSynOptionEnds[i] <= length) {
                expected.push_back(kSynDecoded[i]);
            }
        }
        CHECK(tcp_info(packet).options == expected);
    }
    const auto complete = decode(shorten(frame, frame.data.size()));
    CHECK(complete.status == DecodeStatus::Complete);
    REQUIRE(has_tcp(complete));
    CHECK(tcp_info(complete).options == kSynDecoded);
}

TEST_CASE("Decoder finds a broken TCP option once its length is captured", "[decoder][tcp][options][truncated]") {
    // The broken option starts after an mss, at byte 14 + 20 + 20 + 4.
    for (const auto& broken : std::vector<std::vector<std::uint8_t>>{
             {0xfe, 0, 0, 0}, {0xfe, 1, 0, 0}, {0xfe, 5, 0, 0}, {2, 3, 0x05, 0}}) {
        auto bytes = std::vector<std::uint8_t>{2, 4, 0x05, 0xb4};
        bytes.insert(bytes.end(), broken.begin(), broken.end());
        const auto frame = tcp_with_options(bytes);
        for (std::size_t length = 54; length <= frame.data.size(); ++length) {
            CAPTURE(broken, length);
            const auto packet = decode(shorten(frame, length));
            CHECK(packet.status == (length >= 60 ? DecodeStatus::Malformed : DecodeStatus::Truncated));
            REQUIRE(has_tcp(packet));
            CHECK(tcp_info(packet).source_port == 49153);
            CHECK(tcp_info(packet).sequence_number == 0x89abcdefu);
            CHECK(tcp_info(packet).options ==
                  (length >= 58 ? std::vector<TcpOption>{TcpMss{1460}} : std::vector<TcpOption>{}));
        }
    }
}
