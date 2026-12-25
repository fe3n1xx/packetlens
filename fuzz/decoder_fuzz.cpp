#include "rules.hpp"

#include <packetlens/decode/decoder.hpp>
#include <packetlens/detail/byte_utils.hpp>
#include <packetlens/output/text_formatter.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <variant>

using namespace packetlens;
using packetlens::fuzz::require;

namespace {
    void check_rules(const RawFrame& frame, const DecodedPacket& packet) {
        const auto* tcp = std::get_if<TcpInfo>(&packet.transport);
        const auto* udp = std::get_if<UdpInfo>(&packet.transport);
        const auto* icmp = std::get_if<IcmpInfo>(&packet.transport);
        const bool has_transport = tcp || udp || icmp;

        require(!has_transport || packet.ipv4, "TCP, UDP and ICMP data needs an IPv4 header");
        require(!packet.ipv4 || packet.ethernet, "an IPv4 header needs an Ethernet header");
        require(!packet.ipv4 || packet.network_protocol == NetworkProtocol::IPv4,
                "an IPv4 header needs the IPv4 network protocol");

        require((tcp != nullptr) == (packet.transport_protocol == TransportProtocol::TCP),
                "TCP data and the TCP transport protocol come together");
        require((udp != nullptr) == (packet.transport_protocol == TransportProtocol::UDP),
                "UDP data and the UDP transport protocol come together");
        // The protocol is also set for an ICMP packet that is too short for the ICMP header.
        require(!icmp || packet.transport_protocol == TransportProtocol::ICMP,
                "ICMP data needs the ICMP transport protocol");

        if (packet.ethernet) {
            const auto& vlan_ids = packet.ethernet->vlan_ids;
            require(vlan_ids.size() <= kMaximumVlanTags, "a packet has at most two decoded tags");
            require(std::ranges::all_of(vlan_ids, [](auto id) { return id <= 0x0fff; }),
                    "a VLAN ID has 12 bits");
        }

        require(!packet.ipv4 || packet.ipv4->header_length >= kMinimumIpv4HeaderSize,
                "an IPv4 header has at least 20 bytes");
        require(!tcp || tcp->header_length >= kMinimumTcpHeaderSize,
                "a TCP header has at least 20 bytes");
        require(!udp || udp->length >= kUdpHeaderSize, "a UDP length includes the 8-byte header");

        switch (packet.status) {
            case DecodeStatus::Complete:
                require(has_transport, "a complete packet has a TCP, UDP or ICMP header");
                break;
            case DecodeStatus::Truncated:
                require(frame.data.size() < frame.original_length,
                        "only a shortened capture is truncated");
                break;
            case DecodeStatus::LaterFragment:
                require(packet.ipv4 && !has_transport,
                        "a later fragment has an IPv4 header and no transport header");
                break;
            case DecodeStatus::Malformed:
            case DecodeStatus::Unsupported:
                break;
        }
    }
}

// Input: the original length as 4 little-endian bytes, then the captured bytes.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span<const std::uint8_t> input(data, size);
    std::array<std::uint8_t, 4> length{};
    const auto length_size = std::min(input.size(), length.size());
    std::copy_n(input.begin(), length_size, length.begin());
    auto captured = input.subspan(length_size);
    captured = captured.first(std::min(captured.size(), fuzz::kMaximumCapturedLength));

    RawFrame frame;
    // A buffer of exactly this size lets ASan see a read of one byte too many.
    frame.data.assign(captured.begin(), captured.end());
    // No source returns an original length below the captured length.
    frame.original_length = std::max<std::size_t>(read_u32_le(length, 0), captured.size());

    const auto packet = Decoder{}.decode(frame);
    check_rules(frame, packet);
    TextFormatter::format(frame, packet);
    TextFormatter::format(frame, packet, {.showEthernet = true});
    return 0;
}
