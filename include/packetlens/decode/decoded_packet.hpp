#ifndef DECODED_PACKET_HPP
#define DECODED_PACKET_HPP

#include <array>
#include <cstdint>
#include <optional>
#include <variant>
#include <vector>

namespace packetlens {
    enum class NetworkProtocol {
        Unknown,
        IPv4,
        IPv6,
        ARP
    };

    enum class TransportProtocol {
        None,
        TCP,
        UDP,
        ICMP,
        Unknown
    };

    /// Why decoding stopped. LaterFragment must stay last: Statistics uses it as the array size.
    enum class DecodeStatus {
        Complete,       ///< All supported headers were decoded.
        Truncated,      ///< The capture is shorter than the packet. Captured headers are decoded.
        Malformed,      ///< A field is impossible, or a length exceeds the packet.
        Unsupported,    ///< The next protocol is not decoded.
        LaterFragment   ///< An IPv4 fragment without the transport header.
    };

    class EthernetInfo{
    public:
        std::array<std::uint8_t, 6> destination;
        std::array<std::uint8_t, 6> source;
        /// The type after the last decoded VLAN tag.
        std::uint16_t ether_type;
        /// VLAN IDs, outer tag first. Empty for a packet without a tag.
        std::vector<std::uint16_t> vlan_ids{};
    };

    class IPv4Info{
    public:
        std::array<std::uint8_t, 4> source;
        std::array<std::uint8_t, 4> destination;

        std::uint8_t ttl;
        std::uint8_t protocol;

        std::uint8_t header_length;
        std::uint16_t total_length;
    };

    /// TCP option kind 2: maximum segment size.
    class TcpMss {
    public:
        std::uint16_t value;
        bool operator==(const TcpMss&) const = default;
    };

    /// TCP option kind 3: window scale.
    class TcpWindowScale {
    public:
        std::uint8_t shift;
        bool operator==(const TcpWindowScale&) const = default;
    };

    /// TCP option kind 4: selective acknowledgment permitted.
    class TcpSackPermitted {
    public:
        bool operator==(const TcpSackPermitted&) const = default;
    };

    /// TCP option kind 8: timestamps (RFC 7323).
    class TcpTimestamps {
    public:
        std::uint32_t value;
        std::uint32_t echo_reply;
        bool operator==(const TcpTimestamps&) const = default;
    };

    using TcpOption = std::variant<TcpMss, TcpWindowScale, TcpSackPermitted, TcpTimestamps>;

    class TcpInfo {
    public:
        std::uint16_t source_port;
        std::uint16_t destination_port;

        std::uint32_t sequence_number;
        std::uint32_t acknowledgment_number;

        std::uint8_t header_length;

        /// Byte 13 of the header: FIN 0x01, SYN 0x02, RST 0x04, PSH 0x08, ACK 0x10, URG 0x20,
        /// ECE 0x40, CWR 0x80.
        std::uint8_t flags{0};

        /// Known options in header order. Padding, the end of the list and other kinds are skipped.
        std::vector<TcpOption> options{};
    };

    class UdpInfo{
    public:
        std::uint16_t source_port;
        std::uint16_t destination_port;
        std::uint16_t length;
    };

    class IcmpInfo{
    public:
        std::uint8_t type;
        std::uint8_t code;
        /// Echo identifier; meaningful only for echo types (0 and 8), zero otherwise.
        std::uint16_t identifier;
        /// Echo sequence number; meaningful only for echo types (0 and 8), zero otherwise.
        std::uint16_t sequence;
    };

    class DecodedPacket{
    public:
        std::optional<EthernetInfo> ethernet;
        std::optional<IPv4Info> ipv4;

        /// Holds std::monostate when no TCP, UDP or ICMP header was decoded.
        std::variant<std::monostate, TcpInfo, UdpInfo, IcmpInfo> transport;

        NetworkProtocol network_protocol{NetworkProtocol::Unknown};
        TransportProtocol transport_protocol{TransportProtocol::None};

        DecodeStatus status{DecodeStatus::Complete};
    };
}

#endif