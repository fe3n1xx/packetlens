#ifndef DECODER_HPP
#define DECODER_HPP

#include <packetlens/capture/raw_frame.hpp>
#include <packetlens/decode/decoded_packet.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace packetlens {
    /// Ethernet II header consists of destination MAC, source MAC and EtherType.
    constexpr std::size_t kEthernetHeaderSize = 14;
    constexpr std::size_t kEthernetAddressSize = 6;

    /// A VLAN tag holds its value and the EtherType of the content. Its own type is
    /// the EtherType before it.
    constexpr std::size_t kVlanTagSize = 4;
    constexpr std::size_t kMaximumVlanTags = 2;

    /// Minimum IPv4 header size. (defined by IHL)
    constexpr std::size_t kMinimumIpv4HeaderSize = 20;

    /// Minimum TCP header size. (defined by data offset)
    constexpr std::size_t kMinimumTcpHeaderSize = 20;

    /// UDP fixed 8-byte header
    constexpr std::size_t kUdpHeaderSize = 8;

    /// ICMP fixed 8-byte header
    constexpr std::size_t kIcmpHeaderSize = 8;

    /// Ethernet EtherType values.
    constexpr std::uint16_t kEtherTypeIpv4 = 0x0800;
    constexpr std::uint16_t kEtherTypeIpv6 = 0x86DD;
    constexpr std::uint16_t kEtherTypeArp  = 0x0806;
    constexpr std::uint16_t kEtherTypeVlan = 0x8100;
    constexpr std::uint16_t kEtherTypeServiceVlan = 0x88A8;

    /// IPv4 protocol numbers.
    constexpr std::uint8_t kIpProtocolIcmp = 1;
    constexpr std::uint8_t kIpProtocolTcp  = 6;
    constexpr std::uint8_t kIpProtocolUdp  = 17;

    class Decoder{
        /// Returns the size of the Ethernet II header with its VLAN tags. If a part of it is
        /// missing, returns nothing and sets the status.
        std::optional<std::size_t> decode_ethernet(std::span<const std::uint8_t> data,
                                                   std::size_t original_size,
                                                   DecodedPacket& result) const;
        /// original_size is the length of the IPv4 packet on the network, including bytes
        /// that were not captured.
        void decode_ipv4(std::span<const std::uint8_t> data, std::size_t original_size,
                         DecodedPacket& result) const;
    public:
        DecodedPacket decode(const RawFrame& frame) const;
    };
}

#endif