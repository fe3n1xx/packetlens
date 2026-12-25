#include <packetlens/output/text_formatter.hpp>

#include <fmt/chrono.h>
#include <fmt/format.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

using packetlens::DecodedPacket;
using packetlens::DecodeStatus;
using packetlens::FormatOptions;
using packetlens::IcmpInfo;
using packetlens::NetworkProtocol;
using packetlens::RawFrame;
using packetlens::TcpInfo;
using packetlens::TcpMss;
using packetlens::TcpOption;
using packetlens::TcpSackPermitted;
using packetlens::TcpTimestamps;
using packetlens::TcpWindowScale;
using packetlens::TextFormatter;
using packetlens::TransportProtocol;
using packetlens::UdpInfo;

namespace {
    std::string format_ipv4(const std::array<std::uint8_t, 4>& address) {
        return fmt::format("{}.{}.{}.{}",
            address[0], address[1], address[2], address[3]);
    }

    std::string format_mac(const std::array<std::uint8_t, 6>& address) {
        return fmt::format("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            address[0], address[1], address[2], address[3], address[4], address[5]);
    }

    std::string format_timestamp(
        std::chrono::system_clock::time_point timestamp
    ) {
        using namespace std::chrono;

        const auto whole_seconds = floor<seconds>(timestamp);
        const auto fractional_us = duration_cast<microseconds>(timestamp - whole_seconds).count();
        const auto time = system_clock::to_time_t(whole_seconds);
        return fmt::format("{:%H:%M:%S}.{:06}",
            fmt::gmtime(time), fractional_us);
    }

    // One letter for each flag, from the lowest bit. ECE and CWR are not shown.
    std::string format_tcp_flags(std::uint8_t flags) {
        constexpr std::string_view letters = "FSRP.U";
        std::string text;
        for (std::size_t bit = 0; bit < letters.size(); ++bit) {
            if ((flags & (1u << bit)) != 0) {
                text += letters[bit];
            }
        }
        return text.empty() ? "none" : text;
    }

    // Each known TCP option as the TCP line shows it.
    struct TcpOptionText {
        std::string operator()(const TcpMss& mss) const {
            return fmt::format("mss {}", mss.value);
        }
        std::string operator()(const TcpWindowScale& window_scale) const {
            return fmt::format("wscale {}", window_scale.shift);
        }
        std::string operator()(const TcpSackPermitted&) const {
            return "sackOK";
        }
        std::string operator()(const TcpTimestamps& timestamps) const {
            return fmt::format("ts {} {}", timestamps.value, timestamps.echo_reply);
        }
    };

    // Nothing when no known option was decoded, so such lines stay unchanged.
    std::string format_tcp_options(const std::vector<TcpOption>& options) {
        if (options.empty()) {
            return "";
        }
        std::string text = ", options [";
        for (std::size_t i = 0; i < options.size(); ++i) {
            if (i > 0) {
                text += ", ";
            }
            text += std::visit(TcpOptionText{}, options[i]);
        }
        return text + "]";
    }

    // Unsupported protocols get no mark: the line already shows the protocol.
    std::string_view status_mark(DecodeStatus status) {
        switch (status) {
            case DecodeStatus::Truncated:
                return " [truncated]";
            case DecodeStatus::Malformed:
                return " [malformed]";
            case DecodeStatus::LaterFragment:
                return " [later fragment]";
            case DecodeStatus::Complete:
            case DecodeStatus::Unsupported:
                break;
        }
        return "";
    }

    std::string format_headers(const RawFrame& frame, const DecodedPacket& packet,
                               const FormatOptions& options) {
        auto prefix = format_timestamp(frame.timestamp);

        if (!packet.ethernet) {
            return fmt::format(
                "{} [incomplete Ethernet header], captured {} bytes",
                prefix, frame.data.size()
            );
        }

        if (options.showEthernet) {
            prefix += fmt::format(" {} > {}",
                                  format_mac(packet.ethernet->source),
                                  format_mac(packet.ethernet->destination));
        }
        for (const auto vlan_id : packet.ethernet->vlan_ids) {
            prefix += fmt::format(" VLAN {}", vlan_id);
        }

        if (packet.ipv4) {
            const auto& ip = *packet.ipv4;
            const auto source = format_ipv4(ip.source);
            const auto destination = format_ipv4(ip.destination);

            if (const auto* tcp = std::get_if<TcpInfo>(&packet.transport)) {
                return fmt::format(
                    "{} IP {}.{} > {}.{}: TCP, flags [{}], seq {}, ack {}{}",
                    prefix,
                    source, tcp->source_port,
                    destination, tcp->destination_port,
                    format_tcp_flags(tcp->flags),
                    tcp->sequence_number,
                    tcp->acknowledgment_number,
                    format_tcp_options(tcp->options)
                );
            }

            if (const auto* udp = std::get_if<UdpInfo>(&packet.transport)) {
                return fmt::format(
                    "{} IP {}.{} > {}.{}: UDP, length {}",
                    prefix,
                    source, udp->source_port,
                    destination, udp->destination_port,
                    udp->length - 8
                );
            }

            if (const auto* icmp = std::get_if<IcmpInfo>(&packet.transport)) {
                std::string kind;
                std::string detail;
                switch (icmp->type) {
                    case 0:
                        kind = "echo reply";
                        detail = fmt::format(", id {}, seq {}", icmp->identifier, icmp->sequence);
                        break;
                    case 8:
                        kind = "echo request";
                        detail = fmt::format(", id {}, seq {}", icmp->identifier, icmp->sequence);
                        break;
                    case 3:
                        kind = "destination unreachable";
                        detail = fmt::format(", code {}", icmp->code);
                        break;
                    case 11:
                        kind = "time exceeded";
                        detail = fmt::format(", code {}", icmp->code);
                        break;
                    default:
                        kind = fmt::format("type {}", icmp->type);
                        detail = fmt::format(", code {}", icmp->code);
                        break;
                }
                return fmt::format(
                    "{} IP {} > {}: ICMP {}{}, length {}",
                    prefix, source, destination,
                    kind, detail, ip.total_length
                );
            }

            const auto protocol = packet.transport_protocol == TransportProtocol::ICMP
                ? std::string("ICMP")
                : fmt::format("proto {}", ip.protocol);

            return fmt::format(
                "{} IP {} > {}: {}, length {}",
                prefix, source, destination,
                protocol, ip.total_length
            );
        }

        if (packet.network_protocol == NetworkProtocol::ARP) {
            return fmt::format("{} ARP, captured {} bytes", prefix, frame.data.size());
        }

        if (packet.network_protocol == NetworkProtocol::IPv6) {
            return fmt::format("{} IPv6, captured {} bytes", prefix, frame.data.size());
        }

        return fmt::format(
            "{} Ethernet, ethertype 0x{:04x}, captured {} bytes",
            prefix,
            packet.ethernet->ether_type,
            frame.data.size()
        );
    }
}

std::string TextFormatter::format(const RawFrame& frame, const DecodedPacket& packet,
                                  const FormatOptions& options) {
    return format_headers(frame, packet, options).append(status_mark(packet.status));
}
