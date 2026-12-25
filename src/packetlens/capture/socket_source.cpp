#include <packetlens/capture/socket_source.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <system_error>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <ctime>
#include <stdexcept>
#include <utility>
#include <poll.h>
#include <sys/uio.h>
#include <net/if_arp.h>
#include <optional>

using packetlens::SocketSource;

namespace {
    // Larger than one timestamp and one auxdata header so neither pushes the other out.
    constexpr std::size_t CONTROL_BUFFER_SIZE = 256;
    static_assert(CONTROL_BUFFER_SIZE >= CMSG_SPACE(sizeof(timespec)) + CMSG_SPACE(sizeof(tpacket_auxdata)));

    constexpr std::size_t ETHERNET_ADDRESSES_LENGTH = 12;
    constexpr std::size_t VLAN_TAG_LENGTH = 4;

    /// Returns the stripped 4-byte 802.1Q/802.1ad tag from PACKET_AUXDATA, if present.
    std::optional<std::array<std::uint8_t, VLAN_TAG_LENGTH>> vlan_tag(msghdr& message) {
        for (cmsghdr* control = CMSG_FIRSTHDR(&message);
            control != nullptr;
            control = CMSG_NXTHDR(&message, control)) {
            if (control->cmsg_level == SOL_PACKET
                && control->cmsg_type == PACKET_AUXDATA
                && control->cmsg_len >= CMSG_LEN(offsetof(tpacket_auxdata, tp_vlan_tpid))) {
                tpacket_auxdata aux{};
                const auto payload_len = std::min<std::size_t>(
                    control->cmsg_len - CMSG_LEN(0), sizeof(aux));
                std::memcpy(&aux, CMSG_DATA(control), payload_len);
                if ((aux.tp_status & TP_STATUS_VLAN_VALID) == 0) {
                    return std::nullopt;
                }
                const std::uint16_t tpid =
                    ((aux.tp_status & TP_STATUS_VLAN_TPID_VALID) != 0 && aux.tp_vlan_tpid != 0)
                        ? aux.tp_vlan_tpid
                        : static_cast<std::uint16_t>(ETH_P_8021Q);
                const std::uint16_t tci = aux.tp_vlan_tci;
                return std::array<std::uint8_t, VLAN_TAG_LENGTH>{
                    static_cast<std::uint8_t>(tpid >> 8),
                    static_cast<std::uint8_t>(tpid & 0xff),
                    static_cast<std::uint8_t>(tci >> 8),
                    static_cast<std::uint8_t>(tci & 0xff),
                };
            }
        }
        return std::nullopt;
    }


    /// Returns the arrival time stored by the kernel, or the current time if there is none.
    std::chrono::system_clock::time_point arrival_time(msghdr& message) {
        for (cmsghdr* control = CMSG_FIRSTHDR(&message);
             control != nullptr;
             control = CMSG_NXTHDR(&message, control)) {
            timespec time{};
            // The kernel shortens cmsg_len if the message did not fit.
            if (control->cmsg_level == SOL_SOCKET
                && control->cmsg_type == SCM_TIMESTAMPNS
                && control->cmsg_len >= CMSG_LEN(sizeof(time))) {
                std::memcpy(&time, CMSG_DATA(control), sizeof(time));
                const auto elapsed = std::chrono::seconds{time.tv_sec}
                    + std::chrono::nanoseconds{time.tv_nsec};
                return std::chrono::system_clock::time_point{
                    std::chrono::duration_cast<std::chrono::system_clock::duration>(elapsed)};
            }
        }
        return std::chrono::system_clock::now();
    }
}

SocketSource::SocketSource(std::string_view interface, int stop_fd)
    :interface_(interface), fd_(-1), stop_fd_(stop_fd), buffer_(BUFFER_SIZE) {

}

SocketSource::SocketSource(SocketSource&& other) noexcept
    : interface_(std::move(other.interface_)),
      fd_(std::exchange(other.fd_, -1)),
      stop_fd_(other.stop_fd_),
      buffer_(std::move(other.buffer_)) {
}

SocketSource& SocketSource::operator=(SocketSource&& other) noexcept {
    if (this != &other) {
        close();
        interface_ = std::move(other.interface_);
        buffer_ = std::move(other.buffer_);
        fd_ = std::exchange(other.fd_, -1);
        stop_fd_ = other.stop_fd_;
    }
    return *this;
}

void SocketSource::open() {
    if (fd_ != -1) {
        throw std::logic_error("socket source is already open");
    }
    // A moved-from vector may be empty. Restore storage before acquiring a socket.
    buffer_.resize(BUFFER_SIZE);
    // Protocol 0 receives nothing. Capture starts at bind(), on the selected interface only.
    fd_ = socket(AF_PACKET, SOCK_RAW, 0);

    if(fd_ == -1) {
        throw std::system_error(
            errno,
            std::system_category(),
            "socket"
        );
    }

    const unsigned int ifindex = if_nametoindex(interface_.c_str());

    if (ifindex == 0) {
        const int error = errno;
        close();

        throw std::system_error(
            error,
            std::system_category(),
            "if_nametoindex"
        );
    }

    // The kernel starts to record arrival times a moment after this, so ask before bind().
    const int enabled = 1;
    if (setsockopt(fd_, SOL_SOCKET, SO_TIMESTAMPNS, &enabled, sizeof(enabled)) < 0) {
        const int error = errno;
        close();
        throw std::system_error(
            error,
            std::system_category(),
            "setsockopt TIMESTAMPNS"
        );
    }

    if (setsockopt(fd_, SOL_PACKET, PACKET_AUXDATA, &enabled, sizeof(enabled)) < 0) {
        const int error = errno;
        close();
        throw std::system_error(
            error,
            std::system_category(),
            "setsockopt AUXDATA"
        );
    }

    sockaddr_ll address{};
    address.sll_family = AF_PACKET;
    address.sll_protocol = htons(ETH_P_ALL);
    address.sll_ifindex = static_cast<int>(ifindex);

    if (bind(
        fd_,
        reinterpret_cast<sockaddr*>(&address),
        sizeof(address)
    ) == -1) {
        const int error = errno;
        close();

        throw std::system_error(
            error,
            std::system_category(),
            "bind"
        );
    }
    // Packets from other interfaces, such as tun, do not start with an Ethernet header.
    sockaddr_ll bound_address{};
    socklen_t bound_length = sizeof(bound_address);
    if (getsockname(
        fd_,
        reinterpret_cast<sockaddr*>(&bound_address),
        &bound_length
    ) == -1) {
        const int error = errno;
        close();

        throw std::system_error(
            error,
            std::system_category(),
            "getsockname"
        );
    }

    if (bound_address.sll_hatype != ARPHRD_ETHER
        && bound_address.sll_hatype != ARPHRD_LOOPBACK) {
        close();
        throw std::runtime_error(interface_ + ": not an Ethernet interface");
    }

    packet_mreq mr{};
    mr.mr_ifindex = static_cast<int>(ifindex);
    mr.mr_type = PACKET_MR_PROMISC;

    if (setsockopt(fd_, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof(mr)) < 0) {
        const int error = errno;
        close();
        throw std::system_error(
            error,
            std::system_category(),
            "setsockopt PROMISC"
        );
    }
}


bool SocketSource::wait_for_packet() const {
    // poll ignores a negative file descriptor, so this also works without stop_fd_.
    std::array<pollfd, 2> descriptors{{{fd_, POLLIN, 0}, {stop_fd_, POLLIN, 0}}};
    while (::poll(descriptors.data(), descriptors.size(), -1) < 0) {
        if (errno != EINTR) {
            throw std::system_error(errno, std::system_category(), "poll");
        }
    }
    // Look at the stop first: a busy interface always has another packet.
    return descriptors[1].revents == 0;
}

bool SocketSource::receive(RawFrame& frame) {
    if (fd_ == -1) {
        throw std::logic_error("socket source is not open");
    }

    iovec data{buffer_.data(), buffer_.size()};
    alignas(cmsghdr) std::array<std::uint8_t, CONTROL_BUFFER_SIZE> control{};
    msghdr message{};
    ssize_t n;
    do {
        if (!wait_for_packet()) {
            return false;
        }
        // recvmsg can change the lengths in the header, so each call gets a new one.
        message = msghdr{};
        message.msg_iov = &data;
        message.msg_iovlen = 1;
        message.msg_control = control.data();
        message.msg_controllen = control.size();
        // With MSG_TRUNC, recvmsg returns the full packet length even if the buffer is smaller.
        n = ::recvmsg(fd_, &message, MSG_TRUNC);
    } while (n < 0 && errno == EINTR);

    if (n < 0) {
        throw std::system_error(
            errno,
            std::system_category(),
            "recv"
        );
    }

    const auto original_length = static_cast<std::size_t>(n);
    const auto captured_length = std::min(original_length, buffer_.size());
    frame.data.assign(buffer_.data(), buffer_.data() + captured_length);
    frame.original_length = original_length;

    if (const auto tag = vlan_tag(message);
        tag.has_value() && frame.data.size() >= ETHERNET_ADDRESSES_LENGTH) {
        frame.data.insert(
            frame.data.begin() + static_cast<std::ptrdiff_t>(ETHERNET_ADDRESSES_LENGTH),
            tag->begin(),
            tag->end()
        );
        if (frame.data.size() > buffer_.size()) {
            frame.data.resize(buffer_.size());
        }
        frame.original_length += tag->size();
    }

    frame.timestamp = arrival_time(message);
    return true;
}

void SocketSource::close() noexcept {
    if (fd_ != -1) {
        ::close(fd_);
        fd_ = -1;
    }
}

SocketSource::~SocketSource() {
    close();
}
