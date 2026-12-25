#include <packetlens/capture/socket_source.hpp>
#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <limits>
#include <stdexcept>
#include <string>
#include <system_error>
#include <type_traits>
#include <utility>
#include <vector>
#include <poll.h>
#include <sys/uio.h>
#include <net/if_arp.h>


using packetlens::RawFrame;
using packetlens::SocketSource;

static_assert(!std::is_copy_constructible_v<SocketSource>);
static_assert(!std::is_copy_assignable_v<SocketSource>);
static_assert(std::is_nothrow_move_constructible_v<SocketSource>);
static_assert(std::is_nothrow_move_assignable_v<SocketSource>);

namespace {
enum class Failure { none, socket, interface, timestamps, auxdata, bind, getsockname, membership, poll, receive };
constexpr int kStopFd = 9999;
struct ControlMessage {
    int level;
    int type;
    std::vector<std::uint8_t> data;
};
struct FakeSocket {
    Failure failure = Failure::none;
    int next_fd = 10000;
    int socket_calls = 0;
    int receive_calls = 0;
    int socket_protocol = -1;
    bool timestamps_enabled = false;
    bool timestamps_enabled_at_bind = false;
    bool auxdata_enabled = false;
    bool auxdata_enabled_at_bind = false;
    sockaddr_ll bound_address{};
    unsigned short hatype = ARPHRD_ETHER;
    int received_fd = -1;
    std::size_t receive_capacity = 0;
    int receive_flags = 0;
    bool interrupt_once = false;
    int poll_calls = 0;
    int poll_interrupts = 0;
    bool packet_ready = true;
    /// The stop arrives during this call to poll; 0 means never.
    int stop_at_poll = 0;
    std::vector<int> closed;
    std::vector<std::uint8_t> payload{0x01, 0x80, 0xff};
    std::vector<ControlMessage> control;
    /// Cuts the control messages as if the buffer of the caller ended here.
    std::size_t control_limit = std::numeric_limits<std::size_t>::max();
    std::string interface;
} fake;

struct SocketFixture {
    SocketFixture() { fake = FakeSocket{}; }
};

int fail() { errno = EACCES; return -1; }

// Far from the current time, with seconds that 32 bits and nanoseconds that microseconds
// cannot hold.
constexpr timespec kKernelTime{5000000000, 123456789};
constexpr auto kKernelTimeSinceEpoch =
    std::chrono::seconds{5000000000} + std::chrono::nanoseconds{123456789};

ControlMessage time_message(int level = SOL_SOCKET, int type = SCM_TIMESTAMPNS) {
    ControlMessage message{level, type, std::vector<std::uint8_t>(sizeof(kKernelTime))};
    std::memcpy(message.data.data(), &kKernelTime, sizeof(kKernelTime));
    return message;
}

ControlMessage auxdata_message(std::uint32_t status, std::uint16_t tci, std::uint16_t tpid = ETH_P_8021Q) {
    tpacket_auxdata aux{};
    aux.tp_status = status;
    aux.tp_vlan_tci = tci;
    aux.tp_vlan_tpid = tpid;
    ControlMessage message{SOL_PACKET, PACKET_AUXDATA, std::vector<std::uint8_t>(sizeof(aux))};
    std::memcpy(message.data.data(), &aux, sizeof(aux));
    return message;
}


// Like the kernel, cut a message that does not fit and store the shorter length in its header.
void store_control_messages(msghdr& message) {
    const auto capacity = std::min<std::size_t>(message.msg_controllen, fake.control_limit);
    auto* buffer = static_cast<std::uint8_t*>(message.msg_control);
    std::size_t used = 0;
    message.msg_flags = 0;
    for (const auto& control : fake.control) {
        const auto available = capacity - used;
        const auto length = std::min<std::size_t>(CMSG_LEN(control.data.size()), available);
        if (length < CMSG_LEN(control.data.size())) { message.msg_flags |= MSG_CTRUNC; }
        if (length < sizeof(cmsghdr)) { break; }
        auto* header = reinterpret_cast<cmsghdr*>(buffer + used);
        header->cmsg_len = length;
        header->cmsg_level = control.level;
        header->cmsg_type = control.type;
        std::copy_n(control.data.begin(), length - CMSG_LEN(0), CMSG_DATA(header));
        used += std::min<std::size_t>(CMSG_SPACE(control.data.size()), available);
    }
    message.msg_controllen = used;
}

void check_current_time_is_used(SocketSource& source) {
    RawFrame frame;
    const auto before = std::chrono::system_clock::now();
    REQUIRE(source.receive(frame));
    const auto after = std::chrono::system_clock::now();
    CHECK(frame.timestamp >= before);
    CHECK(frame.timestamp <= after);
    CHECK(frame.data == fake.payload);
}
}

// GNU linker wrappers exercise the production class with deterministic syscall results.
extern "C" int __wrap_socket(int, int, int protocol) {
    ++fake.socket_calls;
    fake.socket_protocol = protocol;
    fake.timestamps_enabled = false;
    return fake.failure == Failure::socket ? fail() : fake.next_fd++;
}
extern "C" unsigned int __wrap_if_nametoindex(const char* name) {
    fake.interface = name;
    if (fake.failure == Failure::interface) { fail(); return 0; }
    return 1;
}
extern "C" int __wrap_bind(int, const sockaddr* address, socklen_t size) {
    fake.timestamps_enabled_at_bind = fake.timestamps_enabled;
    fake.auxdata_enabled_at_bind = fake.auxdata_enabled;
    std::memcpy(&fake.bound_address, address,
                std::min<std::size_t>(size, sizeof(fake.bound_address)));
    return fake.failure == Failure::bind ? fail() : 0;
}
extern "C" int __wrap_getsockname(int, sockaddr* address, socklen_t* size) {
    if (fake.failure == Failure::getsockname) { return fail(); }
    sockaddr_ll result{};
    result.sll_family = AF_PACKET;
    result.sll_protocol = htons(ETH_P_ALL);
    result.sll_ifindex = 1;
    result.sll_hatype = fake.hatype;
    if (address != nullptr && size != nullptr) {
        const auto copy_size = std::min<std::size_t>(*size, sizeof(result));
        std::memcpy(address, &result, copy_size);
        *size = sizeof(result);
    }
    return 0;
}

extern "C" int __wrap_setsockopt(int, int level, int name, const void* value, socklen_t size) {
    if (level == SOL_SOCKET && name == SO_TIMESTAMPNS) {
        if (fake.failure == Failure::timestamps) { return fail(); }
        int enabled = 0;
        if (size == sizeof(enabled)) { std::memcpy(&enabled, value, sizeof(enabled)); }
        fake.timestamps_enabled = enabled != 0;
        return 0;
    }
    if (level == SOL_PACKET && name == PACKET_AUXDATA) {
        if (fake.failure == Failure::auxdata) { return fail(); }
        int enabled = 0;
        if (size == sizeof(enabled)) { std::memcpy(&enabled, value, sizeof(enabled)); }
        fake.auxdata_enabled = enabled != 0;
        return 0;
    }
    return fake.failure == Failure::membership ? fail() : 0;
}
extern "C" ssize_t __wrap_recvmsg(int fd, msghdr* message, int flags) {
    ++fake.receive_calls;
    fake.received_fd = fd;
    const auto size = message->msg_iovlen == 1 ? message->msg_iov->iov_len : 0;
    fake.receive_capacity = size;
    fake.receive_flags = flags;
    if (std::exchange(fake.interrupt_once, false)) {
        // A retry must not depend on the lengths that an earlier call left behind.
        message->msg_iovlen = 0;
        message->msg_controllen = 0;
        errno = EINTR;
        return -1;
    }
    if (fake.failure == Failure::receive) { errno = EIO; return -1; }
    const auto count = std::min(size, fake.payload.size());
    if (count != 0) { std::memcpy(message->msg_iov->iov_base, fake.payload.data(), count); }
    store_control_messages(*message);
    // Like the kernel, return the full length only when asked to.
    return static_cast<ssize_t>((flags & MSG_TRUNC) != 0 ? fake.payload.size() : count);
}
// Like the kernel, ignores negative descriptors and reports each ready one.
extern "C" int __wrap_poll(pollfd* descriptors, nfds_t count, int timeout) {
    ++fake.poll_calls;
    CHECK(timeout == -1);
    if (fake.failure == Failure::poll) { errno = ENOMEM; return -1; }
    if (fake.poll_interrupts > 0) { --fake.poll_interrupts; errno = EINTR; return -1; }
    const bool stopped = fake.stop_at_poll != 0 && fake.poll_calls >= fake.stop_at_poll;
    int ready = 0;
    for (nfds_t i = 0; i < count; ++i) {
        auto& descriptor = descriptors[i];
        const bool is_ready = descriptor.fd >= 0
            && (descriptor.fd == kStopFd ? stopped : fake.packet_ready);
        descriptor.revents = is_ready ? descriptor.events : short{0};
        ready += is_ready ? 1 : 0;
    }
    // The real call would wait forever here.
    REQUIRE(ready > 0);
    return ready;
}
extern "C" int __real_close(int);
extern "C" int __wrap_close(int fd) {
    if (fd < 10000 || fd >= fake.next_fd) { return __real_close(fd); }
    fake.closed.push_back(fd);
    errno = EBADF; // Cleanup must not overwrite the original setup error.
    return 0;
}

TEST_CASE_METHOD(SocketFixture, "SocketSource closes once and can reopen", "[socket]") {
    {
        SocketSource source("eth0");
        source.close();
        CHECK(fake.closed.empty());
        source.open();
        CHECK(fake.interface == "eth0");
        source.close();
        source.close();
        CHECK(fake.closed == std::vector<int>{10000});
        source.open();
    }
    CHECK(fake.closed == (std::vector<int>{10000, 10001}));
}

TEST_CASE_METHOD(SocketFixture, "SocketSource starts capturing only at bind", "[socket]") {
    SocketSource source("eth0");
    source.open();
    CHECK(fake.socket_protocol == 0);
    CHECK(fake.bound_address.sll_family == AF_PACKET);
    CHECK(fake.bound_address.sll_protocol == htons(ETH_P_ALL));
    CHECK(fake.bound_address.sll_ifindex == 1);
}

TEST_CASE_METHOD(SocketFixture, "SocketSource enables kernel timestamps before bind", "[socket]") {
    SocketSource source("eth0");
    source.open();
    CHECK(fake.timestamps_enabled_at_bind);
}

TEST_CASE_METHOD(SocketFixture, "SocketSource rejects double open without losing its socket", "[socket]") {
    SocketSource source("eth0");
    source.open();
    CHECK_THROWS_AS(source.open(), std::logic_error);
    CHECK(fake.socket_calls == 1);
    CHECK(fake.closed.empty());
    RawFrame frame;
    REQUIRE(source.receive(frame));
    CHECK(fake.received_fd == 10000);
}

TEST_CASE_METHOD(SocketFixture, "SocketSource move construction transfers ownership and buffer", "[socket]") {
    {
        SocketSource original("eth0");
        original.open();
        {
            SocketSource moved(std::move(original));
            original.close();
            CHECK(fake.closed.empty());
            RawFrame frame;
            CHECK_THROWS_AS(original.receive(frame), std::logic_error);
            REQUIRE(moved.receive(frame));
            CHECK(fake.received_fd == 10000);
            CHECK(fake.receive_capacity == 65536);
            CHECK(frame.data == fake.payload);
        }
        CHECK(fake.closed == std::vector<int>{10000});
    }
    CHECK(fake.closed == std::vector<int>{10000});
}

TEST_CASE_METHOD(SocketFixture, "SocketSource move assignment releases the previous socket", "[socket]") {
    {
        SocketSource source("eth0"), destination("lo");
        source.open();
        destination.open();
        destination = std::move(source);
        CHECK(fake.closed == std::vector<int>{10001});
        RawFrame frame;
        CHECK_THROWS_AS(source.receive(frame), std::logic_error);
        REQUIRE(destination.receive(frame));
        CHECK(fake.received_fd == 10000);
        CHECK(frame.data == fake.payload);
        destination.close();
        destination.open();
        CHECK(fake.interface == "eth0");
    }
    CHECK(fake.closed == (std::vector<int>{10001, 10000, 10002}));
}

TEST_CASE_METHOD(SocketFixture, "SocketSource self move preserves its socket", "[socket]") {
    SocketSource source("eth0");
    source.open();
    auto& alias = source;
    source = std::move(alias);
    CHECK(fake.closed.empty());
    RawFrame frame;
    REQUIRE(source.receive(frame));
    CHECK(fake.received_fd == 10000);
}

TEST_CASE_METHOD(SocketFixture, "Closed and moved-from SocketSources can be assigned new values", "[socket]") {
    SocketSource source("eth0");
    SocketSource destination(std::move(source));
    destination.open();
    source = SocketSource("lo");
    source.open();
    CHECK(fake.interface == "lo");
    destination = SocketSource("eth1");
    CHECK(fake.closed == std::vector<int>{10000});
    destination.open();
    CHECK(fake.interface == "eth1");
    RawFrame frame;
    REQUIRE(destination.receive(frame));
    CHECK(fake.receive_capacity == 65536);
}

TEST_CASE_METHOD(SocketFixture, "SocketSource setup errors release resources and preserve errno", "[socket]") {
    for (const auto failure : {Failure::socket, Failure::interface, Failure::timestamps,
                            Failure::auxdata, Failure::bind, Failure::getsockname,
                            Failure::membership}) {
        fake = FakeSocket{};
        fake.failure = failure;
        SocketSource source("eth0");
        try {
            source.open();
            FAIL("open should throw");
        } catch (const std::system_error& error) {
            CHECK(error.code().value() == EACCES);
        }
        CHECK(fake.closed.size() == (failure == Failure::socket ? 0u : 1u));
        fake.failure = Failure::none;
        REQUIRE_NOTHROW(source.open());
    }
}

TEST_CASE_METHOD(SocketFixture, "SocketSource receive requires an open source", "[socket]") {
    SocketSource source("eth0");
    RawFrame frame;
    CHECK_THROWS_AS(source.receive(frame), std::logic_error);
    source.open();
    source.close();
    CHECK_THROWS_AS(source.receive(frame), std::logic_error);
    CHECK(fake.receive_calls == 0);
}

TEST_CASE_METHOD(SocketFixture, "SocketSource receive retries EINTR and replaces frame contents", "[socket]") {
    SocketSource source("eth0");
    source.open();
    fake.interrupt_once = true;
    RawFrame frame;
    frame.data.assign(20, 0);
    REQUIRE(source.receive(frame));
    CHECK(fake.receive_calls == 2);
    // Another flag could return without a packet or leave the packet in the queue.
    CHECK(fake.receive_flags == static_cast<int>(MSG_TRUNC));
    CHECK(frame.data == fake.payload);
    CHECK(frame.timestamp != std::chrono::system_clock::time_point{});
}

TEST_CASE_METHOD(SocketFixture, "SocketSource uses the arrival time from the kernel", "[socket]") {
    SocketSource source("eth0");
    source.open();
    SECTION("only message") {
        fake.control = {time_message()};
    }
    SECTION("after another message") {
        fake.control = {{SOL_PACKET, PACKET_AUXDATA, std::vector<std::uint8_t>(20, 0xa5)},
                        time_message()};
    }
    SECTION("before another message") {
        fake.control = {time_message(),
                        {SOL_PACKET, PACKET_AUXDATA, std::vector<std::uint8_t>(20, 0xa5)}};
    }
    SECTION("before a message that was cut") {
        fake.control = {time_message(),
                        {SOL_PACKET, PACKET_AUXDATA, std::vector<std::uint8_t>(20, 0xa5)}};
        fake.control_limit = CMSG_SPACE(sizeof(kKernelTime)) + CMSG_LEN(0);
    }
    SECTION("after an interrupted call") {
        fake.control = {time_message()};
        fake.interrupt_once = true;
    }
    RawFrame frame;
    REQUIRE(source.receive(frame));
    CHECK(frame.timestamp.time_since_epoch() == kKernelTimeSinceEpoch);
    CHECK(frame.data == fake.payload);
}

TEST_CASE_METHOD(SocketFixture, "SocketSource uses the current time without a kernel time", "[socket]") {
    SocketSource source("eth0");
    source.open();
    SECTION("no control message") {
        check_current_time_is_used(source);
    }
    SECTION("same type at another level") {
        fake.control = {time_message(SOL_PACKET, SCM_TIMESTAMPNS)};
        check_current_time_is_used(source);
    }
    SECTION("another type at the same level") {
        fake.control = {time_message(SOL_SOCKET, SCM_TIMESTAMP)};
        check_current_time_is_used(source);
    }
    SECTION("time cut at every length") {
        fake.control = {time_message()};
        for (std::size_t limit = 0; limit < CMSG_LEN(sizeof(kKernelTime)); ++limit) {
            CAPTURE(limit);
            fake.control_limit = limit;
            check_current_time_is_used(source);
        }
    }
}

TEST_CASE_METHOD(SocketFixture, "SocketSource receive ends when a stop is requested", "[socket][stop]") {
    SocketSource source("eth0", kStopFd);
    source.open();
    RawFrame frame;
    frame.data = {1, 2};
    SECTION("no packet arrives") {
        fake.packet_ready = false;
        fake.stop_at_poll = 1;
    }
    SECTION("more packets are waiting") {
        fake.stop_at_poll = 1;
    }
    SECTION("the signal interrupts the wait") {
        fake.packet_ready = false;
        fake.poll_interrupts = 1;
        fake.stop_at_poll = 2;
    }
    CHECK_FALSE(source.receive(frame));
    CHECK(fake.receive_calls == 0);
    CHECK(frame.data == (std::vector<std::uint8_t>{1, 2}));
}

TEST_CASE_METHOD(SocketFixture, "SocketSource checks for a stop before it retries recvmsg", "[socket][stop]") {
    SocketSource source("eth0", kStopFd);
    source.open();
    fake.interrupt_once = true;
    fake.stop_at_poll = 2;
    RawFrame frame;
    CHECK_FALSE(source.receive(frame));
    CHECK(fake.receive_calls == 1);
}

TEST_CASE_METHOD(SocketFixture, "SocketSource receives packets until the stop", "[socket][stop]") {
    SocketSource source("eth0", kStopFd);
    source.open();
    fake.stop_at_poll = 3;
    RawFrame frame;
    CHECK(source.receive(frame));
    CHECK(source.receive(frame));
    CHECK_FALSE(source.receive(frame));
}

TEST_CASE_METHOD(SocketFixture, "Moved SocketSources keep their stop descriptor", "[socket][stop]") {
    SocketSource source("eth0", kStopFd);
    source.open();
    fake.stop_at_poll = 1;
    RawFrame frame;
    SocketSource constructed(std::move(source));
    CHECK_FALSE(constructed.receive(frame));
    SocketSource assigned("other");
    assigned = std::move(constructed);
    CHECK_FALSE(assigned.receive(frame));
}

TEST_CASE_METHOD(SocketFixture, "SocketSource reports a failed wait", "[socket][stop]") {
    SocketSource source("eth0", kStopFd);
    source.open();
    fake.failure = Failure::poll;
    RawFrame frame;
    CHECK_THROWS_AS(source.receive(frame), std::system_error);
    CHECK(fake.receive_calls == 0);
}

TEST_CASE_METHOD(SocketFixture, "SocketSource reports the original packet length", "[socket]") {
    SocketSource source("eth0");
    source.open();
    RawFrame frame;
    SECTION("complete packet") {
        REQUIRE(source.receive(frame));
        CHECK(frame.data == fake.payload);
        CHECK(frame.original_length == 3);
    }
    SECTION("packet that exactly fills the buffer") {
        fake.payload.assign(65536, 0xa5);
        REQUIRE(source.receive(frame));
        CHECK(frame.data == fake.payload);
        CHECK(frame.original_length == 65536);
    }
    SECTION("packet larger than the buffer") {
        fake.payload.assign(65549, 0xa5);
        REQUIRE(source.receive(frame));
        CHECK(frame.data == std::vector<std::uint8_t>(65536, 0xa5));
        CHECK(frame.original_length == 65549);
    }
}

TEST_CASE_METHOD(SocketFixture, "SocketSource receive errors preserve the previous frame", "[socket]") {
    SocketSource source("eth0");
    source.open();
    fake.failure = Failure::receive;
    RawFrame frame;
    frame.data = {1, 2};
    frame.timestamp = std::chrono::system_clock::time_point{};
    CHECK_THROWS_AS(source.receive(frame), std::system_error);
    CHECK(frame.data == (std::vector<std::uint8_t>{1, 2}));
    CHECK(frame.timestamp == std::chrono::system_clock::time_point{});
    CHECK(fake.closed.empty());
}

TEST_CASE_METHOD(SocketFixture, "Empty packet datagrams are frames rather than EOF", "[socket]") {
    SocketSource source("eth0");
    source.open();
    fake.payload.clear();
    RawFrame frame;
    frame.data = {1, 2};
    REQUIRE(source.receive(frame));
    CHECK(frame.data.empty());
}
TEST_CASE_METHOD(SocketFixture, "SocketSource accepts only Ethernet and loopback interfaces", "[socket]") {
    SECTION("Ethernet interface is accepted") {
        fake.hatype = ARPHRD_ETHER;
        SocketSource source("eth0");
        REQUIRE_NOTHROW(source.open());
        CHECK(fake.closed.empty());
    }
    SECTION("Loopback interface is accepted") {
        fake.hatype = ARPHRD_LOOPBACK;
        SocketSource source("lo");
        REQUIRE_NOTHROW(source.open());
        CHECK(fake.closed.empty());
    }
    SECTION("Non-Ethernet interface is rejected and closes socket") {
        fake.hatype = ARPHRD_NONE;
        SocketSource source("tun0");
        try {
            source.open();
            FAIL("open should throw");
        } catch (const std::runtime_error& error) {
            CHECK(std::string(error.what()) == "tun0: not an Ethernet interface");
        }
        CHECK(fake.closed == std::vector<int>{10000});

        fake.hatype = ARPHRD_ETHER;
        REQUIRE_NOTHROW(source.open());
    }
}

TEST_CASE_METHOD(SocketFixture, "SocketSource restores stripped VLAN tags from PACKET_AUXDATA", "[socket][vlan]") {
    SocketSource source("eth0");
    source.open();
    CHECK(fake.auxdata_enabled_at_bind);

    // 14-byte IPv4 Ethernet frame: dst(6) + src(6) + EtherType 0x0800(2)
    const std::vector<std::uint8_t> base_frame{
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x08, 0x00
    };

    SECTION("inserts 802.1Q tag after MAC addresses when TP_STATUS_VLAN_VALID is set") {
        fake.payload = base_frame;
        fake.control = {auxdata_message(TP_STATUS_VLAN_VALID, 0x2064)};
        RawFrame frame;
        REQUIRE(source.receive(frame));
        const std::vector<std::uint8_t> expected{
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x81, 0x00, 0x20, 0x64,
            0x08, 0x00
        };
        CHECK(frame.data == expected);
        CHECK(frame.original_length == 18);
    }

    SECTION("uses custom TPID when TP_STATUS_VLAN_TPID_VALID is set") {
        fake.payload = base_frame;
        fake.control = {auxdata_message(TP_STATUS_VLAN_VALID | TP_STATUS_VLAN_TPID_VALID, 0x000a, 0x88a8)};
        RawFrame frame;
        REQUIRE(source.receive(frame));
        CHECK(frame.data[12] == 0x88);
        CHECK(frame.data[13] == 0xa8);
        CHECK(frame.data[14] == 0x00);
        CHECK(frame.data[15] == 0x0a);
        CHECK(frame.original_length == 18);
    }

    SECTION("caps captured data at buffer size when tag pushes a full frame over 65536 bytes") {
        fake.payload.assign(65536, 0xa5);
        std::copy(base_frame.begin(), base_frame.end(), fake.payload.begin());
        fake.control = {auxdata_message(TP_STATUS_VLAN_VALID, 0x0064)};
        RawFrame frame;
        REQUIRE(source.receive(frame));
        CHECK(frame.data.size() == 65536);
        CHECK(frame.data[12] == 0x81);
        CHECK(frame.data[13] == 0x00);
        CHECK(frame.data[14] == 0x00);
        CHECK(frame.data[15] == 0x64);
        CHECK(frame.data[16] == 0x08);
        CHECK(frame.data[17] == 0x00);
        CHECK(frame.original_length == 65540);
    }

    SECTION("ignores auxdata without TP_STATUS_VLAN_VALID") {
        fake.payload = base_frame;
        fake.control = {auxdata_message(0, 0x0064)};
        RawFrame frame;
        REQUIRE(source.receive(frame));
        CHECK(frame.data == base_frame);
        CHECK(frame.original_length == 14);
    }

    SECTION("does not insert tag into frames shorter than 12 bytes") {
        fake.payload = std::vector<std::uint8_t>(11, 0x42);
        fake.control = {auxdata_message(TP_STATUS_VLAN_VALID, 0x0064)};
        RawFrame frame;
        REQUIRE(source.receive(frame));
        CHECK(frame.data == std::vector<std::uint8_t>(11, 0x42));
        CHECK(frame.original_length == 11);
    }

    SECTION("preserves both kernel timestamp and VLAN tag together") {
        fake.payload = base_frame;
        fake.control = {time_message(), auxdata_message(TP_STATUS_VLAN_VALID, 0x0007)};
        RawFrame frame;
        REQUIRE(source.receive(frame));
        CHECK(frame.timestamp.time_since_epoch() == kKernelTimeSinceEpoch);
        CHECK(frame.data.size() == 18);
        CHECK(frame.original_length == 18);
    }
}
