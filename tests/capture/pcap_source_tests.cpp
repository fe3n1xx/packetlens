#include "../pcap_files.hpp"

#include <packetlens/capture/pcap_source.hpp>
#include <packetlens/decode/decoder.hpp>
#include <catch2/catch_test_macros.hpp>

#include <array>
#include <chrono>
#include <fstream>
#include <stdexcept>
#include <string>
#include <variant>

namespace {
using packetlens::PcapSource;
using packetlens::RawFrame;
using Bytes = std::vector<std::uint8_t>;

void append(Bytes& bytes, std::uint32_t value, unsigned width, bool little) {
    for (unsigned i = 0; i < width; ++i) {
        const auto shift = 8 * (little ? i : width - 1 - i);
        bytes.push_back(static_cast<std::uint8_t>(value >> shift));
    }
}

Bytes file_header(bool little = true, bool nanos = false, std::uint32_t snaplen = 65535) {
    Bytes bytes;
    append(bytes, nanos ? 0xa1b23c4d : 0xa1b2c3d4, 4, little);
    append(bytes, 2, 2, little);
    append(bytes, 4, 2, little);
    append(bytes, 0, 4, little);
    append(bytes, 0, 4, little);
    append(bytes, snaplen, 4, little);
    append(bytes, 1, 4, little);
    return bytes;
}

void record(Bytes& bytes, const Bytes& payload, bool little = true,
            std::uint32_t seconds = 1700000000, std::uint32_t fraction = 123456,
            std::uint32_t original = 60) {
    append(bytes, seconds, 4, little);
    append(bytes, fraction, 4, little);
    append(bytes, static_cast<std::uint32_t>(payload.size()), 4, little);
    append(bytes, original, 4, little);
    bytes.insert(bytes.end(), payload.begin(), payload.end());
}

class TempPcap : public packetlens::test::TempFile {
public:
    explicit TempPcap(const Bytes& bytes) {
        std::ofstream output(path, std::ios::binary);
        output.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        output.close();
        if (!output) { throw std::runtime_error("cannot write temporary PCAP"); }
    }
};

void expect_bad_record(const Bytes& bytes) {
    TempPcap file(bytes);
    PcapSource source(file.path);
    source.open();
    RawFrame frame;
    frame.data = {0xaa, 0xbb};
    frame.timestamp = std::chrono::system_clock::time_point{std::chrono::seconds{42}};
    const auto previous = frame;
    CHECK_THROWS_AS(source.receive(frame), std::runtime_error);
    CHECK(frame.data == previous.data);
    CHECK(frame.timestamp == previous.timestamp);
    CHECK_THROWS_AS(source.receive(frame), std::logic_error);
}
}

TEST_CASE("PCAP preserves packet bytes in all byte orders and timestamp precisions", "[pcap]") {
    for (const bool little : {false, true}) {
        for (const bool nanos : {false, true}) {
            CAPTURE(little, nanos);
            auto bytes = file_header(little, nanos);
            const Bytes payload{0, 0x80, 0xff, 0, 0x12};
            const auto fraction = nanos ? 123456789u : 123456u;
            record(bytes, payload, little, 1700000000, fraction);
            record(bytes, {0x42}, little, 1700000001, 0);
            TempPcap file(bytes);
            PcapSource source(file.path);
            source.open();
            RawFrame frame;
            REQUIRE(source.receive(frame));
            CHECK(frame.data == payload);
            const auto expected = std::chrono::seconds{1700000000}
                + std::chrono::nanoseconds{nanos ? 123456789 : 123456000};
            CHECK(frame.timestamp.time_since_epoch() == expected);
            REQUIRE(source.receive(frame)); // No alignment padding between records.
            CHECK(frame.data == Bytes{0x42});
            CHECK(frame.timestamp.time_since_epoch() == std::chrono::seconds{1700000001});
            const auto previous = frame;
            CHECK_FALSE(source.receive(frame));
            CHECK_FALSE(source.receive(frame));
            CHECK(frame.data == previous.data);
            CHECK(frame.timestamp == previous.timestamp);
        }
    }
}

TEST_CASE("PCAP header-only file has clean EOF and can reopen", "[pcap]") {
    TempPcap file(file_header());
    PcapSource source(file.path);
    RawFrame frame;
    CHECK_THROWS_AS(source.receive(frame), std::logic_error);
    source.open();
    CHECK_THROWS_AS(source.open(), std::logic_error);
    CHECK_FALSE(source.receive(frame));
    source.close();
    CHECK_THROWS_AS(source.receive(frame), std::logic_error);
    source.open();
    CHECK_FALSE(source.receive(frame));
}

TEST_CASE("PCAP zero-length records are not EOF", "[pcap]") {
    auto bytes = file_header();
    record(bytes, {}, true, 1, 0, 0);
    record(bytes, {0xff});
    TempPcap file(bytes);
    PcapSource source(file.path);
    source.open();
    RawFrame frame;
    frame.data = {1};
    REQUIRE(source.receive(frame));
    CHECK(frame.data.empty());
    REQUIRE(source.receive(frame));
    CHECK(frame.data == Bytes{0xff});
    CHECK_FALSE(source.receive(frame));
}

TEST_CASE("PCAP reports the original packet length", "[pcap]") {
    for (const bool little : {false, true}) {
        CAPTURE(little);
        auto bytes = file_header(little);
        record(bytes, {1, 2, 3}, little, 1, 0, 1514);
        record(bytes, {1, 2, 3}, little, 1, 0, 3);
        TempPcap file(bytes);
        PcapSource source(file.path);
        source.open();
        RawFrame frame;
        REQUIRE(source.receive(frame));
        CHECK(frame.data == Bytes{1, 2, 3});
        CHECK(frame.original_length == 1514);
        REQUIRE(source.receive(frame));
        CHECK(frame.data == Bytes{1, 2, 3});
        CHECK(frame.original_length == 3);
    }
}

TEST_CASE("PCAP rejects every partial record header", "[pcap]") {
    for (std::size_t length = 1; length < 16; ++length) {
        CAPTURE(length);
        auto bytes = file_header();
        bytes.resize(24 + length, 0);
        expect_bad_record(bytes);
    }
}

TEST_CASE("PCAP rejects truncated packet data", "[pcap]") {
    auto bytes = file_header();
    record(bytes, {1, 2, 3});
    bytes.pop_back();
    expect_bad_record(bytes);
}

TEST_CASE("PCAP validates record lengths before allocating", "[pcap]") {
    auto bytes = file_header();
    SECTION("captured length exceeds snaplen") {
        bytes = file_header(true, false, 2);
        record(bytes, {1, 2, 3});
    }
    SECTION("captured length exceeds original length") {
        record(bytes, {1, 2, 3}, true, 1, 0, 2);
    }
    SECTION("huge length cannot cause a huge allocation") {
        bytes = file_header(true, false, 0xffffffff);
        append(bytes, 1, 4, true);
        append(bytes, 0, 4, true);
        append(bytes, 0xffffffff, 4, true);
        append(bytes, 0xffffffff, 4, true);
    }
    expect_bad_record(bytes);
}

TEST_CASE("PCAP accepts the supported maximum frame size", "[pcap]") {
    auto bytes = file_header(true, false, 65536);
    const Bytes payload(65536, 0xa5);
    record(bytes, payload, true, 1, 0, 65536);
    TempPcap file(bytes);
    PcapSource source(file.path);
    source.open();
    RawFrame frame;
    REQUIRE(source.receive(frame));
    CHECK(frame.data == payload);
}

TEST_CASE("PCAP rejects out-of-range timestamp fractions", "[pcap]") {
    for (const bool nanos : {false, true}) {
        auto bytes = file_header(true, nanos);
        record(bytes, {1}, true, 1, nanos ? 1000000000 : 1000000);
        expect_bad_record(bytes);
    }
}

TEST_CASE("PCAP timestamps support seconds beyond signed 32-bit range", "[pcap]") {
    auto bytes = file_header(true, true);
    record(bytes, {1}, true, 0xffffffff, 999999999);
    TempPcap file(bytes);
    PcapSource source(file.path);
    source.open();
    RawFrame frame;
    REQUIRE(source.receive(frame));
    CHECK(frame.timestamp.time_since_epoch() ==
          std::chrono::seconds{4294967295LL} + std::chrono::nanoseconds{999999999});
}

TEST_CASE("PCAP accepts zero snaplen as no snapshot limit", "[pcap]") {
    auto bytes = file_header(true, false, 0);
    record(bytes, {0xde, 0xad, 0xbe, 0xef}, true, 1, 0, 4);
    record(bytes, {0x42}, true, 2, 0, 1);
    TempPcap file(bytes);
    PcapSource source(file.path);
    source.open();
    RawFrame frame;
    REQUIRE(source.receive(frame));
    CHECK(frame.data == Bytes{0xde, 0xad, 0xbe, 0xef});
    CHECK(frame.original_length == 4);
    REQUIRE(source.receive(frame));
    CHECK(frame.data == Bytes{0x42});
    CHECK_FALSE(source.receive(frame));
}

TEST_CASE("PCAP refuses a packet above 65536 bytes even with zero snaplen", "[pcap]") {
    auto bytes = file_header(true, false, 0);
    const Bytes payload(65537, 0xa5);
    record(bytes, payload, true, 1, 0, 65537);
    expect_bad_record(bytes);
}

TEST_CASE("PCAP rejects unsupported versions", "[pcap]") {
    auto bytes = file_header();
    SECTION("old version") { bytes[6] = 3; }
    SECTION("unknown minor version") { bytes[6] = 5; }
    TempPcap file(bytes);
    PcapSource source(file.path);
    CHECK_THROWS_AS(source.open(), std::runtime_error);
    RawFrame frame;
    CHECK_THROWS_AS(source.receive(frame), std::logic_error);
}

TEST_CASE("PCAP errors contain the file name once", "[pcap]") {
    const auto check_error = [](PcapSource& source, const std::string& expected) {
        try {
            source.open();
            RawFrame frame;
            source.receive(frame);
            FAIL("expected std::runtime_error");
        } catch (const std::runtime_error& error) {
            CHECK(error.what() == expected);
        }
    };
    auto bytes = file_header();
    SECTION("wrong magic number") {
        bytes[0] = 0;
        TempPcap file(bytes);
        PcapSource source(file.path);
        check_error(source, file.path + ": invalid PCAP magic number");
    }
    SECTION("broken record") {
        bytes.push_back(0);
        TempPcap file(bytes);
        PcapSource source(file.path);
        check_error(source, file.path + ": truncated PCAP record header");
    }
    SECTION("missing file") {
        std::string path;
        { TempPcap file(bytes); path = file.path; }
        PcapSource source(path);
        check_error(source, path + ": failed to open file");
    }
}

TEST_CASE("PCAP Ethernet data can be passed directly to Decoder", "[pcap]") {
    // Ethernet + IPv4 + UDP, with source port 40000 and destination port 9000.
    const Bytes payload{
        2,0,0,0,0,2, 2,0,0,0,0,1, 0x08,0x00,
        0x45,0,0,28, 0,1,0x40,0, 64,17,0,0,
        192,0,2,1, 198,51,100,2,
        0x9c,0x40,0x23,0x28, 0,8,0,0
    };
    auto bytes = file_header();
    record(bytes, payload);
    TempPcap file(bytes);
    PcapSource source(file.path);
    source.open();
    RawFrame frame;
    REQUIRE(source.receive(frame));
    const auto packet = packetlens::Decoder{}.decode(frame);
    const auto* udp = std::get_if<packetlens::UdpInfo>(&packet.transport);
    REQUIRE(udp);
    CHECK(udp->source_port == 40000);
    CHECK(udp->destination_port == 9000);
    CHECK(udp->length == 8);
}
