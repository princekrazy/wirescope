
#include "packet/transport_decoder.hpp"

namespace {

// Read a 16-bit big-endian value.
uint16_t read_uint16(
    std::span<const uint8_t> data,
    size_t offset
) {
    return (
        static_cast<uint16_t>(data[offset]) << 8
    ) | static_cast<uint16_t>(data[offset + 1]);
}

// Read a 32-bit big-endian value.
uint32_t read_uint32(
    std::span<const uint8_t> data,
    size_t offset
) {
    return (
        static_cast<uint32_t>(data[offset]) << 24
    ) | (
        static_cast<uint32_t>(data[offset + 1]) << 16
    ) | (
        static_cast<uint32_t>(data[offset + 2]) << 8
    ) | static_cast<uint32_t>(data[offset + 3]);
}

}

// Decode TCP.
std::optional<TCPHeader> decode_tcp(
    std::span<const uint8_t> packet
) {
    // Minimum TCP header is 20 bytes.
    if (packet.size() < 20) {
        return std::nullopt;
    }

    TCPHeader header{};

    header.source_port = read_uint16(packet, 0);
    header.destination_port = read_uint16(packet, 2);

    header.sequence_number = read_uint32(packet, 4);
    header.acknowledgment_number = read_uint32(packet, 8);

    // The upper 4 bits represent the TCP header length.
    header.header_length = (packet[12] >> 4) * 4;

    if (header.header_length < 20 ||
        header.header_length > packet.size()) {
        return std::nullopt;
    }

    // TCP flags are stored in byte 13.
    uint8_t flags = packet[13];

    header.fin = flags & 0x01;
    header.syn = flags & 0x02;
    header.rst = flags & 0x04;
    header.psh = flags & 0x08;
    header.ack = flags & 0x10;
    header.urg = flags & 0x20;

    return header;
}

// Decode UDP.
std::optional<UDPHeader> decode_udp(
    std::span<const uint8_t> packet
) {
    // UDP header is exactly 8 bytes.
    if (packet.size() < 8) {
        return std::nullopt;
    }

    UDPHeader header{};

    header.source_port = read_uint16(packet, 0);
    header.destination_port = read_uint16(packet, 2);

    header.length = read_uint16(packet, 4);
    header.checksum = read_uint16(packet, 6);

    // UDP length includes its own 8-byte header.
    if (header.length < 8 ||
        header.length > packet.size()) {
        return std::nullopt;
    }

    return header;
}
