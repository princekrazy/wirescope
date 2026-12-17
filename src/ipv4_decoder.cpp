
#include "packet/ipv4_decoder.hpp"

#include <sstream>
#include <stdexcept>

namespace {

// Read a 16-bit big-endian integer safely.
uint16_t read_uint16(
    std::span<const uint8_t> data,
    size_t offset
) {
    return (
        static_cast<uint16_t>(data[offset]) << 8
    ) | static_cast<uint16_t>(data[offset + 1]);
}

}

std::optional<IPv4Packet> decode_ipv4(
    std::span<const uint8_t> packet
) {
    // Minimum IPv4 header size.
    if (packet.size() < 20) {
        return std::nullopt;
    }

    IPv4Packet result;

    // Extract version and header length.
    result.header.version = packet[0] >> 4;

    result.header.header_length =
        (packet[0] & 0x0F) * 4;

    // Validate IPv4 version.
    if (result.header.version != 4) {
        return std::nullopt;
    }

    // Header length must be at least 20 bytes.
    if (result.header.header_length < 20) {
        return std::nullopt;
    }

    // Ensure all header bytes are available.
    if (packet.size() < result.header.header_length) {
        return std::nullopt;
    }

    // Extract total length.
    result.header.total_length =
        read_uint16(packet, 2);

    // Validate total length.
    if (result.header.total_length <
        result.header.header_length) {
        return std::nullopt;
    }

    if (result.header.total_length > packet.size()) {
        return std::nullopt;
    }

    // Extract identification.
    result.header.identification =
        read_uint16(packet, 4);

    // Extract fragmentation flags and offset.
    // Extract fragmentation flags and offset.
uint16_t fragment_field = read_uint16(packet, 6);

// The highest bit is reserved and must be zero.
if ((fragment_field & 0x8000) != 0) {
    return std::nullopt;
}

result.header.dont_fragment =
    (fragment_field & 0x4000) != 0;

result.header.more_fragments =
    (fragment_field & 0x2000) != 0;

result.header.fragment_offset =
    fragment_field & 0x1FFF;

    // Extract TTL and protocol.
    result.header.ttl = packet[8];
    result.header.protocol = packet[9];

    // Extract source IP.
    for (size_t i = 0; i < 4; i++) {
        result.header.source_ip[i] = packet[12 + i];
    }

    // Extract destination IP.
    for (size_t i = 0; i < 4; i++) {
        result.header.destination_ip[i] = packet[16 + i];
    }

    // Identify transport protocol.
    switch (result.header.protocol) {
        case 1:
            result.protocol_name = "ICMP";
            break;

        case 6:
            result.protocol_name = "TCP";
            break;

        case 17:
            result.protocol_name = "UDP";
            break;

        default:
            result.protocol_name = "Other";
            break;
    }

    return result;
}

std::string format_ip(
    const std::array<uint8_t, 4>& ip
) {
    std::ostringstream output;

    for (size_t i = 0; i < ip.size(); i++) {
        if (i > 0) {
            output << ".";
        }

        output << static_cast<int>(ip[i]);
    }

    return output.str();
}
