
#include "packet/ipv6_decoder.hpp"

#include <sstream>
#include <iomanip>

std::optional<IPv6Packet> decode_ipv6(
    std::span<const uint8_t> packet
) {
    constexpr std::size_t IPV6_HEADER_SIZE = 40;
    constexpr std::size_t MAX_EXTENSION_HEADERS = 16;

    if (packet.size() < IPV6_HEADER_SIZE) {
        return std::nullopt;
    }

    uint8_t version = (packet[0] >> 4) & 0x0F;

    if (version != 6) {
        return std::nullopt;
    }

    uint16_t payload_length =
        (static_cast<uint16_t>(packet[4]) << 8) |
        packet[5];

    if (payload_length > packet.size() - IPV6_HEADER_SIZE) {
        return std::nullopt;
    }

    IPv6Packet result{};

    result.header.version = version;
    result.header.payload_length = payload_length;
    result.header.next_header = packet[6];
    result.header.hop_limit = packet[7];

    for (std::size_t i = 0; i < 16; ++i) {
        result.header.source_ip[i] = packet[8 + i];
        result.header.destination_ip[i] = packet[24 + i];
    }

    // Restrict decoding to the declared IPv6 packet.
    const std::size_t packet_end =
        IPV6_HEADER_SIZE + payload_length;

    std::size_t offset = IPV6_HEADER_SIZE;
    uint8_t next_header = result.header.next_header;

    while (true) {

        // Hop-by-Hop, Routing, and Destination Options.
        if (next_header == 0 ||
            next_header == 43 ||
            next_header == 60) {

            if (packet_end - offset < 2) {
                return std::nullopt;
            }

            uint8_t following_header = packet[offset];

            std::size_t extension_length =
                (static_cast<std::size_t>(packet[offset + 1]) + 1) * 8;

            if (extension_length > packet_end - offset) {
                return std::nullopt;
            }

            offset += extension_length;
            next_header = following_header;
        }

        // Fragment header.
        else if (next_header == 44) {

            if (packet_end - offset < 8) {
                return std::nullopt;
            }

            // IPv6 packets must not contain multiple Fragment headers.
            if (result.is_fragment) {
                return std::nullopt;
            }

            uint8_t following_header = packet[offset];

            uint16_t fragment_field =
                (static_cast<uint16_t>(packet[offset + 2]) << 8) |
                packet[offset + 3];

            // Bits 1 and 2 are reserved and must be zero.
            if ((fragment_field & 0x0006) != 0) {
                return std::nullopt;
            }

            result.is_fragment = true;

            // The 13-bit fragment offset is measured in 8-byte units.
            // Convert it to bytes for easier interpretation.
            result.fragment_offset =
                static_cast<std::size_t>(
                    (fragment_field & 0xFFF8) >> 3
                ) * 8;

            // Lowest bit indicates whether more fragments follow.
            result.more_fragments =
                (fragment_field & 0x0001) != 0;

            // Four-byte fragment identification.
            result.fragment_identification =
                (static_cast<uint32_t>(packet[offset + 4]) << 24) |
                (static_cast<uint32_t>(packet[offset + 5]) << 16) |
                (static_cast<uint32_t>(packet[offset + 6]) << 8) |
                static_cast<uint32_t>(packet[offset + 7]);

            offset += 8;
            next_header = following_header;
        }

        // Authentication Header.
        else if (next_header == 51) {

            if (packet_end - offset < 2) {
                return std::nullopt;
            }

            uint8_t following_header = packet[offset];

            std::size_t extension_length =
                (static_cast<std::size_t>(packet[offset + 1]) + 2) * 4;

            if (extension_length > packet_end - offset) {
                return std::nullopt;
            }

            offset += extension_length;
            next_header = following_header;
        }

        // No Next Header.
        else if (next_header == 59) {
            result.protocol_name = "No Next Header";
            break;
        }

        // ESP is encrypted; we cannot inspect its inner protocol.
        else if (next_header == 50) {
            result.protocol_name = "ESP";
            break;
        }

        // TCP, UDP, ICMPv6, or another final protocol.
        else {
            switch (next_header) {
                case 6:
                    result.protocol_name = "TCP";
                    break;

                case 17:
                    result.protocol_name = "UDP";
                    break;

                case 58:
                    result.protocol_name = "ICMPv6";
                    break;

                default:
                    result.protocol_name = "Other";
                    break;
            }

            break;
        }

        ++result.extension_header_count;

        if (result.extension_header_count > MAX_EXTENSION_HEADERS) {
            return std::nullopt;
        }
    }

    result.transport_protocol = next_header;
    result.transport_offset = offset;

    return result;
}

std::string format_ipv6(
    const std::array<uint8_t, 16>& ip
) {
    std::ostringstream output;

    output << std::hex << std::setfill('0');

    for (std::size_t i = 0; i < 16; i += 2) {
        uint16_t group =
            (static_cast<uint16_t>(ip[i]) << 8) |
            ip[i + 1];

        output << std::setw(4) << group;

        if (i < 14) {
            output << ":";
        }
    }

    return output.str();
}
