
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <cstddef>

struct IPv6Header {
    uint8_t version = 6;

    uint16_t payload_length = 0;
    uint8_t next_header = 0;
    uint8_t hop_limit = 0;

    std::array<uint8_t, 16> source_ip{};
    std::array<uint8_t, 16> destination_ip{};
};

struct IPv6Packet {
    IPv6Header header;
    std::string protocol_name;

    // Final protocol after traversing extension headers.
    uint8_t transport_protocol = 0;

    // Offset where the final protocol header begins.
    std::size_t transport_offset = 40;

    // Number of extension headers traversed.
    std::size_t extension_header_count = 0;

    // IPv6 fragmentation information.
    bool is_fragment = false;

    // Fragment offset in bytes, not 8-byte units.
    std::size_t fragment_offset = 0;

    // True when additional fragments follow.
    bool more_fragments = false;

    // Identification shared by fragments of the same packet.
    uint32_t fragment_identification = 0;
};
