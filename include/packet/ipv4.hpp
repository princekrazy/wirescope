
#pragma once

#include <cstdint>
#include <array>
#include <string>

struct IPv4Header {
    uint8_t version;
    uint8_t header_length;

    uint16_t total_length;
    uint16_t identification;

    uint8_t ttl;
    uint8_t protocol;

    std::array<uint8_t, 4> source_ip;
    std::array<uint8_t, 4> destination_ip;
};

struct IPv4Packet {
    IPv4Header header;
    std::string protocol_name;
};
