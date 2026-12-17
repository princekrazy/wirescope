#pragma once

#include <array>
#include <cstdint>
#include <cstddef>
#include <string>

struct EthernetHeader {
    std::array<uint8_t, 6> destination_mac;
    std::array<uint8_t, 6> source_mac;

    uint16_t ether_type;

    std::size_t header_length = 14;
    uint16_t vlan_id = 0;
};

struct EthernetFrame {
    EthernetHeader header;
    std::string protocol;
};