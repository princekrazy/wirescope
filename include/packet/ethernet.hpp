
#pragma once

#include <array>
#include <cstdint>
#include <string>

struct EthernetHeader {
    std::array<uint8_t, 6> destination_mac;
    std::array<uint8_t, 6> source_mac;
    uint16_t ether_type;
};

struct EthernetFrame {
    EthernetHeader header;
    std::string protocol;
};
