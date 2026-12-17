
#pragma once

#include <array>
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

struct EthernetHeader {
    std::array<uint8_t, 6> destination_mac;
    std::array<uint8_t, 6> source_mac;

    uint16_t ether_type;

    std::size_t header_length = 14;

    // All VLAN IDs, ordered from outermost to innermost.
    std::vector<uint16_t> vlan_ids;

    // True when at least one VLAN tag is present.
    bool is_vlan_tagged = false;

    // Convenience field for the outermost VLAN ID.
    uint16_t vlan_id = 0;
};

struct EthernetFrame {
    EthernetHeader header;
    std::string protocol;
};
