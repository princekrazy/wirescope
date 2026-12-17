
#include "packet/packet_decoder.hpp"

#include <iomanip>
#include <sstream>

namespace {

// Read a 16-bit big-endian value.
uint16_t read_uint16(
    std::span<const uint8_t> packet,
    std::size_t offset
) {
    return (static_cast<uint16_t>(packet[offset]) << 8) |
           packet[offset + 1];
}

// Check whether an EtherType identifies a VLAN tag.
bool is_vlan_ether_type(uint16_t ether_type) {
    return ether_type == 0x8100 || ether_type == 0x88A8;
}

}

std::optional<EthernetFrame> decode_ethernet(
    std::span<const uint8_t> packet
) {
    // Minimum Ethernet header: 14 bytes.
    if (packet.size() < 14) {
        return std::nullopt;
    }

    EthernetFrame frame{};

    // Extract destination and source MAC addresses.
    for (std::size_t i = 0; i < 6; i++) {
        frame.header.destination_mac[i] = packet[i];
        frame.header.source_mac[i] = packet[i + 6];
    }

    // Read the initial EtherType.
    uint16_t ether_type = read_uint16(packet, 12);

    // The initial Ethernet header ends at byte 14.
    std::size_t offset = 14;

    // Decode every VLAN tag in the stack.
    while (is_vlan_ether_type(ether_type)) {

        // Each VLAN tag requires:
        // 2 bytes for TCI + 2 bytes for the encapsulated EtherType.
        if (packet.size() < offset + 4) {
            return std::nullopt;
        }

        uint16_t vlan_tci = read_uint16(packet, offset);

        // Extract the 12-bit VLAN ID.
        uint16_t vlan_id = vlan_tci & 0x0FFF;

        frame.header.vlan_ids.push_back(vlan_id);

        // Preserve the outermost VLAN ID for compatibility.
        if (frame.header.vlan_ids.size() == 1) {
            frame.header.vlan_id = vlan_id;
        }

        frame.header.is_vlan_tagged = true;

        // Read the EtherType inside this VLAN tag.
        ether_type = read_uint16(packet, offset + 2);

        // Move past this VLAN tag.
        offset += 4;
    }

    frame.header.ether_type = ether_type;
    frame.header.header_length = offset;

    // Identify the encapsulated protocol.
    switch (ether_type) {
        case 0x0800:
            frame.protocol = "IPv4";
            break;

        case 0x86DD:
            frame.protocol = "IPv6";
            break;

        case 0x0806:
            frame.protocol = "ARP";
            break;

        default:
            frame.protocol = "Unknown";
            break;
    }

    return frame;
}

std::string format_mac(
    const std::array<uint8_t, 6>& mac
) {
    std::ostringstream output;

    output << std::hex
           << std::uppercase
           << std::setfill('0');

    for (std::size_t i = 0; i < mac.size(); i++) {
        if (i > 0) {
            output << ":";
        }

        output << std::setw(2)
               << static_cast<int>(mac[i]);
    }

    return output.str();
}
