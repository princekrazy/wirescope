
#include "packet/packet_decoder.hpp"

#include <iomanip>
#include <sstream>
std::optional<EthernetFrame> decode_ethernet(
    std::span<const uint8_t> packet
) {
    if (packet.size() < 14) {
        return std::nullopt;
    }

    EthernetFrame frame{};

    // Destination MAC
    for (int i = 0; i < 6; i++) {
        frame.header.destination_mac[i] = packet[i];
    }

    // Source MAC
    for (int i = 0; i < 6; i++) {
        frame.header.source_mac[i] = packet[i + 6];
    }

    // Initial EtherType
    uint16_t ether_type =
        (static_cast<uint16_t>(packet[12]) << 8) |
        packet[13];

    // Check for VLAN tags (802.1Q or provider bridging)
    if (ether_type == 0x8100 || ether_type == 0x88A8) {

        if (packet.size() < 18) {
            return std::nullopt;
        }

        // VLAN Tag Control Information
        uint16_t vlan_tci =
            (static_cast<uint16_t>(packet[14]) << 8) |
            packet[15];

        // Extract the 12-bit VLAN ID
        frame.header.vlan_id = vlan_tci & 0x0FFF;

        // Read encapsulated EtherType
        ether_type =
            (static_cast<uint16_t>(packet[16]) << 8) |
            packet[17];

        frame.header.header_length = 18;
    }

    frame.header.ether_type = ether_type;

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

    output << std::hex << std::uppercase
           << std::setfill('0');

    for (size_t i = 0; i < mac.size(); i++) {
        if (i > 0) {
            output << ":";
        }

        output << std::setw(2)
               << static_cast<int>(mac[i]);
    }

    return output.str();
}
