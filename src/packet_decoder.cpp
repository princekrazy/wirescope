
#include "packet/packet_decoder.hpp"

#include <iomanip>
#include <sstream>

std::optional<EthernetFrame> decode_ethernet(
    std::span<const uint8_t> packet
) {
    // An Ethernet header must contain at least 14 bytes.
    if (packet.size() < 14) {
        return std::nullopt;
    }

    EthernetFrame frame;

    // Extract destination MAC (bytes 0-5).
    for (int i = 0; i < 6; i++) {
        frame.header.destination_mac[i] = packet[i];
    }

    // Extract source MAC (bytes 6-11).
    for (int i = 0; i < 6; i++) {
        frame.header.source_mac[i] = packet[i + 6];
    }

    // Extract EtherType (bytes 12-13).
    // Ethernet stores multi-byte values in big-endian order.
    frame.header.ether_type =
        (static_cast<uint16_t>(packet[12]) << 8) |
        static_cast<uint16_t>(packet[13]);

    // Identify the payload protocol.
    switch (frame.header.ether_type) {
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
