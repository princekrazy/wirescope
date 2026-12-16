
#include <iostream>
#include <vector>
#include <cstdint>

#include "packet/packet_decoder.hpp"
#include "packet/ipv4_decoder.hpp"

int main() {

    std::cout << "====================================\n";
    std::cout << "          WireScope v1.0\n";
    std::cout << "====================================\n\n";

    // Ethernet header + IPv4 packet.
    std::vector<uint8_t> packet = {

        // Ethernet destination MAC
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,

        // Ethernet source MAC
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,

        // EtherType: IPv4
        0x08, 0x00,

        // IPv4 Header (20 bytes)
        0x45, 0x00,             // Version, IHL, DSCP
        0x00, 0x28,             // Total length: 40
        0x12, 0x34,             // Identification
        0x00, 0x00,             // Flags and fragment offset
        0x40,                   // TTL: 64
        0x06,                   // Protocol: TCP
        0x00, 0x00,             // Header checksum (not validated)

        // Source IP: 192.168.1.10
        192, 168, 1, 10,

        // Destination IP: 8.8.8.8
        8, 8, 8, 8,

        // Sample transport payload (20 bytes)
        0x00, 0x50, 0x01, 0xBB,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00,
        0x50, 0x02, 0x20, 0x00,
        0x00, 0x00, 0x00, 0x00
    };

    // Step 1: Decode Ethernet.
    auto ethernet = decode_ethernet(packet);

    if (!ethernet) {
        std::cout << "Invalid Ethernet frame!\n";
        return 1;
    }

    std::cout << "Ethernet Frame Decoded\n";
    std::cout << "Source MAC: "
              << format_mac(ethernet->header.source_mac)
              << "\n";

    std::cout << "Destination MAC: "
              << format_mac(ethernet->header.destination_mac)
              << "\n";

    std::cout << "EtherType: 0x"
              << std::hex
              << ethernet->header.ether_type
              << std::dec << "\n\n";

    // Step 2: Decode IPv4 payload.
    if (ethernet->header.ether_type != 0x0800) {
        std::cout << "Not an IPv4 packet.\n";
        return 0;
    }

    // Skip the 14-byte Ethernet header.
    auto ipv4_data = std::span<const uint8_t>(packet).subspan(14);

    auto ipv4 = decode_ipv4(ipv4_data);

    if (!ipv4) {
        std::cout << "Invalid IPv4 packet!\n";
        return 1;
    }

    std::cout << "IPv4 Packet Decoded\n\n";

    std::cout << "Source IP:       "
              << format_ip(ipv4->header.source_ip)
              << "\n";

    std::cout << "Destination IP:  "
              << format_ip(ipv4->header.destination_ip)
              << "\n";

    std::cout << "IP Version:      "
              << static_cast<int>(ipv4->header.version)
              << "\n";

    std::cout << "Header Length:   "
              << static_cast<int>(ipv4->header.header_length)
              << " bytes\n";

    std::cout << "Total Length:    "
              << ipv4->header.total_length
              << " bytes\n";

    std::cout << "Identification:  0x"
              << std::hex
              << ipv4->header.identification
              << std::dec << "\n";

    std::cout << "TTL:             "
              << static_cast<int>(ipv4->header.ttl)
              << "\n";

    std::cout << "Protocol:        "
              << ipv4->protocol_name
              << "\n";

    return 0;
}
