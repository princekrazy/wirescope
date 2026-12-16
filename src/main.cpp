
#include <iostream>
#include <vector>
#include <cstdint>
#include <span>

#include "packet/packet_decoder.hpp"
#include "packet/ipv4_decoder.hpp"
#include "packet/transport_decoder.hpp"
#include "packet/traffic_stats.hpp"

int main() {

    std::cout << "====================================\n";
    std::cout << "          WireScope v1.0\n";
    std::cout << "====================================\n\n";

    // Create three sample network packets.
    std::vector<std::vector<uint8_t>> packets = {

        // Packet 1: TCP - 192.168.1.10 -> 8.8.8.8
        {
            // Ethernet header
            0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x08, 0x00,

            // IPv4 header
            0x45, 0x00, 0x00, 0x28,
            0x12, 0x34, 0x00, 0x00,
            0x40, 0x06, 0x00, 0x00,
            192, 168, 1, 10,
            8, 8, 8, 8,

            // TCP header
            0xC0, 0x00, 0x01, 0xBB,
            0x00, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x00,
            0x50, 0x02, 0x20, 0x00,
            0x00, 0x00, 0x00, 0x00
        },

        // Packet 2: UDP - 192.168.1.20 -> 8.8.8.8
        {
            // Ethernet header
            0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x08, 0x00,

            // IPv4 header
            0x45, 0x00, 0x00, 0x1C,
            0x12, 0x35, 0x00, 0x00,
            0x40, 0x11, 0x00, 0x00,
            192, 168, 1, 20,
            8, 8, 8, 8,

            // UDP header
            0xC0, 0x01, 0x00, 0x35,
            0x00, 0x08, 0x00, 0x00
        },

        // Packet 3: UDP - 192.168.1.10 -> 1.1.1.1
        {
            // Ethernet header
            0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x08, 0x00,

            // IPv4 header
            0x45, 0x00, 0x00, 0x1C,
            0x12, 0x36, 0x00, 0x00,
            0x40, 0x11, 0x00, 0x00,
            192, 168, 1, 10,
            1, 1, 1, 1,

            // UDP header
            0xC0, 0x02, 0x00, 0x35,
            0x00, 0x08, 0x00, 0x00
        }
    };

    TrafficStats stats;

    std::cout << "Processing " << packets.size()
              << " packets...\n\n";

    // Process every packet.
    for (std::size_t i = 0; i < packets.size(); i++) {

        const auto& packet = packets[i];

        std::cout << "Packet #" << i + 1 << "\n";

        // Decode Ethernet.
        auto ethernet = decode_ethernet(packet);

        if (!ethernet) {
            std::cout << "Invalid Ethernet frame. Skipping.\n\n";
            continue;
        }

        if (ethernet->header.ether_type != 0x0800) {
            std::cout << "Not an IPv4 packet. Skipping.\n\n";
            continue;
        }

        // Extract IPv4 payload.
        auto ipv4_data =
            std::span<const uint8_t>(packet).subspan(14);

        auto ipv4 = decode_ipv4(ipv4_data);

        if (!ipv4) {
            std::cout << "Invalid IPv4 packet. Skipping.\n\n";
            continue;
        }

        // Extract transport-layer payload.
        auto transport_data = ipv4_data.subspan(
            ipv4->header.header_length,
            ipv4->header.total_length - ipv4->header.header_length
        );

        // Validate TCP or UDP headers before recording.
        if (ipv4->header.protocol == 6) {

            auto tcp = decode_tcp(transport_data);

            if (!tcp) {
                std::cout << "Invalid TCP packet. Skipping.\n\n";
                continue;
            }

        } else if (ipv4->header.protocol == 17) {

            auto udp = decode_udp(transport_data);

            if (!udp) {
                std::cout << "Invalid UDP packet. Skipping.\n\n";
                continue;
            }
        }

        // Record successfully decoded packet.
        stats.record_packet(*ipv4, packet.size());

        std::cout << "Protocol: "
                  << ipv4->protocol_name << "\n";

        std::cout << "Source: "
                  << format_ip(ipv4->header.source_ip) << "\n";

        std::cout << "Destination: "
                  << format_ip(ipv4->header.destination_ip) << "\n";

        std::cout << "Packet Size: "
                  << packet.size() << " bytes\n\n";
    }

    // Display final statistics.
    stats.print_report();

    return 0;
}
