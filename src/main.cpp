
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

    // Sample Ethernet + IPv4 + UDP packet.
    std::vector<uint8_t> packet = {

        // Ethernet header (14 bytes)
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x08, 0x00,

        // IPv4 header (20 bytes)
        0x45, 0x00,
        0x00, 0x1C,
        0x12, 0x34,
        0x00, 0x00,
        0x40,
        0x11,
        0x00, 0x00,
        192, 168, 1, 10,
        8, 8, 8, 8,

        // UDP header (8 bytes)
        0xC0, 0x00,
        0x00, 0x35,
        0x00, 0x08,
        0x00, 0x00
    };

    // Initialize traffic statistics.
    TrafficStats stats;

    // Decode Ethernet.
    auto ethernet = decode_ethernet(packet);

    if (!ethernet) {
        std::cout << "Invalid Ethernet frame!\n";
        return 1;
    }

    std::cout << "Ethernet: " << ethernet->protocol << "\n";

    // Extract IPv4 payload.
    auto ipv4_data =
        std::span<const uint8_t>(packet).subspan(14);

    auto ipv4 = decode_ipv4(ipv4_data);

    if (!ipv4) {
        std::cout << "Invalid IPv4 packet!\n";
        return 1;
    }

    std::cout << "Source IP: "
              << format_ip(ipv4->header.source_ip) << "\n";

    std::cout << "Destination IP: "
              << format_ip(ipv4->header.destination_ip) << "\n";

    std::cout << "TTL: "
              << static_cast<int>(ipv4->header.ttl) << "\n";

    // Record this packet in our statistics.
    stats.record_packet(*ipv4, packet.size());

    // Extract transport-layer payload.
    auto transport_data = ipv4_data.subspan(
        ipv4->header.header_length,
        ipv4->header.total_length - ipv4->header.header_length
    );

    std::cout << "\nTransport Layer\n";

    if (ipv4->header.protocol == 6) {

        auto tcp = decode_tcp(transport_data);

        if (!tcp) {
            std::cout << "Invalid TCP packet!\n";
            return 1;
        }

        std::cout << "Protocol: TCP\n";
        std::cout << "Source Port: "
                  << tcp->source_port << "\n";

        std::cout << "Destination Port: "
                  << tcp->destination_port << "\n";

        std::cout << "Sequence Number: "
                  << tcp->sequence_number << "\n";

        std::cout << "Acknowledgment Number: "
                  << tcp->acknowledgment_number << "\n";

        std::cout << "TCP Header Length: "
                  << static_cast<int>(tcp->header_length)
                  << " bytes\n";

        std::cout << "Flags: ";

        if (tcp->syn) std::cout << "SYN ";
        if (tcp->ack) std::cout << "ACK ";
        if (tcp->fin) std::cout << "FIN ";
        if (tcp->rst) std::cout << "RST ";
        if (tcp->psh) std::cout << "PSH ";
        if (tcp->urg) std::cout << "URG ";

        std::cout << "\n";
    }

    else if (ipv4->header.protocol == 17) {

        auto udp = decode_udp(transport_data);

        if (!udp) {
            std::cout << "Invalid UDP packet!\n";
            return 1;
        }

        std::cout << "Protocol: UDP\n";
        std::cout << "Source Port: "
                  << udp->source_port << "\n";

        std::cout << "Destination Port: "
                  << udp->destination_port << "\n";

        std::cout << "UDP Length: "
                  << udp->length << " bytes\n";

        std::cout << "Checksum: "
                  << udp->checksum << "\n";
    }

    else {
        std::cout << "Protocol: "
                  << ipv4->protocol_name << "\n";
    }

    // Display traffic statistics.
    stats.print_report();

    return 0;
}
