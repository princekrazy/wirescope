
#include "packet/traffic_stats.hpp"
#include "packet/ipv4_decoder.hpp"
#include <iostream>
#include <iomanip>

void TrafficStats::record_packet(
    const IPv4Packet& packet,
    std::size_t packet_size
) {
    total_packets++;
    total_bytes += packet_size;

    // Count packets by protocol.
    switch (packet.header.protocol) {
        case 6:
            tcp_packets++;
            break;

        case 17:
            udp_packets++;
            break;

        case 1:
            icmp_packets++;
            break;

        default:
            other_packets++;
            break;
    }

    // Track packets from each source IP.
    std::string source_ip =
        format_ip(packet.header.source_ip);

    source_ip_counts[source_ip]++;
}

void TrafficStats::print_report() const {

    std::cout << "\n====================================\n";
    std::cout << "          TRAFFIC STATISTICS\n";
    std::cout << "====================================\n";

    std::cout << "Total Packets: " << total_packets << "\n";

    std::cout << "Total Bytes: " << total_bytes << " bytes\n";

    std::cout << "\nProtocol Breakdown\n";
    std::cout << "------------------------------\n";

    std::cout << "TCP:  " << tcp_packets << "\n";
    std::cout << "UDP:  " << udp_packets << "\n";
    std::cout << "ICMP: " << icmp_packets << "\n";
    std::cout << "Other: " << other_packets << "\n";

    std::cout << "\nSource IP Addresses\n";
    std::cout << "------------------------------\n";

    for (const auto& [ip, count] : source_ip_counts) {
        std::cout << ip << ": "
                  << count << " packets\n";
    }

    std::cout << "====================================\n";
}
