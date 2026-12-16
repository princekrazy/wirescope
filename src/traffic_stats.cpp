
#include "packet/traffic_stats.hpp"
#include "packet/ipv4_decoder.hpp"

#include <iostream>
#include <iomanip>
#include <vector>
#include <algorithm>

TrafficStats::TrafficStats() {
    start_time = std::chrono::steady_clock::now();
}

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

    // Track source IP addresses.
    std::string source_ip =
        format_ip(packet.header.source_ip);

    source_ip_counts[source_ip]++;
}

void TrafficStats::print_report() const {

    // Calculate elapsed time.
    auto end_time = std::chrono::steady_clock::now();

    double elapsed_seconds =
        std::chrono::duration<double>(
            end_time - start_time
        ).count();

    // Prevent division by zero.
    if (elapsed_seconds <= 0.0) {
        elapsed_seconds = 0.000001;
    }

    double packets_per_second =
        total_packets / elapsed_seconds;

    double bytes_per_second =
        total_bytes / elapsed_seconds;

    double megabits_per_second =
        (bytes_per_second * 8.0) / 1'000'000.0;

    // Calculate protocol percentages.
    auto percentage = [this](std::size_t count) {
        if (total_packets == 0) {
            return 0.0;
        }

        return (static_cast<double>(count) /
                total_packets) * 100.0;
    };

    std::cout << "\n====================================\n";
    std::cout << "          TRAFFIC STATISTICS\n";
    std::cout << "====================================\n";

    std::cout << std::fixed << std::setprecision(2);

    std::cout << "Total Packets: " << total_packets << "\n";
    std::cout << "Total Bytes: " << total_bytes << " bytes\n";

    std::cout << "\nPerformance\n";
    std::cout << "------------------------------\n";

    std::cout << "Elapsed Time: "
              << elapsed_seconds << " seconds\n";

    std::cout << "Packets/sec: "
              << packets_per_second << "\n";

    std::cout << "Bandwidth: "
              << megabits_per_second << " Mbps\n";

    std::cout << "\nProtocol Breakdown\n";
    std::cout << "------------------------------\n";

    std::cout << "TCP:  " << tcp_packets
              << " (" << percentage(tcp_packets) << "%)\n";

    std::cout << "UDP:  " << udp_packets
              << " (" << percentage(udp_packets) << "%)\n";

    std::cout << "ICMP: " << icmp_packets
              << " (" << percentage(icmp_packets) << "%)\n";

    std::cout << "Other: " << other_packets
              << " (" << percentage(other_packets) << "%)\n";

    // Sort source IP addresses by packet count.
    std::vector<std::pair<std::string, std::size_t>> ranked_ips(
        source_ip_counts.begin(),
        source_ip_counts.end()
    );

    std::sort(
        ranked_ips.begin(),
        ranked_ips.end(),
        [](const auto& a, const auto& b) {
            return a.second > b.second;
        }
    );

    std::cout << "\nTop Source IP Addresses\n";
    std::cout << "------------------------------\n";

    for (std::size_t i = 0;
         i < ranked_ips.size() && i < 5;
         i++) {

        std::cout << i + 1 << ". "
                  << ranked_ips[i].first << " - "
                  << ranked_ips[i].second
                  << " packets\n";
    }

    std::cout << "====================================\n";
}
