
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

    switch (packet.header.protocol) {
        case 6: tcp_packets++; break;
        case 17: udp_packets++; break;
        case 1: icmp_packets++; break;
        default: other_packets++; break;
    }

    std::string source_ip =
        format_ip(packet.header.source_ip);

    source_ip_counts[source_ip]++;
}

TrafficSnapshot TrafficStats::get_snapshot() const {
    auto now = std::chrono::steady_clock::now();

    double elapsed_seconds =
        std::chrono::duration<double>(
            now - start_time
        ).count();

    if (elapsed_seconds <= 0.0) {
        elapsed_seconds = 0.000001;
    }

    double bytes_per_second =
        static_cast<double>(total_bytes) / elapsed_seconds;

    TrafficSnapshot snapshot{
        total_packets,
        total_bytes,
        tcp_packets,
        udp_packets,
        icmp_packets,
        other_packets,
        static_cast<double>(total_packets) / elapsed_seconds,
        (bytes_per_second * 8.0) / 1'000'000.0,
        {}
    };

    for (const auto& entry : source_ip_counts) {
        snapshot.top_sources.push_back(entry);
    }

    std::sort(
        snapshot.top_sources.begin(),
        snapshot.top_sources.end(),
        [](const auto& a, const auto& b) {
            return a.second > b.second;
        }
    );

    if (snapshot.top_sources.size() > 5) {
        snapshot.top_sources.resize(5);
    }

    return snapshot;
}

void TrafficStats::print_report() const {
    auto snapshot = get_snapshot();

    std::cout << "\n========== TRAFFIC REPORT ==========\n";

    std::cout << "Total packets: "
              << snapshot.total_packets << "\n";

    std::cout << "Total bytes: "
              << snapshot.total_bytes << "\n";

    std::cout << "Packets/sec: "
              << std::fixed << std::setprecision(2)
              << snapshot.packets_per_second << "\n";

    std::cout << "Average throughput: "
              << snapshot.megabits_per_second << " Mbps\n";

    std::cout << "\nProtocol breakdown:\n";

    std::cout << "TCP:  " << snapshot.tcp_packets << "\n";
    std::cout << "UDP:  " << snapshot.udp_packets << "\n";
    std::cout << "ICMP: " << snapshot.icmp_packets << "\n";
    std::cout << "Other: " << snapshot.other_packets << "\n";

    std::cout << "\nTop source IPs:\n";

    for (const auto& [ip, count] : snapshot.top_sources) {
        std::cout << ip << " : " << count << " packets\n";
    }

    std::cout << "====================================\n";
}
