
#include "packet/traffic_stats.hpp"
#include "packet/ipv4_decoder.hpp"

#include <iostream>
#include <iomanip>
#include <vector>
#include <algorithm>
#include <set>

TrafficStats::TrafficStats() {
    start_time = std::chrono::steady_clock::now();
}

void TrafficStats::record_packet(
    const IPv4Packet& packet,
    std::size_t packet_size,
    const EthernetHeader& ethernet_header
) {
    // Count the packet once if at least one VLAN tag exists.
    if (ethernet_header.is_vlan_tagged) {
        vlan_packets++;

        // Count each distinct VLAN ID once per packet.
        std::set<uint16_t> counted_vlan_ids;

        for (uint16_t vlan_id : ethernet_header.vlan_ids) {
            if (counted_vlan_ids.insert(vlan_id).second) {
                vlan_counts[vlan_id]++;
            }
        }
    }

    // Count the IPv4 packet exactly once.
    total_packets++;
    total_bytes += packet_size;

    // Track protocol statistics.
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

    TrafficSnapshot snapshot{};

    snapshot.total_packets = total_packets;
    snapshot.total_bytes = total_bytes;

    snapshot.tcp_packets = tcp_packets;
    snapshot.udp_packets = udp_packets;
    snapshot.icmp_packets = icmp_packets;
    snapshot.other_packets = other_packets;

    snapshot.packets_per_second =
        static_cast<double>(total_packets) / elapsed_seconds;

    snapshot.megabits_per_second =
        (bytes_per_second * 8.0) / 1'000'000.0;

    snapshot.vlan_packets = vlan_packets;
    snapshot.vlan_counts = vlan_counts;

    // Copy source IP statistics.
    for (const auto& entry : source_ip_counts) {
        snapshot.top_sources.push_back(entry);
    }

    // Sort source IPs by packet count.
    std::sort(
        snapshot.top_sources.begin(),
        snapshot.top_sources.end(),
        [](const auto& a, const auto& b) {
            return a.second > b.second;
        }
    );

    // Keep only the top five sources.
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

    std::cout << "\nVLAN statistics:\n";

    std::cout << "VLAN-tagged packets: "
              << snapshot.vlan_packets << "\n";

    for (const auto& [vlan_id, count] : snapshot.vlan_counts) {
        std::cout << "VLAN " << vlan_id
                  << ": " << count << " packets\n";
    }

    std::cout << "\nTop source IPs:\n";

    for (const auto& [ip, count] : snapshot.top_sources) {
        std::cout << ip << " : " << count << " packets\n";
    }

    std::cout << "====================================\n";
}
