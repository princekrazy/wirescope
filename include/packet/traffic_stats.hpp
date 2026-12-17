
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <chrono>
#include <vector>

#include "ipv4.hpp"

struct TrafficSnapshot {
    std::size_t total_packets;
    std::size_t total_bytes;

    std::size_t tcp_packets;
    std::size_t udp_packets;
    std::size_t icmp_packets;
    std::size_t other_packets;
    std::size_t vlan_packets;
std::map<uint16_t, std::size_t> vlan_counts;

    double packets_per_second;
    double megabits_per_second;

    std::vector<std::pair<std::string, std::size_t>> top_sources;
};

class TrafficStats {
private:
    std::size_t total_packets = 0;
    std::size_t total_bytes = 0;
    std::size_t vlan_packets = 0;
std::map<uint16_t, std::size_t> vlan_counts;

    std::size_t tcp_packets = 0;
    std::size_t udp_packets = 0;
    std::size_t icmp_packets = 0;
    std::size_t other_packets = 0;

    std::map<std::string, std::size_t> source_ip_counts;

    std::chrono::steady_clock::time_point start_time;

public:
    TrafficStats();

    void record_packet(
        const IPv4Packet& packet,
        std::size_t packet_size,
        uint16_t vlan_id = 0
    );

    TrafficSnapshot get_snapshot() const;

    void print_report() const;
};
