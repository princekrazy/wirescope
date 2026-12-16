
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <chrono>

#include "ipv4.hpp"

class TrafficStats {
private:
    std::size_t total_packets = 0;
    std::size_t total_bytes = 0;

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
        std::size_t packet_size
    );

    void print_report() const;
};
