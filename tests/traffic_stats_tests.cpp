
#include "packet/traffic_stats.hpp"
#include "packet/ipv4.hpp"
#include "packet/ethernet.hpp"

#include <iostream>
#include <vector>
#include <string>

int passed = 0;
int failed = 0;

void check(bool condition, const std::string& name) {
    if (condition) {
        std::cout << "[PASS] " << name << "\n";
        passed++;
    } else {
        std::cout << "[FAIL] " << name << "\n";
        failed++;
    }
}

IPv4Packet make_ipv4_packet(
    uint8_t protocol,
    std::array<uint8_t, 4> source_ip = {192, 168, 1, 10}
) {
    IPv4Packet packet{};

    packet.header.protocol = protocol;
    packet.header.source_ip = source_ip;

    return packet;
}

EthernetHeader make_ethernet_header(
    std::vector<uint16_t> vlan_ids = {}
) {
    EthernetHeader header{};

    header.vlan_ids = vlan_ids;
    header.is_vlan_tagged = !vlan_ids.empty();

    if (!vlan_ids.empty()) {
        header.vlan_id = vlan_ids[0];
    }

    return header;
}

void test_total_packet_count() {
    TrafficStats stats;

    auto ipv4 = make_ipv4_packet(6);
    auto ethernet = make_ethernet_header();

    stats.record_packet(ipv4, 100, ethernet);
    stats.record_packet(ipv4, 200, ethernet);

    auto snapshot = stats.get_snapshot();

    check(snapshot.total_packets == 2,
          "Total packet count");

    check(snapshot.total_bytes == 300,
          "Total byte count");
}

void test_protocol_counts() {
    TrafficStats stats;

    auto ethernet = make_ethernet_header();

    stats.record_packet(make_ipv4_packet(6), 100, ethernet);
    stats.record_packet(make_ipv4_packet(17), 100, ethernet);
    stats.record_packet(make_ipv4_packet(1), 100, ethernet);
    stats.record_packet(make_ipv4_packet(47), 100, ethernet);

    auto snapshot = stats.get_snapshot();

    check(snapshot.tcp_packets == 1, "TCP packet count");
    check(snapshot.udp_packets == 1, "UDP packet count");
    check(snapshot.icmp_packets == 1, "ICMP packet count");
    check(snapshot.other_packets == 1, "Other packet count");
}

void test_source_ip_tracking() {
    TrafficStats stats;

    auto ethernet = make_ethernet_header();

    stats.record_packet(
        make_ipv4_packet(6, {192, 168, 1, 10}),
        100,
        ethernet
    );

    stats.record_packet(
        make_ipv4_packet(17, {192, 168, 1, 10}),
        100,
        ethernet
    );

    stats.record_packet(
        make_ipv4_packet(6, {10, 0, 0, 5}),
        100,
        ethernet
    );

    auto snapshot = stats.get_snapshot();

    check(snapshot.top_sources.size() == 2,
          "Unique source IP count");

    if (!snapshot.top_sources.empty()) {
        check(snapshot.top_sources[0].first == "192.168.1.10",
              "Most active source IP");

        check(snapshot.top_sources[0].second == 2,
              "Source IP packet frequency");
    }
}

void test_untagged_packets() {
    TrafficStats stats;

    auto ipv4 = make_ipv4_packet(6);
    auto ethernet = make_ethernet_header();

    stats.record_packet(ipv4, 100, ethernet);

    auto snapshot = stats.get_snapshot();

    check(snapshot.total_packets == 1,
          "Untagged packet counted");

    check(snapshot.vlan_packets == 0,
          "Untagged packet not counted as VLAN traffic");

    check(snapshot.vlan_counts.empty(),
          "Untagged packet creates no VLAN entry");
}

void test_vlan_id_zero() {
    TrafficStats stats;

    auto ipv4 = make_ipv4_packet(6);
    auto ethernet = make_ethernet_header({0});

    stats.record_packet(ipv4, 100, ethernet);

    auto snapshot = stats.get_snapshot();

    check(snapshot.vlan_packets == 1,
          "VLAN ID zero packet counted as tagged");

    check(snapshot.vlan_counts.count(0) == 1,
          "VLAN ID zero entry exists");

    check(snapshot.vlan_counts.at(0) == 1,
          "VLAN ID zero packet frequency");
}

void test_qinq_statistics() {
    TrafficStats stats;

    auto ipv4 = make_ipv4_packet(17);
    auto ethernet = make_ethernet_header({100, 200});

    stats.record_packet(ipv4, 150, ethernet);

    auto snapshot = stats.get_snapshot();

    check(snapshot.total_packets == 1,
          "Q-in-Q packet counted once");

    check(snapshot.vlan_packets == 1,
          "Q-in-Q tagged packet counted once");

    check(snapshot.vlan_counts.at(100) == 1,
          "Outer VLAN counted");

    check(snapshot.vlan_counts.at(200) == 1,
          "Inner VLAN counted");
}

void test_duplicate_vlan_ids() {
    TrafficStats stats;

    auto ipv4 = make_ipv4_packet(6);
    auto ethernet = make_ethernet_header({100, 100});

    stats.record_packet(ipv4, 150, ethernet);

    auto snapshot = stats.get_snapshot();

    check(snapshot.total_packets == 1,
          "Duplicate VLAN packet counted once");

    check(snapshot.vlan_packets == 1,
          "Duplicate VLAN tagged packet counted once");

    check(snapshot.vlan_counts.at(100) == 1,
          "Duplicate VLAN ID counted once per packet");
}

int main() {
    std::cout << "\n========== TRAFFIC STATISTICS TESTS ==========\n\n";

    test_total_packet_count();
    test_protocol_counts();
    test_source_ip_tracking();
    test_untagged_packets();
    test_vlan_id_zero();
    test_qinq_statistics();
    test_duplicate_vlan_ids();

    std::cout << "\n==============================================\n";
    std::cout << "Passed: " << passed << "\n";
    std::cout << "Failed: " << failed << "\n";
    std::cout << "==============================================\n";

    return failed == 0 ? 0 : 1;
}
