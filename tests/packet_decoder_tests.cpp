
#include <iostream>
#include <array>
#include <cstdint>
#include <string>

#include "packet/packet_decoder.hpp"
#include "packet/ipv4_decoder.hpp"
#include "packet/transport_decoder.hpp"

int tests_passed = 0;
int tests_failed = 0;

void check(bool condition, const std::string& name) {
    if (condition) {
        std::cout << "[PASS] " << name << "\n";
        tests_passed++;
    } else {
        std::cout << "[FAIL] " << name << "\n";
        tests_failed++;
    }
}

// ============================================
// PACKET HELPERS
// ============================================

std::array<uint8_t, 20> make_ipv4_packet(
    uint8_t flags,
    uint8_t offset
) {
    return {
        0x45, 0x00,
        0x00, 0x14,
        0x12, 0x34,
        flags, offset,
        0x40, 0x06,
        0x00, 0x00,
        192, 168, 1, 10,
        192, 168, 1, 20
    };
}

std::array<uint8_t, 20> make_tcp_packet() {
    return {
        0xC0, 0x00,
        0x00, 0x50,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00,
        0x50, 0x13,
        0x10, 0x00,
        0x00, 0x00,
        0x00, 0x00
    };
}

std::array<uint8_t, 8> make_udp_packet() {
    return {
        0xC0, 0x00,
        0x00, 0x35,
        0x00, 0x08,
        0x12, 0x34
    };
}

// ============================================
// ETHERNET TESTS
// ============================================

void test_ethernet_decode() {
    std::array<uint8_t, 14> packet = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x08, 0x00
    };

    auto result = decode_ethernet(packet);

    check(
        result.has_value() &&
        result->header.ether_type == 0x0800 &&
        result->header.header_length == 14,
        "Decode standard Ethernet frame"
    );
}

void test_truncated_ethernet() {
    std::array<uint8_t, 10> packet{};

    check(
        !decode_ethernet(packet).has_value(),
        "Reject truncated Ethernet frame"
    );
}

void test_vlan_decode() {
    std::array<uint8_t, 18> packet = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x81, 0x00,
        0x00, 0x64,
        0x08, 0x00
    };

    auto result = decode_ethernet(packet);

    check(
        result.has_value() &&
        result->header.vlan_id == 100 &&
        result->header.ether_type == 0x0800 &&
        result->header.header_length == 18,
        "Decode VLAN-tagged Ethernet frame"
    );
}

void test_truncated_vlan() {
    std::array<uint8_t, 16> packet = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x81, 0x00, 0x00, 0x64
    };

    check(
        !decode_ethernet(packet).has_value(),
        "Reject truncated VLAN frame"
    );
}

void test_unknown_ether_type() {
    std::array<uint8_t, 14> packet = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x12, 0x34
    };

    auto result = decode_ethernet(packet);

    check(
        result.has_value() &&
        result->protocol == "Unknown",
        "Accept unknown EtherType"
    );
}

// ============================================
// IPV4 TESTS
// ============================================

void test_ipv4_decode() {
    auto result = decode_ipv4(make_ipv4_packet(0, 0));

    check(
        result.has_value() &&
        result->header.version == 4 &&
        result->header.header_length == 20 &&
        result->header.total_length == 20 &&
        result->header.ttl == 64 &&
        result->header.protocol == 6,
        "Decode standard IPv4 packet"
    );
}

void test_invalid_ipv4_version() {
    auto packet = make_ipv4_packet(0, 0);
    packet[0] = 0x65;

    check(
        !decode_ipv4(packet).has_value(),
        "Reject invalid IPv4 version"
    );
}

void test_dont_fragment() {
    auto result = decode_ipv4(make_ipv4_packet(0x40, 0));

    check(
        result.has_value() && result->header.dont_fragment,
        "Detect IPv4 Don't Fragment flag"
    );
}

void test_more_fragments() {
    auto result = decode_ipv4(make_ipv4_packet(0x20, 0));

    check(
        result.has_value() && result->header.more_fragments,
        "Detect IPv4 More Fragments flag"
    );
}

void test_fragment_offset() {
    auto result = decode_ipv4(make_ipv4_packet(0, 3));

    check(
        result.has_value() &&
        result->header.fragment_offset == 3,
        "Decode IPv4 fragment offset"
    );
}

void test_truncated_ipv4() {
    std::array<uint8_t, 15> packet{};

    check(
        !decode_ipv4(packet).has_value(),
        "Reject truncated IPv4 packet"
    );
}

void test_invalid_total_length() {
    auto packet = make_ipv4_packet(0, 0);
    packet[2] = 0;
    packet[3] = 0x30;

    check(
        !decode_ipv4(packet).has_value(),
        "Reject IPv4 total length exceeding captured data"
    );
}

void test_ipv4_invalid_ihl() {
    auto packet = make_ipv4_packet(0, 0);
    packet[0] = 0x44;

    check(
        !decode_ipv4(packet).has_value(),
        "Reject IPv4 IHL below minimum"
    );
}

void test_ipv4_truncated_options() {
    std::array<uint8_t, 20> packet = {
        0x46, 0x00,
        0x00, 0x18,
        0x12, 0x34,
        0x00, 0x00,
        0x40, 0x06,
        0x00, 0x00,
        192, 168, 1, 10,
        192, 168, 1, 20
    };

    check(
        !decode_ipv4(packet).has_value(),
        "Reject truncated IPv4 options"
    );
}

void test_ipv4_total_length_smaller_than_header() {
    auto packet = make_ipv4_packet(0, 0);
    packet[2] = 0;
    packet[3] = 0x10;

    check(
        !decode_ipv4(packet).has_value(),
        "Reject IPv4 total length below header"
    );
}

void test_ipv4_max_fragment_offset() {
    auto packet = make_ipv4_packet(0, 0);
    packet[6] = 0x1F;
    packet[7] = 0xFF;

    auto result = decode_ipv4(packet);

    check(
        result.has_value() &&
        result->header.fragment_offset == 8191,
        "Decode maximum IPv4 fragment offset"
    );
}

void test_ipv4_combined_fragment_flags() {
    auto result = decode_ipv4(make_ipv4_packet(0x60, 5));

    check(
        result.has_value() &&
        result->header.dont_fragment &&
        result->header.more_fragments &&
        result->header.fragment_offset == 5,
        "Decode combined IPv4 fragmentation flags"
    );
}

void test_ipv4_reserved_flag() {
    auto result = decode_ipv4(make_ipv4_packet(0x80, 0));

    check(
        !result.has_value(),
        "Reject reserved IPv4 flag"
    );
}

// ============================================
// TCP TESTS
// ============================================

void test_tcp_decode() {
    auto result = decode_tcp(make_tcp_packet());

    check(
        result.has_value() &&
        result->header_length == 20,
        "Decode valid TCP header"
    );
}

void test_tcp_ports() {
    auto result = decode_tcp(make_tcp_packet());

    check(
        result.has_value() &&
        result->source_port == 49152 &&
        result->destination_port == 80,
        "Decode TCP source and destination ports"
    );
}

void test_tcp_flags() {
    auto result = decode_tcp(make_tcp_packet());

    check(
        result.has_value() &&
        result->syn && result->ack && result->fin,
        "Decode TCP SYN, ACK and FIN flags"
    );
}

void test_tcp_truncated() {
    std::array<uint8_t, 15> packet{};

    check(
        !decode_tcp(packet).has_value(),
        "Reject truncated TCP header"
    );
}

void test_tcp_invalid_header_length() {
    auto packet = make_tcp_packet();
    packet[12] = 0x40;

    check(
        !decode_tcp(packet).has_value(),
        "Reject invalid TCP header length"
    );
}

void test_tcp_header_length_exceeds_packet() {
    auto packet = make_tcp_packet();
    packet[12] = 0x60;

    check(
        !decode_tcp(packet).has_value(),
        "Reject TCP header length exceeding packet"
    );
}

void test_tcp_all_supported_flags() {
    auto packet = make_tcp_packet();
    packet[13] = 0x3F;

    auto result = decode_tcp(packet);

    check(
        result.has_value() &&
        result->fin && result->syn && result->rst &&
        result->psh && result->ack && result->urg,
        "Decode all supported TCP flags"
    );
}

// ============================================
// UDP TESTS
// ============================================

void test_udp_decode() {
    auto result = decode_udp(make_udp_packet());

    check(
        result.has_value() &&
        result->length == 8 &&
        result->checksum == 0x1234,
        "Decode valid UDP header"
    );
}

void test_udp_ports() {
    auto result = decode_udp(make_udp_packet());

    check(
        result.has_value() &&
        result->source_port == 49152 &&
        result->destination_port == 53,
        "Decode UDP source and destination ports"
    );
}

void test_udp_invalid_length() {
    auto packet = make_udp_packet();
    packet[4] = 0;
    packet[5] = 7;

    check(
        !decode_udp(packet).has_value(),
        "Reject invalid UDP length"
    );
}

void test_udp_truncated() {
    std::array<uint8_t, 6> packet{};

    check(
        !decode_udp(packet).has_value(),
        "Reject truncated UDP header"
    );
}

void test_udp_length_exceeds_packet() {
    auto packet = make_udp_packet();
    packet[4] = 0;
    packet[5] = 0x10;

    check(
        !decode_udp(packet).has_value(),
        "Reject UDP length exceeding packet"
    );
}

void test_qinq_vlan_decode() {
    std::vector<uint8_t> packet = {
        // Destination MAC
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,

        // Source MAC
        0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB,

        // Outer VLAN: 802.1ad
        0x88, 0xA8,
        0x00, 0x64, // VLAN ID 100

        // Inner VLAN: 802.1Q
        0x81, 0x00,
        0x00, 0xC8, // VLAN ID 200

        // Encapsulated protocol: IPv4
        0x08, 0x00
    };

    auto result = decode_ethernet(packet);

    check(result.has_value(), "Q-in-Q packet decodes");

    if (result) {
        check(result->header.is_vlan_tagged,
              "Q-in-Q is marked as VLAN tagged");

        check(result->header.vlan_ids.size() == 2,
              "Q-in-Q contains two VLAN IDs");

        check(result->header.vlan_ids[0] == 100,
              "Q-in-Q outer VLAN ID is correct");

        check(result->header.vlan_ids[1] == 200,
              "Q-in-Q inner VLAN ID is correct");

        check(result->header.vlan_id == 100,
              "Q-in-Q compatibility VLAN ID is outermost");

        check(result->header.ether_type == 0x0800,
              "Q-in-Q final EtherType is IPv4");

        check(result->header.header_length == 22,
              "Q-in-Q header length is 22 bytes");
    }
}

void test_triple_vlan_decode() {
    std::vector<uint8_t> packet = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB,

        // First tag
        0x88, 0xA8,
        0x00, 0x0A,

        // Second tag
        0x81, 0x00,
        0x00, 0x14,

        // Third tag
        0x81, 0x00,
        0x00, 0x1E,

        // IPv4
        0x08, 0x00
    };

    auto result = decode_ethernet(packet);

    check(result.has_value(), "Triple VLAN packet decodes");

    if (result) {
        check(result->header.vlan_ids.size() == 3,
              "Triple VLAN contains three VLAN IDs");

        check(result->header.vlan_ids[0] == 10,
              "Triple VLAN outer ID is correct");

        check(result->header.vlan_ids[1] == 20,
              "Triple VLAN middle ID is correct");

        check(result->header.vlan_ids[2] == 30,
              "Triple VLAN inner ID is correct");

        check(result->header.header_length == 26,
              "Triple VLAN header length is 26 bytes");
    }
}

void test_truncated_inner_vlan() {
    std::vector<uint8_t> packet = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB,

        // Complete outer VLAN tag
        0x88, 0xA8,
        0x00, 0x64,

        // Inner VLAN EtherType, but missing its tag data
        0x81, 0x00
    };

    auto result = decode_ethernet(packet);

    check(!result.has_value(),
          "Truncated inner VLAN tag is rejected");
}

void test_vlan_id_zero() {
    std::vector<uint8_t> packet = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB,

        // VLAN ID 0 (priority-tagged frame)
        0x81, 0x00,
        0x00, 0x00,

        // IPv4
        0x08, 0x00
    };

    auto result = decode_ethernet(packet);

    check(result.has_value(), "VLAN ID zero packet decodes");

    if (result) {
        check(result->header.is_vlan_tagged,
              "VLAN ID zero is still marked as tagged");

        check(result->header.vlan_ids.size() == 1,
              "VLAN ID zero is stored");

        check(result->header.vlan_id == 0,
              "VLAN ID zero is preserved");
    }
}


// ============================================
// MAIN
// ============================================

int main() {
    std::cout << "\n====================================\n";
    std::cout << "       WireScope Automated Tests\n";
    std::cout << "====================================\n\n";

    test_ethernet_decode();
    test_truncated_ethernet();
    test_vlan_decode();
    test_truncated_vlan();
    test_unknown_ether_type();

    test_ipv4_decode();
    test_invalid_ipv4_version();
    test_dont_fragment();
    test_more_fragments();
    test_fragment_offset();
    test_truncated_ipv4();
    test_invalid_total_length();
    test_ipv4_invalid_ihl();
    test_ipv4_truncated_options();
    test_ipv4_total_length_smaller_than_header();
    test_ipv4_max_fragment_offset();
    test_ipv4_combined_fragment_flags();
    test_ipv4_reserved_flag();
    test_qinq_vlan_decode();
test_triple_vlan_decode();
test_truncated_inner_vlan();
test_vlan_id_zero();

    test_tcp_decode();
    test_tcp_ports();
    test_tcp_flags();
    test_tcp_truncated();
    test_tcp_invalid_header_length();
    test_tcp_header_length_exceeds_packet();
    test_tcp_all_supported_flags();

    test_udp_decode();
    test_udp_ports();
    test_udp_invalid_length();
    test_udp_truncated();
    test_udp_length_exceeds_packet();

    std::cout << "\n====================================\n";
    std::cout << "Tests passed: " << tests_passed << "\n";
    std::cout << "Tests failed: " << tests_failed << "\n";
    std::cout << "====================================\n";

    return tests_failed == 0 ? 0 : 1;
}
