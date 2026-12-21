
#include "packet/ipv6_decoder.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>
#include "packet/transport_decoder.hpp"
int passed = 0;
int failed = 0;

void check(bool condition, const std::string& name) {
    if (condition) {
        std::cout << "[PASS] " << name << '\n';
        ++passed;
    } else {
        std::cout << "[FAIL] " << name << '\n';
        ++failed;
    }
}

// Creates a basic 40-byte IPv6 packet.
std::vector<uint8_t> make_ipv6_packet(uint8_t next_header = 6) {
    std::vector<uint8_t> packet(60, 0);

    // Version 6, traffic class 0, flow label 0.
    packet[0] = 0x60;

    // Payload length: 20 bytes.
    packet[4] = 0x00;
    packet[5] = 0x14;

    // Next header and hop limit.
    packet[6] = next_header;
    packet[7] = 64;

    // Source: 2001:db8::1
    packet[8] = 0x20;
    packet[9] = 0x01;
    packet[10] = 0x0d;
    packet[11] = 0xb8;
    packet[23] = 0x01;

    // Destination: 2001:db8::2
    packet[24] = 0x20;
    packet[25] = 0x01;
    packet[26] = 0x0d;
    packet[27] = 0xb8;
    packet[39] = 0x02;

    return packet;
}

std::vector<uint8_t> make_ipv6_fragment_packet(
    uint16_t fragment_field,
    uint32_t identification,
    uint8_t following_header = 17
) {
    auto packet = make_ipv6_packet(44);

    // Base IPv6 header + 8-byte Fragment header.
    packet.resize(48);

    packet[4] = 0;
    packet[5] = 8;

    // Fragment header.
    packet[40] = following_header;
    packet[41] = 0;

    packet[42] = static_cast<uint8_t>(fragment_field >> 8);
    packet[43] = static_cast<uint8_t>(fragment_field & 0xFF);

    packet[44] = static_cast<uint8_t>(identification >> 24);
    packet[45] = static_cast<uint8_t>(identification >> 16);
    packet[46] = static_cast<uint8_t>(identification >> 8);
    packet[47] = static_cast<uint8_t>(identification);

    return packet;
}

void test_valid_ipv6_packet() {
    auto packet = make_ipv6_packet();

    auto decoded = decode_ipv6(packet);

    check(decoded.has_value(), "Valid IPv6 packet");
}

void test_short_packet() {
    std::vector<uint8_t> packet(39, 0x60);

    auto decoded = decode_ipv6(packet);

    check(!decoded.has_value(), "Reject packet shorter than 40 bytes");
}

void test_wrong_version() {
    auto packet = make_ipv6_packet();

    packet[0] = 0x40; // IPv4 version.

    auto decoded = decode_ipv6(packet);

    check(!decoded.has_value(), "Reject incorrect IP version");
}

void test_header_fields() {
    auto packet = make_ipv6_packet(17);

    auto decoded = decode_ipv6(packet);

    check(
        decoded.has_value() &&
        decoded->header.version == 6 &&
        decoded->header.payload_length == 20 &&
        decoded->header.next_header == 17 &&
        decoded->header.hop_limit == 64,
        "Decode IPv6 header fields"
    );
}

void test_source_address() {
    auto packet = make_ipv6_packet();

    auto decoded = decode_ipv6(packet);

    std::array<uint8_t, 16> expected{};
    expected[0] = 0x20;
    expected[1] = 0x01;
    expected[2] = 0x0d;
    expected[3] = 0xb8;
    expected[15] = 0x01;

    check(
        decoded.has_value() &&
        decoded->header.source_ip == expected,
        "Decode source IPv6 address"
    );
}

void test_destination_address() {
    auto packet = make_ipv6_packet();

    auto decoded = decode_ipv6(packet);

    std::array<uint8_t, 16> expected{};
    expected[0] = 0x20;
    expected[1] = 0x01;
    expected[2] = 0x0d;
    expected[3] = 0xb8;
    expected[15] = 0x02;

    check(
        decoded.has_value() &&
        decoded->header.destination_ip == expected,
        "Decode destination IPv6 address"
    );
}
void test_fragment_header_to_udp() {
    auto packet = make_ipv6_packet();

    // 8-byte Fragment header + 8-byte UDP header.
    packet.resize(56);

    packet[4] = 0;
    packet[5] = 16;

    // IPv6 points to Fragment header.
    packet[6] = 44;

    // Fragment header points to UDP.
    packet[40] = 17;

    auto decoded = decode_ipv6(packet);

    check(
        decoded.has_value() &&
        decoded->protocol_name == "UDP" &&
        decoded->transport_protocol == 17 &&
        decoded->transport_offset == 48 &&
        decoded->extension_header_count == 1,
        "Traverse Fragment header to UDP"
    );
}

void test_protocol_identification() {
    auto tcp = decode_ipv6(make_ipv6_packet(6));
    auto udp = decode_ipv6(make_ipv6_packet(17));
    auto icmp = decode_ipv6(make_ipv6_packet(58));
    auto unknown = decode_ipv6(make_ipv6_packet(99));

    check(
        tcp.has_value() && tcp->protocol_name == "TCP",
        "Identify TCP"
    );

    check(
        udp.has_value() && udp->protocol_name == "UDP",
        "Identify UDP"
    );

    check(
        icmp.has_value() && icmp->protocol_name == "ICMPv6",
        "Identify ICMPv6"
    );

    check(
        unknown.has_value() && unknown->protocol_name == "Other",
        "Identify unknown protocol"
    );
}

void test_ipv6_formatting() {
    std::array<uint8_t, 16> address = {
        0x20, 0x01, 0x0d, 0xb8,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0xff, 0x00,
        0x00, 0x42, 0x83, 0x29
    };

    check(
        format_ipv6(address) ==
            "2001:0db8:0000:0000:0000:ff00:0042:8329",
        "Format IPv6 address"
    );
}
void test_truncated_payload() {
    auto packet = make_ipv6_packet();

    // Declare 30 payload bytes, but only provide 20.
    packet[4] = 0x00;
    packet[5] = 0x1E;

    auto decoded = decode_ipv6(packet);

    check(!decoded.has_value(),
          "Reject truncated IPv6 payload");
}

void test_zero_length_payload() {
    auto packet = make_ipv6_packet();

    packet[4] = 0x00;
    packet[5] = 0x00;

    auto decoded = decode_ipv6(packet);

    check(
        decoded.has_value() &&
        decoded->header.payload_length == 0,
        "Accept zero-length IPv6 payload"
    );
}
void test_hop_by_hop_tcp() {
    auto packet = make_ipv6_packet();

    // Payload: 8-byte Hop-by-Hop header + 20-byte TCP header.
    packet.resize(68);

    packet[4] = 0x00;
    packet[5] = 0x1C;

    // IPv6 Next Header = Hop-by-Hop.
    packet[6] = 0;

    // Hop-by-Hop header points to TCP.
    packet[40] = 6;
    packet[41] = 0; // Header length = 8 bytes.

    auto decoded = decode_ipv6(packet);

    check(
        decoded.has_value() &&
        decoded->protocol_name == "TCP" &&
        decoded->transport_protocol == 6 &&
        decoded->transport_offset == 48 &&
        decoded->extension_header_count == 1,
        "Traverse Hop-by-Hop header to TCP"
    );
}
void test_truncated_hop_by_hop_header() {
    auto packet = make_ipv6_packet();

    packet.resize(44);
    packet[4] = 0;
    packet[5] = 4;
    packet[6] = 0;

    auto decoded = decode_ipv6(packet);

    check(
        !decoded.has_value(),
        "Reject truncated Hop-by-Hop header"
    );
}

void test_invalid_extension_length() {
    auto packet = make_ipv6_packet();

    packet.resize(48);
    packet[4] = 0;
    packet[5] = 8;
    packet[6] = 0;

    // Claims a 16-byte extension header, but only 8 bytes exist.
    packet[40] = 6;
    packet[41] = 1;

    auto decoded = decode_ipv6(packet);

    check(
        !decoded.has_value(),
        "Reject extension header exceeding payload"
    );
}

void test_too_many_extension_headers() {
    auto packet = make_ipv6_packet();

    constexpr std::size_t HEADER_COUNT = 17;

    packet.resize(40 + HEADER_COUNT * 8);

    packet[4] = 0;
    packet[5] = static_cast<uint8_t>(HEADER_COUNT * 8);
    packet[6] = 60;

    // Create 17 chained Destination Options headers.
    for (std::size_t i = 0; i < HEADER_COUNT; ++i) {
        std::size_t offset = 40 + i * 8;

        packet[offset] = (i + 1 < HEADER_COUNT) ? 60 : 6;
        packet[offset + 1] = 0;
    }

    auto decoded = decode_ipv6(packet);

    check(
        !decoded.has_value(),
        "Reject excessive extension-header chain"
    );
}

void test_first_fragment() {
    // Offset = 0, More Fragments = 1.
    auto packet = make_ipv6_fragment_packet(0x0001, 0x12345678);

    auto decoded = decode_ipv6(packet);

    check(
        decoded.has_value() &&
        decoded->is_fragment &&
        decoded->fragment_offset == 0 &&
        decoded->more_fragments,
        "Decode first IPv6 fragment"
    );
}

void test_non_initial_fragment() {
    // Offset = 2 units (16 bytes), More Fragments = 1.
    auto packet = make_ipv6_fragment_packet(0x0011, 0x12345678);

    auto decoded = decode_ipv6(packet);

    check(
        decoded.has_value() &&
        decoded->is_fragment &&
        decoded->fragment_offset == 16 &&
        decoded->more_fragments,
        "Decode non-initial IPv6 fragment"
    );
}

void test_last_fragment() {
    // Offset = 3 units (24 bytes), More Fragments = 0.
    auto packet = make_ipv6_fragment_packet(0x0018, 0x12345678);

    auto decoded = decode_ipv6(packet);

    check(
        decoded.has_value() &&
        decoded->is_fragment &&
        decoded->fragment_offset == 24 &&
        !decoded->more_fragments,
        "Decode last IPv6 fragment"
    );
}

void test_fragment_identification() {
    auto packet = make_ipv6_fragment_packet(
        0x0001,
        0xABCDEF12
    );

    auto decoded = decode_ipv6(packet);

    check(
        decoded.has_value() &&
        decoded->fragment_identification == 0xABCDEF12,
        "Decode IPv6 fragment identification"
    );
}

void test_invalid_fragment_reserved_bits() {
    // Bit 1 is reserved and must be zero.
    auto packet = make_ipv6_fragment_packet(0x0002, 0x12345678);

    auto decoded = decode_ipv6(packet);

    check(
        !decoded.has_value(),
        "Reject nonzero IPv6 fragment reserved bits"
    );
}

void test_truncated_fragment_header() {
    auto packet = make_ipv6_packet(44);

    packet.resize(44);

    packet[4] = 0;
    packet[5] = 4;

    auto decoded = decode_ipv6(packet);

    check(
        !decoded.has_value(),
        "Reject truncated IPv6 Fragment header"
    );
}

std::vector<uint8_t> make_ipv6_tcp_transport_packet(
    uint8_t flags = 0x02,
    bool with_hop_by_hop = false
) {
    const std::size_t extension_size = with_hop_by_hop ? 8 : 0;
    std::vector<uint8_t> packet(40 + extension_size + 20, 0);

    packet[0] = 0x60;

    const uint16_t payload_length =
        static_cast<uint16_t>(extension_size + 20);

    packet[4] = static_cast<uint8_t>(payload_length >> 8);
    packet[5] = static_cast<uint8_t>(payload_length);

    packet[6] = with_hop_by_hop ? 0 : 6;
    packet[7] = 64;

    if (with_hop_by_hop) {
        packet[40] = 6;
        packet[41] = 0;
    }

    const std::size_t tcp = 40 + extension_size;

    // Source port: 443
    packet[tcp] = 0x01;
    packet[tcp + 1] = 0xBB;

    // Destination port: 51514
    packet[tcp + 2] = 0xC9;
    packet[tcp + 3] = 0x3A;

    // TCP data offset: 20-byte header
    packet[tcp + 12] = 0x50;

    // TCP flags
    packet[tcp + 13] = flags;

    return packet;
}

std::vector<uint8_t> make_ipv6_udp_transport_packet(
    bool with_hop_by_hop = false
) {
    const std::size_t extension_size = with_hop_by_hop ? 8 : 0;
    std::vector<uint8_t> packet(40 + extension_size + 8, 0);

    packet[0] = 0x60;

    const uint16_t payload_length =
        static_cast<uint16_t>(extension_size + 8);

    packet[4] = static_cast<uint8_t>(payload_length >> 8);
    packet[5] = static_cast<uint8_t>(payload_length);

    packet[6] = with_hop_by_hop ? 0 : 17;
    packet[7] = 64;

    if (with_hop_by_hop) {
        packet[40] = 17;
        packet[41] = 0;
    }

    const std::size_t udp = 40 + extension_size;

    // Source port: 5353
    packet[udp] = 0x14;
    packet[udp + 1] = 0xE9;

    // Destination port: 5355
    packet[udp + 2] = 0x14;
    packet[udp + 3] = 0xEB;

    // UDP length: 8
    packet[udp + 4] = 0;
    packet[udp + 5] = 8;

    // UDP checksum
    packet[udp + 6] = 0x12;
    packet[udp + 7] = 0x34;

    return packet;
}

void test_ipv6_tcp_transport_decode() {
    auto packet = make_ipv6_tcp_transport_packet();

    auto ipv6 = decode_ipv6(packet);

    check(ipv6.has_value(), "IPv6 TCP packet decodes");

    if (!ipv6) return;

    auto tcp = decode_tcp(
        std::span<const uint8_t>(packet).subspan(ipv6->transport_offset)
    );

    check(tcp.has_value(), "IPv6 TCP transport decodes");

    if (!tcp) return;

    check(tcp->source_port == 443, "IPv6 TCP source port");
    check(tcp->destination_port == 51514, "IPv6 TCP destination port");
    check(tcp->syn, "IPv6 TCP SYN flag");
}

void test_ipv6_tcp_flags() {
    // SYN + ACK + PSH
    auto packet = make_ipv6_tcp_transport_packet(0x1A);

    auto ipv6 = decode_ipv6(packet);

    if (!ipv6) {
        check(false, "IPv6 TCP flags packet decodes");
        return;
    }

    auto tcp = decode_tcp(
        std::span<const uint8_t>(packet).subspan(ipv6->transport_offset)
    );

    check(tcp.has_value(), "IPv6 TCP flags header decodes");

    if (!tcp) return;

    check(tcp->syn, "IPv6 TCP SYN flag detected");
    check(tcp->ack, "IPv6 TCP ACK flag detected");
    check(tcp->psh, "IPv6 TCP PSH flag detected");
    check(!tcp->fin, "IPv6 TCP FIN flag not set");
}

void test_ipv6_udp_transport_decode() {
    auto packet = make_ipv6_udp_transport_packet();

    auto ipv6 = decode_ipv6(packet);

    check(ipv6.has_value(), "IPv6 UDP packet decodes");

    if (!ipv6) return;

    auto udp = decode_udp(
        std::span<const uint8_t>(packet).subspan(ipv6->transport_offset)
    );

    check(udp.has_value(), "IPv6 UDP transport decodes");

    if (!udp) return;

    check(udp->source_port == 5353, "IPv6 UDP source port");
    check(udp->destination_port == 5355, "IPv6 UDP destination port");
    check(udp->length == 8, "IPv6 UDP length");
    check(udp->checksum == 0x1234, "IPv6 UDP checksum");
}

void test_ipv6_tcp_after_extension_header() {
    auto packet = make_ipv6_tcp_transport_packet(0x02, true);

    auto ipv6 = decode_ipv6(packet);

    check(ipv6.has_value(), "IPv6 TCP extension packet decodes");

    if (!ipv6) return;

    check(ipv6->transport_offset == 48,
          "IPv6 TCP transport offset after extension");

    check(ipv6->extension_header_count == 1,
          "IPv6 TCP extension header counted");

    auto tcp = decode_tcp(
        std::span<const uint8_t>(packet).subspan(ipv6->transport_offset)
    );

    check(tcp.has_value(), "IPv6 TCP after extension decodes");

    if (!tcp) return;

    check(tcp->source_port == 443,
          "IPv6 TCP source port after extension");
}

void test_ipv6_udp_after_extension_header() {
    auto packet = make_ipv6_udp_transport_packet(true);

    auto ipv6 = decode_ipv6(packet);

    check(ipv6.has_value(), "IPv6 UDP extension packet decodes");

    if (!ipv6) return;

    check(ipv6->transport_offset == 48,
          "IPv6 UDP transport offset after extension");

    auto udp = decode_udp(
        std::span<const uint8_t>(packet).subspan(ipv6->transport_offset)
    );

    check(udp.has_value(), "IPv6 UDP after extension decodes");

    if (!udp) return;

    check(udp->source_port == 5353,
          "IPv6 UDP source port after extension");
}

void test_non_initial_fragment_skips_transport_decode() {
    auto packet = make_ipv6_fragment_packet(0x0008, 0x12345678, 17);

    // Add fragment data that resembles a UDP header.
    packet.resize(56, 0);
    packet[4] = 0;
    packet[5] = 16;

    packet[48] = 0x14;
    packet[49] = 0xE9;
    packet[50] = 0x14;
    packet[51] = 0xEB;
    packet[52] = 0;
    packet[53] = 8;

    auto ipv6 = decode_ipv6(packet);

    check(ipv6.has_value(), "IPv6 non-initial fragment decodes");

    if (!ipv6) return;

    check(ipv6->is_fragment, "IPv6 fragment detected");
    check(ipv6->fragment_offset == 8,
          "IPv6 non-initial fragment offset detected");

    std::optional<UDPHeader> udp;

    if (ipv6->fragment_offset == 0) {
        udp = decode_udp(
            std::span<const uint8_t>(packet).subspan(ipv6->transport_offset)
        );
    }

    check(!udp.has_value(),
          "IPv6 non-initial fragment skips UDP decoding");
}

void test_truncated_ipv6_tcp_transport() {
    auto packet = make_ipv6_tcp_transport_packet();

    packet.resize(50);
    packet[4] = 0;
    packet[5] = 10;

    auto ipv6 = decode_ipv6(packet);

    check(ipv6.has_value(), "Truncated IPv6 TCP packet base header decodes");

    if (!ipv6) return;

    auto tcp = decode_tcp(
        std::span<const uint8_t>(packet).subspan(ipv6->transport_offset)
    );

    check(!tcp.has_value(), "Truncated IPv6 TCP header rejected");
}

void test_truncated_ipv6_udp_transport() {
    auto packet = make_ipv6_udp_transport_packet();

    packet.resize(44);
    packet[4] = 0;
    packet[5] = 4;

    auto ipv6 = decode_ipv6(packet);

    check(ipv6.has_value(), "Truncated IPv6 UDP packet base header decodes");

    if (!ipv6) return;

    auto udp = decode_udp(
        std::span<const uint8_t>(packet).subspan(ipv6->transport_offset)
    );

    check(!udp.has_value(), "Truncated IPv6 UDP header rejected");
}


int main() {
        test_first_fragment();
    test_non_initial_fragment();
    test_last_fragment();
    test_fragment_identification();
    test_invalid_fragment_reserved_bits();
    test_truncated_fragment_header();
    test_valid_ipv6_packet();
    test_short_packet();
    test_wrong_version();
    test_header_fields();
    test_source_address();
    test_destination_address();
    test_protocol_identification();
    test_ipv6_formatting();
    test_truncated_hop_by_hop_header();
test_invalid_extension_length();
test_too_many_extension_headers();
    test_truncated_payload();
test_zero_length_payload();
test_hop_by_hop_tcp();
test_fragment_header_to_udp();

    std::cout << "\nIPv6 Decoder Tests\n";
    std::cout << "Passed: " << passed << '\n';
    std::cout << "Failed: " << failed << '\n';

    return failed == 0 ? 0 : 1;
}
