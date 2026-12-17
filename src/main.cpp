#include <iostream>
#include <vector>
#include <cstdint>
#include "packet/capture.hpp"
#include "packet/packet_decoder.hpp"
void test_vlan_decoder() {
    std::cout << "\n========== VLAN DECODER TEST ==========\n";

    // Synthetic Ethernet frame with an 802.1Q VLAN tag.
    std::vector<uint8_t> packet = {
        // Destination MAC
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,

        // Source MAC
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,

        // VLAN EtherType: 802.1Q
        0x81, 0x00,

        // VLAN TCI: VLAN ID 100
        0x00, 0x64,

        // Inner EtherType: IPv4
        0x08, 0x00,

        // Minimal IPv4 header
        0x45, 0x00,
        0x00, 0x14,
        0x00, 0x01,
        0x00, 0x00,
        0x40, 0x06,
        0x00, 0x00,
        0xC0, 0xA8, 0x01, 0x01,
        0xC0, 0xA8, 0x01, 0x02
    };

    auto ethernet = decode_ethernet(packet);

    if (!ethernet) {
        std::cout << "[FAIL] Ethernet decoding failed.\n";
        return;
    }

    std::cout << "EtherType: 0x"
              << std::hex << ethernet->header.ether_type
              << std::dec << "\n";

    std::cout << "VLAN ID: "
              << ethernet->header.vlan_id << "\n";

    std::cout << "Header length: "
              << ethernet->header.header_length << " bytes\n";

    if (ethernet->header.ether_type == 0x0800 &&
        ethernet->header.vlan_id == 100 &&
        ethernet->header.header_length == 18) {
        std::cout << "[PASS] VLAN decoding works!\n";
    } else {
        std::cout << "[FAIL] VLAN decoding returned unexpected values.\n";
    }

    std::cout << "======================================\n";
}


int main() {
     test_vlan_decoder();

    std::cout << "====================================\n";
    std::cout << "          WireScope v1.0\n";
    std::cout << "====================================\n";

    std::cout << "\nSelect an operation:\n";
    std::cout << "1. Live packet capture\n";
    std::cout << "2. Analyze PCAP file\n";
    std::cout << "\nChoice: ";

    int choice;
    std::cin >> choice;

    switch (choice) {

        case 1:
            capture_live_packets();
            break;

        case 2:
            analyze_pcap_file();
            break;

        default:
            std::cout << "Invalid choice.\n";
            break;
    }

    return 0;
}