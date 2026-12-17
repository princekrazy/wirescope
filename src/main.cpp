#include <iostream>

#include "packet/capture.hpp"

int main() {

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