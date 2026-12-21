
#include "packet/capture.hpp"

#include "packet/packet_decoder.hpp"
#include "packet/ipv4_decoder.hpp"
#include "packet/ipv6_decoder.hpp"
#include "packet/transport_decoder.hpp"
#include "packet/traffic_stats.hpp"

#include <pcap.h>
#include <atomic>
#include <windows.h>
#include <iostream>
#include <string>
#include <vector>
#include <span>
#include <cstdint>
#include <iomanip>
#include <chrono>
#include <sstream>
#include <filesystem>
#include <system_error>
#include <algorithm>
#include <cctype>

// Ctrl+C handling
std::atomic<bool> running{true};

BOOL WINAPI console_handler(DWORD signal) {
    if (signal == CTRL_C_EVENT ||
        signal == CTRL_BREAK_EVENT ||
        signal == CTRL_CLOSE_EVENT) {

        running = false;
        return TRUE;
    }

    return FALSE;
}

// List available network interfaces
bool list_network_interfaces() {
    pcap_if_t* devices = nullptr;
    char error_buffer[PCAP_ERRBUF_SIZE];

    if (pcap_findalldevs(&devices, error_buffer) == -1) {
        std::cerr << "Failed to find interfaces: "
                  << error_buffer << "\n";
        return false;
    }

    if (devices == nullptr) {
        std::cout << "No network interfaces found.\n";
        return false;
    }

    std::cout << "\n========== NETWORK INTERFACES ==========\n";

    int index = 1;

    for (pcap_if_t* device = devices;
         device != nullptr;
         device = device->next) {

        std::cout << "\n[" << index << "] "
                  << (device->description
                      ? device->description
                      : "Unknown interface")
                  << "\n";

        std::cout << "    " << device->name << "\n";

        index++;
    }

    std::cout << "========================================\n";

    pcap_freealldevs(devices);
    return true;
}


// IPv6 counters are kept separately because TrafficStats currently
// records IPv4Packet objects only.
struct IPv6CaptureStats {
    std::size_t total_packets = 0;
    std::size_t tcp_packets = 0;
    std::size_t udp_packets = 0;
    std::size_t icmpv6_packets = 0;
    std::size_t other_packets = 0;

    // IPv6 fragmentation counters.
    std::size_t fragmented_packets = 0;
    std::size_t first_fragments = 0;
    std::size_t non_initial_fragments = 0;
    std::size_t atomic_fragments = 0;

    // Successfully decoded IPv6 transport headers.
    std::size_t tcp_headers_decoded = 0;
    std::size_t udp_headers_decoded = 0;
    std::size_t transport_decode_failures = 0;

    // Keep a small rolling window for the dashboard.
    std::vector<std::string> recent_transport_details;
};

// Decode and count an IPv6 Ethernet frame.
// Returns true when the frame was IPv6, even if its IPv6 header was invalid.
bool record_ipv6_packet(
    std::span<const uint8_t> packet,
    std::size_t ethernet_header_length,
    IPv6CaptureStats& stats
) {
    if (packet.size() < ethernet_header_length) {
        return true;
    }

    auto ipv6_bytes = packet.subspan(ethernet_header_length);
    auto ipv6 = decode_ipv6(ipv6_bytes);

    if (!ipv6) {
        return true;
    }

    ++stats.total_packets;

    // Count IPv6 fragments. An atomic fragment has a Fragment header,
    // but its offset is zero and no additional fragments follow.
    if (ipv6->is_fragment) {
        ++stats.fragmented_packets;

        if (ipv6->fragment_offset > 0) {
            ++stats.non_initial_fragments;
        } else if (ipv6->more_fragments) {
            ++stats.first_fragments;
        } else {
            ++stats.atomic_fragments;
        }
    }

    // Classify the upper-layer protocol from the final Next Header value.
    if (ipv6->transport_protocol == 6) {
        ++stats.tcp_packets;
    } else if (ipv6->transport_protocol == 17) {
        ++stats.udp_packets;
    } else if (ipv6->transport_protocol == 58) {
        ++stats.icmpv6_packets;
    } else {
        ++stats.other_packets;
    }

    // A non-initial fragment starts in the middle of the transport payload,
    // so its bytes must never be interpreted as a TCP/UDP header.
    if (ipv6->fragment_offset > 0) {
        return true;
    }

    // Limit the view to the IPv6 packet's declared length. This excludes
    // Ethernet padding and ensures the transport decoder sees only IPv6 data.
    const std::size_t ipv6_packet_length =
        40 + static_cast<std::size_t>(ipv6->header.payload_length);

    if (ipv6_packet_length > ipv6_bytes.size() ||
        ipv6->transport_offset > ipv6_packet_length) {
        ++stats.transport_decode_failures;
        return true;
    }

    auto ipv6_packet = ipv6_bytes.first(ipv6_packet_length);
    auto transport_bytes = ipv6_packet.subspan(ipv6->transport_offset);

    std::ostringstream detail;
    const std::string source_ip = format_ipv6(ipv6->header.source_ip);
    const std::string destination_ip = format_ipv6(ipv6->header.destination_ip);

    if (ipv6->transport_protocol == 6) {
        auto tcp = decode_tcp(transport_bytes);

        if (!tcp) {
            ++stats.transport_decode_failures;
            return true;
        }

        ++stats.tcp_headers_decoded;
        detail << "TCP6 " << source_ip << ':' << tcp->source_port
               << " -> " << destination_ip << ':' << tcp->destination_port
               << " [";

        bool has_flag = false;
        const auto add_flag = [&](const char* name, bool enabled) {
            if (!enabled) return;
            if (has_flag) detail << ',';
            detail << name;
            has_flag = true;
        };

        add_flag("SYN", tcp->syn);
        add_flag("ACK", tcp->ack);
        add_flag("FIN", tcp->fin);
        add_flag("RST", tcp->rst);
        add_flag("PSH", tcp->psh);
        add_flag("URG", tcp->urg);
        if (!has_flag) detail << "none";
        detail << ']';
    } else if (ipv6->transport_protocol == 17) {
        auto udp = decode_udp(transport_bytes);

        if (!udp) {
            ++stats.transport_decode_failures;
            return true;
        }

        ++stats.udp_headers_decoded;
        detail << "UDP6 " << source_ip << ':' << udp->source_port
               << " -> " << destination_ip << ':' << udp->destination_port
               << " (length " << udp->length << ')';
    } else {
        return true;
    }

    stats.recent_transport_details.push_back(detail.str());
    if (stats.recent_transport_details.size() > 5) {
        stats.recent_transport_details.erase(
            stats.recent_transport_details.begin()
        );
    }

    return true;
}

// Display traffic dashboard
void display_dashboard(
    const TrafficStats& stats,
    const IPv6CaptureStats& ipv6_stats
) {
    auto snapshot = stats.get_snapshot();

    std::cout << "\033[2J\033[H";

    std::cout << "========================================\n";
    std::cout << "           WIRESCOPE DASHBOARD\n";
    std::cout << "========================================\n\n";

    std::cout << "IPv4 packets analyzed: "
              << snapshot.total_packets << "\n";
    std::cout << "IPv6 packets analyzed: "
              << ipv6_stats.total_packets << "\n";

    std::cout << "Total bytes: "
              << snapshot.total_bytes << "\n";

    std::cout << std::fixed << std::setprecision(2);

    std::cout << "Packets/sec: "
              << snapshot.packets_per_second << "\n";

    std::cout << "Average throughput: "
              << snapshot.megabits_per_second << " Mbps\n";

    std::cout << "\nProtocol breakdown\n";

    std::cout << "TCP:  " << snapshot.tcp_packets << "\n";
    std::cout << "UDP:  " << snapshot.udp_packets << "\n";
    std::cout << "ICMP: " << snapshot.icmp_packets << "\n";
    std::cout << "Other: " << snapshot.other_packets << "\n";

    std::cout << "\nIPv6 Protocol Breakdown\n";
    std::cout << "TCP:   " << ipv6_stats.tcp_packets << "\n";
    std::cout << "UDP:   " << ipv6_stats.udp_packets << "\n";
    std::cout << "ICMPv6:" << ipv6_stats.icmpv6_packets << "\n";
    std::cout << "Other: " << ipv6_stats.other_packets << "\n";

    std::cout << "\nIPv6 Fragment Statistics\n";
    std::cout << "Packets with Fragment header: "
              << ipv6_stats.fragmented_packets << "\n";
    std::cout << "First fragments: "
              << ipv6_stats.first_fragments << "\n";
    std::cout << "Non-initial fragments: "
              << ipv6_stats.non_initial_fragments << "\n";
    std::cout << "Atomic fragments: "
              << ipv6_stats.atomic_fragments << "\n";

    std::cout << "\nIPv6 Transport Decoding\n";
    std::cout << "TCP headers decoded: "
              << ipv6_stats.tcp_headers_decoded << "\n";
    std::cout << "UDP headers decoded: "
              << ipv6_stats.udp_headers_decoded << "\n";
    std::cout << "Transport decode failures: "
              << ipv6_stats.transport_decode_failures << "\n";

    if (ipv6_stats.recent_transport_details.empty()) {
        std::cout << "No IPv6 TCP/UDP headers decoded yet.\n";
    } else {
        std::cout << "Recent IPv6 TCP/UDP traffic:\n";
        for (const auto& detail : ipv6_stats.recent_transport_details) {
            std::cout << "  " << detail << "\n";
        }
    }

    std::cout << "\nVLAN Statistics\n";

    std::cout << "VLAN-tagged packets: "
              << snapshot.vlan_packets << "\n";

    if (snapshot.vlan_counts.empty()) {
        std::cout << "No VLAN traffic detected.\n";
    } else {
        for (const auto& [vlan_id, count] : snapshot.vlan_counts) {
            std::cout << "VLAN " << vlan_id
                      << ": " << count << " packets\n";
        }
    }

    std::cout << "\nTop source IPs\n";

    if (snapshot.top_sources.empty()) {
        std::cout << "Waiting for traffic...\n";
    }

    for (const auto& [ip, count] : snapshot.top_sources) {
        std::cout << ip << " : " << count << " packets\n";
    }

    std::cout << "\nPress Ctrl+C to stop capture.\n";

    std::cout.flush();
}
// Ask whether the user wants to export captured packets.
bool ask_for_export_path(std::string& output_path) {
    char choice;

    std::cout << "\nExport captured packets to a PCAP file? (y/n): ";
    std::cin >> choice;

    if (choice != 'y' && choice != 'Y') {
        return false;
    }

    std::cout << "Enter output PCAP path: ";
    std::getline(std::cin >> std::ws, output_path);

    if (output_path.empty()) {
        std::cout << "No output path provided. Export disabled.\n";
        return false;
    }

    return true;
}

// Prevent an offline export from overwriting its input file.
bool paths_refer_to_same_file(
    const std::string& first,
    const std::string& second
) {
    namespace fs = std::filesystem;

    std::error_code error;

    // Check whether both paths already refer to the same file.
    if (fs::exists(second, error) && !error) {
        error.clear();

        if (fs::equivalent(first, second, error) && !error) {
            return true;
        }
    }

    // Compare normalized absolute paths as a fallback.
    error.clear();
    fs::path first_path = fs::weakly_canonical(first, error);

    if (error) {
        error.clear();
        first_path = fs::absolute(first, error);

        if (error) {
            return false;
        }
    }

    error.clear();
    fs::path second_path = fs::weakly_canonical(second, error);

    if (error) {
        error.clear();
        second_path = fs::absolute(second, error);

        if (error) {
            return false;
        }
    }

    auto first_string = first_path.lexically_normal().string();
    auto second_string = second_path.lexically_normal().string();

    std::transform(
        first_string.begin(),
        first_string.end(),
        first_string.begin(),
        [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        }
    );

    std::transform(
        second_string.begin(),
        second_string.end(),
        second_string.begin(),
        [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        }
    );

    return first_string == second_string;
}

// Open a PCAP dumper for the supplied capture handle.
pcap_dumper_t* open_pcap_export(
    pcap_t* handle,
    const std::string& output_path
) {
    pcap_dumper_t* dumper = pcap_dump_open(
        handle,
        output_path.c_str()
    );

    if (dumper == nullptr) {
        std::cerr << "Failed to open PCAP export file: "
                  << pcap_geterr(handle) << "\n";
        return nullptr;
    }

    std::cout << "Exporting packets to: "
              << output_path << "\n";

    return dumper;
}
// Start live packet capture
void capture_live_packets() {

    pcap_if_t* devices = nullptr;
    char error_buffer[PCAP_ERRBUF_SIZE];

    if (pcap_findalldevs(&devices, error_buffer) == -1) {
        std::cerr << "Interface discovery failed: "
                  << error_buffer << "\n";
        return;
    }

    if (devices == nullptr) {
        std::cout << "No network interfaces available.\n";
        return;
    }

    std::vector<std::string> interface_names;

    std::cout << "\nSelect a network interface:\n";

    int index = 1;

    for (pcap_if_t* device = devices;
         device != nullptr;
         device = device->next) {

        interface_names.push_back(device->name);

        std::cout << "[" << index << "] "
                  << (device->description
                      ? device->description
                      : device->name)
                  << "\n";

        index++;
    }

    int choice;

    std::cout << "\nEnter interface number: ";
    std::cin >> choice;

    if (!std::cin || choice < 1 ||
        choice > static_cast<int>(interface_names.size())) {

        std::cout << "Invalid interface selection.\n";
        pcap_freealldevs(devices);
        return;
    }

    std::string selected_interface =
        interface_names[choice - 1];

    pcap_freealldevs(devices);

    // Select traffic filter
    std::string filter;

    std::cout << "\nSelect traffic filter:\n";
    std::cout << "[1] All traffic\n";
    std::cout << "[2] TCP only\n";
    std::cout << "[3] UDP only\n";
    std::cout << "[4] ICMP only\n";
    std::cout << "Choice: ";

    int filter_choice;
    std::cin >> filter_choice;

    switch (filter_choice) {
        case 1: filter = ""; break;
        case 2: filter = "tcp"; break;
        case 3: filter = "udp"; break;
        case 4: filter = "icmp"; break;

        default:
            std::cout << "Invalid filter selection.\n";
            return;
    }

    // Open network interface
    std::cout << "\nOpening interface...\n";

    pcap_t* handle = pcap_open_live(
        selected_interface.c_str(),
        BUFSIZ,
        1,
        1000,
        error_buffer
    );

    if (handle == nullptr) {
        std::cerr << "Could not open interface: "
                  << error_buffer << "\n";
        return;
    }

    // Compile and apply BPF filter
    if (!filter.empty()) {
        bpf_program compiled_filter;

        if (pcap_compile(
            handle,
            &compiled_filter,
            filter.c_str(),
            1,
            PCAP_NETMASK_UNKNOWN
        ) == -1) {

            std::cerr << "Filter compilation failed: "
                      << pcap_geterr(handle) << "\n";

            pcap_close(handle);
            return;
        }

        if (pcap_setfilter(handle, &compiled_filter) == -1) {
            std::cerr << "Failed to apply filter: "
                      << pcap_geterr(handle) << "\n";

            pcap_freecode(&compiled_filter);
            pcap_close(handle);
            return;
        }

        pcap_freecode(&compiled_filter);
    }
        // Optional PCAP export.
    std::string export_path;
    pcap_dumper_t* dumper = nullptr;

    if (ask_for_export_path(export_path)) {
        dumper = open_pcap_export(handle, export_path);
    }

    // Initialize statistics
    TrafficStats stats;
    IPv6CaptureStats ipv6_stats;

    int captured_count = 0;
    int fragmented_packets = 0;
    int non_initial_fragments = 0;

    auto last_dashboard_update =
        std::chrono::steady_clock::now();

    running = true;
    SetConsoleCtrlHandler(console_handler, TRUE);

    std::cout << "\nCapture started!\n";
    std::cout << "Interface: " << selected_interface << "\n";
    std::cout << "Filter: "
              << (filter.empty() ? "All traffic" : filter)
              << "\n";

    // Continuous capture loop
    while (running) {

        auto now = std::chrono::steady_clock::now();

        if (now - last_dashboard_update >=
            std::chrono::seconds(1)) {

            display_dashboard(stats, ipv6_stats);
            last_dashboard_update = now;
        }

        pcap_pkthdr* header = nullptr;
        const u_char* raw_packet = nullptr;

        int result = pcap_next_ex(
            handle,
            &header,
            &raw_packet
        );

        if (result == 0) {
            continue;
        }

        if (result == -1) {
            std::cerr << "\nCapture error: "
                      << pcap_geterr(handle) << "\n";
            break;
        }

        if (result == -2) {
            break;
        }

        captured_count++;
                // Save the original captured frame before decoding it.
        if (dumper != nullptr) {
            pcap_dump(
                reinterpret_cast<u_char*>(dumper),
                header,
                raw_packet
            );
        }

        std::span<const uint8_t> packet(
            reinterpret_cast<const uint8_t*>(raw_packet),
            header->caplen
        );

        // Decode Ethernet
        auto ethernet = decode_ethernet(packet);

        if (!ethernet) {
            continue;
        }

        // Handle IPv6 frames (EtherType 0x86DD).
        if (ethernet->header.ether_type == 0x86DD) {
            record_ipv6_packet(
                packet,
                ethernet->header.header_length,
                ipv6_stats
            );
            continue;
        }

        // Continue with the existing IPv4 processing path.
        if (ethernet->header.ether_type != 0x0800) {
            continue;
        }

        // Locate IPv4 header
        auto ethernet_header_length =
            ethernet->header.header_length;

        if (packet.size() < ethernet_header_length) {
            continue;
        }

        auto ipv4_bytes = packet.subspan(
            ethernet_header_length
        );

        // Decode IPv4
        auto ipv4 = decode_ipv4(ipv4_bytes);

        if (!ipv4) {
            continue;
        }

        std::size_t ip_header_length =
            ipv4->header.header_length;

        std::size_t ip_total_length =
            ipv4->header.total_length;

        if (ip_header_length > ip_total_length ||
            ip_total_length > ipv4_bytes.size()) {
            continue;
        }

        // Check IPv4 fragmentation
        bool is_fragmented =
            ipv4->header.more_fragments ||
            ipv4->header.fragment_offset > 0;

        if (is_fragmented) {
            fragmented_packets++;
        }

        if (ipv4->header.fragment_offset > 0) {
            non_initial_fragments++;
        }

        // Only decode transport headers in the first fragment
        if (ipv4->header.fragment_offset == 0) {

            auto transport_bytes = ipv4_bytes.subspan(
                ip_header_length,
                ip_total_length - ip_header_length
            );

           if (ipv4->header.protocol == 6) {
    (void)decode_tcp(transport_bytes);
}
else if (ipv4->header.protocol == 17) {
    (void)decode_udp(transport_bytes);
}
        }

        // Record packet exactly once
        stats.record_packet(
            *ipv4,
            header->caplen,
            ethernet->header
        );
    }

        SetConsoleCtrlHandler(console_handler, FALSE);

    // Flush and close the export file before closing the capture handle.
    if (dumper != nullptr) {
        if (pcap_dump_flush(dumper) == -1) {
            std::cerr << "Warning: Failed to flush PCAP export file.\n";
        }

        pcap_dump_close(dumper);
        std::cout << "PCAP export saved to: "
                  << export_path << "\n";
    }

    pcap_close(handle);

    std::cout << "\nCapture stopped.\n";

    std::cout << "Total frames received: "
              << captured_count << "\n";
    std::cout << "IPv6 packets analyzed: "
              << ipv6_stats.total_packets << "\n";

    std::cout << "Fragmented IPv4 packets: "
              << fragmented_packets << "\n";
    std::cout << "Non-initial IPv4 fragments: "
              << non_initial_fragments << "\n";

    std::cout << "IPv6 packets with Fragment header: "
              << ipv6_stats.fragmented_packets << "\n";
    std::cout << "First IPv6 fragments: "
              << ipv6_stats.first_fragments << "\n";
    std::cout << "Non-initial IPv6 fragments: "
              << ipv6_stats.non_initial_fragments << "\n";
    std::cout << "Atomic IPv6 fragments: "
              << ipv6_stats.atomic_fragments << "\n";

    display_dashboard(stats, ipv6_stats);
    stats.print_report();
}

// Analyze offline PCAP file
void analyze_pcap_file() {

    std::string file_path;

    std::cout << "\nEnter path to PCAP file: ";
    std::getline(std::cin >> std::ws, file_path);

    char error_buffer[PCAP_ERRBUF_SIZE];

    pcap_t* handle = pcap_open_offline(
        file_path.c_str(),
        error_buffer
    );

    if (handle == nullptr) {
        std::cerr << "Failed to open PCAP file: "
                  << error_buffer << "\n";
        return;
    }

    // Select protocol filter
    std::cout << "\nSelect protocol filter:\n";
    std::cout << "1. All packets\n";
    std::cout << "2. TCP only\n";
    std::cout << "3. UDP only\n";
    std::cout << "4. ICMP only\n";
    std::cout << "\nChoice: ";

    int filter_choice;
    std::cin >> filter_choice;

    std::string filter;

    switch (filter_choice) {
        case 1: filter = ""; break;
        case 2: filter = "tcp"; break;
        case 3: filter = "udp"; break;
        case 4: filter = "icmp"; break;

        default:
            std::cout << "Invalid filter choice.\n";
            pcap_close(handle);
            return;
    }

    // Apply BPF filter
    if (!filter.empty()) {

        bpf_program compiled_filter;

        if (pcap_compile(
            handle,
            &compiled_filter,
            filter.c_str(),
            1,
            PCAP_NETMASK_UNKNOWN
        ) == -1) {

            std::cerr << "Filter compilation failed: "
                      << pcap_geterr(handle) << "\n";

            pcap_close(handle);
            return;
        }

        if (pcap_setfilter(handle, &compiled_filter) == -1) {

            std::cerr << "Failed to apply filter: "
                      << pcap_geterr(handle) << "\n";

            pcap_freecode(&compiled_filter);
            pcap_close(handle);
            return;
        }

        pcap_freecode(&compiled_filter);
    }
        // Optional export of packets that pass the selected filter.
    std::string export_path;
    pcap_dumper_t* dumper = nullptr;

    if (ask_for_export_path(export_path)) {

        if (paths_refer_to_same_file(file_path, export_path)) {
            std::cerr << "Export path cannot be the same as "
                      << "the input PCAP file.\n";
        }
        else {
            dumper = open_pcap_export(handle, export_path);
        }
    }

    std::cout << "\nAnalyzing PCAP file...\n";

    TrafficStats stats;
    IPv6CaptureStats ipv6_stats;

    int captured_count = 0;
    int fragmented_packets = 0;
    int non_initial_fragments = 0;

    struct pcap_pkthdr* header = nullptr;
    const u_char* packet_data = nullptr;

    while (true) {

        int result = pcap_next_ex(
            handle,
            &header,
            &packet_data
        );

        if (result == -2) {
            break;
        }

        if (result == -1) {
            std::cerr << "PCAP read error: "
                      << pcap_geterr(handle) << "\n";
            break;
        }

        if (result == 0) {
            continue;
        }

        captured_count++;
                // Save the original packet before decoding it.
        if (dumper != nullptr) {
            pcap_dump(
                reinterpret_cast<u_char*>(dumper),
                header,
                packet_data
            );
        }

        std::span<const uint8_t> packet(
            reinterpret_cast<const uint8_t*>(packet_data),
            header->caplen
        );

        // Decode Ethernet
        auto ethernet = decode_ethernet(packet);

        if (!ethernet) {
            continue;
        }

        // Handle IPv6 frames (EtherType 0x86DD).
        if (ethernet->header.ether_type == 0x86DD) {
            record_ipv6_packet(
                packet,
                ethernet->header.header_length,
                ipv6_stats
            );
            continue;
        }

        // Continue with the existing IPv4 processing path.
        if (ethernet->header.ether_type != 0x0800) {
            continue;
        }

        // Locate IPv4 header
        auto ethernet_header_length =
            ethernet->header.header_length;

        if (packet.size() < ethernet_header_length) {
            continue;
        }

        auto ipv4_bytes = packet.subspan(
            ethernet_header_length
        );

        // Decode IPv4
        auto ipv4 = decode_ipv4(ipv4_bytes);

        if (!ipv4) {
            continue;
        }

        std::size_t ip_header_length =
            ipv4->header.header_length;

        std::size_t ip_total_length =
            ipv4->header.total_length;

        if (ip_header_length > ip_total_length ||
            ip_total_length > ipv4_bytes.size()) {
            continue;
        }

        // Check IPv4 fragmentation
        bool is_fragmented =
            ipv4->header.more_fragments ||
            ipv4->header.fragment_offset > 0;

        if (is_fragmented) {
            fragmented_packets++;
        }

        if (ipv4->header.fragment_offset > 0) {
            non_initial_fragments++;
        }

        // Only decode transport headers in the first fragment
     // Only the first fragment contains the beginning of the
// TCP or UDP header.
if (ipv4->header.fragment_offset == 0) {

    auto transport_bytes = ipv4_bytes.subspan(
        ipv4->header.header_length,
        ipv4->header.total_length - ipv4->header.header_length
    );

    if (ipv4->header.protocol == 6) {
        (void)decode_tcp(transport_bytes);
    }
    else if (ipv4->header.protocol == 17) {
        (void)decode_udp(transport_bytes);
    }
}

// Count every successfully decoded IPv4 packet,
// regardless of whether transport decoding succeeded.
stats.record_packet(
    *ipv4,
    header->caplen,
    ethernet->header
);
    }

       // Flush and close the export file before closing the input handle.
    if (dumper != nullptr) {
        if (pcap_dump_flush(dumper) == -1) {
            std::cerr << "Warning: Failed to flush PCAP export file.\n";
        }

        pcap_dump_close(dumper);
        std::cout << "PCAP export saved to: "
                  << export_path << "\n";
    }

    pcap_close(handle);
    std::cout << "\n========== PCAP ANALYSIS COMPLETE ==========\n";

    std::cout << "Total frames processed: "
              << captured_count << "\n";
    std::cout << "IPv6 packets analyzed: "
              << ipv6_stats.total_packets << "\n";

    std::cout << "Fragmented IPv4 packets: "
              << fragmented_packets << "\n";
    std::cout << "Non-initial IPv4 fragments: "
              << non_initial_fragments << "\n";

    std::cout << "IPv6 packets with Fragment header: "
              << ipv6_stats.fragmented_packets << "\n";
    std::cout << "First IPv6 fragments: "
              << ipv6_stats.first_fragments << "\n";
    std::cout << "Non-initial IPv6 fragments: "
              << ipv6_stats.non_initial_fragments << "\n";
    std::cout << "Atomic IPv6 fragments: "
              << ipv6_stats.atomic_fragments << "\n";

    std::cout << "IPv6 TCP headers decoded: "
              << ipv6_stats.tcp_headers_decoded << "\n";
    std::cout << "IPv6 UDP headers decoded: "
              << ipv6_stats.udp_headers_decoded << "\n";
    std::cout << "IPv6 transport decode failures: "
              << ipv6_stats.transport_decode_failures << "\n";

    if (!ipv6_stats.recent_transport_details.empty()) {
        std::cout << "Recent IPv6 TCP/UDP traffic:\n";
        for (const auto& detail : ipv6_stats.recent_transport_details) {
            std::cout << "  " << detail << "\n";
        }
    }

    stats.print_report();
}
