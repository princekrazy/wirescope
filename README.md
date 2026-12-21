# WireScope

**A lightweight network traffic analyzer built with C++20 and Npcap.**

WireScope is a Windows-based network traffic analyzer that captures, decodes, analyzes, and exports network packets in real time or from existing PCAP files.

The project explores low-level networking, packet parsing, protocol analysis, and systems programming using modern C++.

## Features

### Packet Capture

- Live network traffic capture using Npcap.
- Offline analysis of existing PCAP files.
- BPF-based packet filtering.
- Graceful shutdown using `Ctrl+C`.

### Protocol Decoding

- Ethernet frame parsing.
- IEEE 802.1Q VLAN support.
- Q-in-Q (stacked VLAN) support.
- IPv4 header decoding.
- IPv6 header decoding.
- IPv6 extension header traversal.
- TCP header decoding, including ports and flags.
- UDP header decoding, including ports and datagram length.
- IPv4 fragmentation detection.
- IPv6 fragment header parsing.

### Traffic Analysis

- Total packets captured.
- Total bytes processed.
- Protocol distribution.
- Source IP tracking.
- Top source IP statistics.
- Throughput and packets-per-second calculations.
- VLAN and IPv6 traffic statistics.
- Recent TCP and UDP packet details.

### PCAP Export

- Export live captured traffic to PCAP files.
- Export offline analysis results to new PCAP files.
- Preserve original captured packet data.
- Export filtered traffic based on the selected BPF filter.

### Testing

- Automated tests for packet decoding.
- IPv6 header and extension header tests.
- TCP and UDP decoding tests.
- VLAN and Q-in-Q tests.
- Traffic statistics tests.
- CTest integration.

## Technology Stack

| Technology | Purpose                                |
| ---------- | -------------------------------------- |
| C++20      | Core application and packet processing |
| Npcap      | Network packet capture                 |
| CMake      | Build configuration                    |
| MSVC       | C++ compiler                           |
| CTest      | Automated testing                      |
| BPF        | Packet filtering                       |

## Architecture

WireScope separates packet capture, protocol decoding, and traffic analysis into distinct components.

```text
Network Interface / PCAP File
              |
              v
       Npcap / libpcap
              |
              v
       Packet Capture
              |
              v
       Ethernet Decoder
              |
       +------+------+
       |             |
       v             v
   IPv4 Decoder  IPv6 Decoder
       |             |
       +------+------+
              |
              v
      Transport Decoder
              |
         TCP / UDP
              |
              v
        Traffic Stats
              |
              v
       Console Dashboard
              |
              v
          PCAP Export
```

## Requirements

- Windows 10 or later.
- Visual Studio with the MSVC C++ compiler.
- CMake 3.20 or later.
- Npcap.
- Npcap SDK.

## Installation

### 1. Install Npcap

Download and install Npcap:

https://npcap.com/

### 2. Download the Npcap SDK

Download the Npcap SDK and extract it.

Update the SDK path in `CMakeLists.txt` if your installation directory differs.

### 3. Clone the repository

```bash
git clone https://github.com/princekrazy/wirescope.git
cd wirescope
```

### 4. Configure the project

```powershell
cmake -S . -B build
```

### 5. Build

```powershell
cmake --build build
```

### 6. Run WireScope

```powershell
.\build\Debug\wirescope.exe
```

Depending on your build configuration, the executable may be located in a different build directory.

## Running Tests

Build the project first:

```powershell
cmake --build build
```

Run the automated test suite:

```powershell
ctest --test-dir build -C Debug --output-on-failure
```

You can also run individual test executables:

```powershell
.\build\Debug\wirescope_tests.exe
.\build\Debug\wirescope_stats_tests.exe
.\build\Debug\wirescope_ipv6_tests.exe
```

## Usage

WireScope provides two primary operating modes:

**1. Live Packet Capture**

Capture traffic from a network interface, inspect decoded packets, monitor traffic statistics, and optionally export captured packets to a PCAP file.

**2. Offline PCAP Analysis**

Load an existing PCAP file, apply protocol filters, inspect decoded traffic, and optionally export the filtered packets to another PCAP file.

## Current Limitations

- IPv4 and IPv6 fragment reassembly is not implemented.
- IPv6 transport decoding skips non-initial fragments.
- Only TCP and UDP transport headers are decoded.
- The application currently targets Windows and relies on Npcap.

## Future Improvements

Potential future enhancements include:

- JSON output for machine-readable packet analysis.
- Additional protocol support.
- More advanced traffic analysis.
- Cross-platform packet capture support.

## What I Learned

Building WireScope provided practical experience with:

- Modern C++ and memory-safe packet parsing.
- Network protocols and packet structure.
- Ethernet, IPv4, IPv6, TCP, and UDP.
- Working with raw packet data and binary offsets.
- Network capture APIs and BPF filtering.
- Handling malformed and truncated packets.
- CMake-based project organization.
- Automated testing and debugging.
- Separating networking, decoding, and application logic.

## Author

**Prince Kuvenga**

Computer Science student interested in systems programming, networking, cybersecurity, and software engineering.

- GitHub: https://github.com/princekrazy
- Portfolio: https://princekuvenga.com

---

_WireScope is an educational and portfolio project built to explore network traffic analysis and systems programming with C++._
