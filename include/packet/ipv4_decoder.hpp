
#pragma once

#include "ipv4.hpp"

#include <optional>
#include <span>
#include <cstdint>
#include <string>

std::optional<IPv4Packet> decode_ipv4(
    std::span<const uint8_t> packet
);

std::string format_ip(
    const std::array<uint8_t, 4>& ip
);
