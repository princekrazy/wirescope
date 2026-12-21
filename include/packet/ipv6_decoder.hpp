#pragma once

#include "ipv6.hpp"

#include <optional>
#include <span>
#include <cstdint>
#include <string>

std::optional<IPv6Packet> decode_ipv6(
    std::span<const uint8_t> packet
);

std::string format_ipv6(
    const std::array<uint8_t, 16>& ip
);