
#pragma once

#include "ethernet.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>

std::optional<EthernetFrame> decode_ethernet(
    std::span<const uint8_t> packet
);

std::string format_mac(
    const std::array<uint8_t, 6>& mac
);
