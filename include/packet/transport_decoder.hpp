
#pragma once

#include "tcp.hpp"
#include "udp.hpp"

#include <optional>
#include <span>
#include <cstdint>

std::optional<TCPHeader> decode_tcp(
    std::span<const uint8_t> packet
);

std::optional<UDPHeader> decode_udp(
    std::span<const uint8_t> packet
);
