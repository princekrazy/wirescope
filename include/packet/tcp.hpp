
#pragma once

#include <cstdint>

struct TCPHeader {
    uint16_t source_port;
    uint16_t destination_port;

    uint32_t sequence_number;
    uint32_t acknowledgment_number;

    uint8_t header_length;

    bool urg;
    bool ack;
    bool psh;
    bool rst;
    bool syn;
    bool fin;
};
