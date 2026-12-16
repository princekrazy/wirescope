
#include <iostream>
#include "packet/capture.hpp"

int main() {
    std::cout << "====================================\n";
    std::cout << "          WireScope v1.0\n";
    std::cout << "====================================\n";

    capture_live_packets();

    return 0;
}
