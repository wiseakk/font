// Runs the actual firmware UART decoder, HTTP routes and messenger on a host.
#include "../../firmware/src/main.cpp"
#include <iostream>

uint32_t clockOffset = 0;
extern "C" { scan_done_cb_t pending_scan = nullptr; bss_info* fixture_scan = nullptr; }
std::string queuedRequest, response, dataDir;

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    dataDir = argv[1];
    Serial.fd = std::stoi(argv[2]);
    setup();

    std::string line;
    while (true) {
        pollfd input{STDIN_FILENO, POLLIN, 0};
        if (poll(&input, 1, 2) > 0) {
            if (!std::getline(std::cin, line)) break;
            if (line.rfind("TIME ", 0) == 0) {
                while (Serial.available()) pollUart();
                clockOffset += std::stoul(line.substr(5));
                loop();
                std::cout << "OK" << std::endl;
            } else if (line.rfind("WIRE ", 0) == 0) {
                for (size_t i = 5; i + 1 < line.size(); i += 2)
                    wire.feed(static_cast<char>(std::stoul(line.substr(i, 2), nullptr, 16)), millis(), sendLine, nullptr, extension);
                std::cout << "OK" << std::endl;
            } else if (line.rfind("HTTP ", 0) == 0) {
                response.clear();
                for (size_t i = 5; i + 1 < line.size(); i += 2)
                    queuedRequest += static_cast<char>(std::stoul(line.substr(i, 2), nullptr, 16));
                // Feed in the same slices as on the ESP; expire an incomplete simulated request.
                for (int i = 0; i < 10; ++i) loop();
                if (client.connected()) {
                    clockOffset += 1801;
                    loop();
                }
                constexpr char digits[] = "0123456789abcdef";
                for (unsigned char c : response) std::cout << digits[c >> 4] << digits[c & 15];
                std::cout << std::endl;
            }
        }
        loop();
        if (pending_scan) {
            auto callback = pending_scan;
            pending_scan = nullptr;
            callback(fixture_scan, OK);
        }
    }
}
