#pragma once

#include <chrono>
#include <cstdint>
#include <unordered_map>

#include "Detector.hpp"

class Logger;

class DhcpStarvationDetector : public Detector
{
public:
    DhcpStarvationDetector(uint32_t threshold, std::chrono::steady_clock::duration window,
                           std::chrono::steady_clock::duration cooldown,
                           double rate, double burst, Logger& logger);
    bool inspect(const Packet& packet) override;
    bool wants(const Packet& packet) const override;

private:
    std::unordered_map<uint64_t, std::chrono::steady_clock::time_point> _seen;      // detection: distinct MACs
    std::unordered_map<uint64_t, std::chrono::steady_clock::time_point> _admitted;  
    std::chrono::steady_clock::duration _window;
    std::chrono::steady_clock::duration _cooldown;
    double _rate;  
    double _burst;
    double _tokens = 0.0; 
    std::chrono::steady_clock::time_point _lastRefill{}; 
    std::chrono::steady_clock::time_point _lastAlert{};
    uint32_t _threshold;
    Logger& _logger;
};
