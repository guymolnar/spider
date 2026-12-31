#pragma once

#include <chrono>
#include <cstdint>
#include <mutex>
#include <unordered_map>

#include "Detector.hpp"
#include "PacketCounter.hpp"
#include "PortTracker.hpp"

class Logger;

class PortScanDetector : public Detector
{
public:
    PortScanDetector(PortTracker& ports, PacketCounter& unreachables, uint32_t threshold,
                     std::chrono::steady_clock::duration window, Logger& logger);

    bool inspect(const Packet& packet) override;
    bool wants(const Packet& packet) const override;

private:
    bool shouldAlert(uint32_t srcIp, std::chrono::steady_clock::time_point now);

    PortTracker& _ports;            // source -> distinct ports it contacted
    PacketCounter& _unreachables;   // scanner -> port unreachable messages it got back
    uint32_t _threshold;
    std::chrono::steady_clock::duration _window;
    std::unordered_map<uint32_t, std::chrono::steady_clock::time_point> _lastAlert;
    std::mutex _alertMutex;         // both capture threads use _lastAlert
    Logger& _logger;
};