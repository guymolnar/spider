#pragma once

#include <cstdint>

#include "Detector.hpp"
#include "PacketCounter.hpp"

class Logger;

class SynFloodDetector : public Detector
{
public:
    SynFloodDetector(PacketCounter& counter, uint32_t threshold, Logger& logger);

    bool inspect(const Packet& packet) override;
    bool wants(const Packet& packet) const override;

private:
    PacketCounter& _counter; 
    uint32_t _threshold;
    Logger& _logger;
};
