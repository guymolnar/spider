#pragma once

#include <chrono>
#include <cstdint>
#include <mutex>
#include <unordered_map>

// Remembers which destination ports each source contacted in the last window.
// PacketCounter answers "how many packets", this answers "how many different ports".
class PortTracker
{
public:
    PortTracker(std::chrono::steady_clock::duration window);

    // dstPort is in host byte order (after ntohs)
    void record(uint32_t srcIp, uint16_t dstPort, std::chrono::steady_clock::time_point now);

    uint32_t distinctPorts(uint32_t srcIp, std::chrono::steady_clock::time_point now) const;

    void clearIdle(std::chrono::steady_clock::time_point now);

private:
    // port -> last time this source contacted it
    using PortMap = std::unordered_map<uint16_t, std::chrono::steady_clock::time_point>;

    std::chrono::steady_clock::duration _window;
    std::unordered_map<uint32_t, PortMap> _sources;   // source ip -> its ports
    mutable std::mutex _mutex;                        // both capture threads and the cleanup thread use _sources
};
