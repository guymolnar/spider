#include "PortTracker.hpp"

#include <stdexcept>

PortTracker::PortTracker(std::chrono::steady_clock::duration window) : _window(window)
{
    if (_window.count() <= 0)
    {
        throw std::invalid_argument("port tracker window must be positive");
    }
}

void PortTracker::record(uint32_t srcIp, uint16_t dstPort, std::chrono::steady_clock::time_point now)
{
    std::lock_guard<std::mutex> lock(_mutex);

    // creates the source and the port if they are new
    auto [it, inserted] = _sources[srcIp].try_emplace(dstPort, now);

    // the two capture threads can arrive out of order, so never move the time backwards
    if (!inserted && now > it->second)
    {
        it->second = now;
    }
}

uint32_t PortTracker::distinctPorts(uint32_t srcIp, std::chrono::steady_clock::time_point now) const
{
    std::lock_guard<std::mutex> lock(_mutex);

    auto source = _sources.find(srcIp);
    if (source == _sources.end())
    {
        return 0;
    }

    // the map can still hold expired ports that the cleanup thread has not erased yet, so check each one
    uint32_t count = 0;
    for (const auto& [port, lastSeen] : source->second)
    {
        if (now - lastSeen < _window)
        {
            count++;
        }
    }
    return count;
}
