#include "DhcpStarvationDetector.hpp"

#include "Logger.hpp"

#include <arpa/inet.h>
#include <chrono>
#include <string>

DhcpStarvationDetector::DhcpStarvationDetector(uint32_t threshold, std::chrono::steady_clock::duration window,
                                               std::chrono::steady_clock::duration cooldown, Logger& logger)
    : _window(window), _cooldown(cooldown), _threshold(threshold), _logger(logger)
{
}

bool DhcpStarvationDetector::wants(const Packet& packet) const
{
    return packet.source == Source::Inline && packet.dhcp && (packet.dhcpMsgType == 1 || packet.dhcpMsgType == 3); 
}

bool DhcpStarvationDetector::inspect(const Packet& packet)
{
    auto now = std::chrono::steady_clock::now();

    // pack the 6-byte client hardware address into one integer so it can key the map
    uint64_t mac = 0;
    for (int i = 0; i < 6; ++i)
    {
        mac = (mac << 8) | packet.dhcp->chaddr[i];
    }
    _seen[mac] = now;   // new client, or refresh one we already counted

    // drop clients not seen within the window, so _seen holds only the current window
    for (auto it = _seen.begin(); it != _seen.end(); )
    {
        if (now - it->second > _window)
        {
            it = _seen.erase(it);
        }
        else
        {
            ++it;
        }
    }

    uint32_t distinct = static_cast<uint32_t>(_seen.size());
    if (distinct > _threshold)
    {
        // _seen shrinks as clients expire, so the count can cross the line many times:
        // the cooldown keeps it to one alert per flood
        if (now - _lastAlert > _cooldown)
        {
            _lastAlert = now;
            _logger.log(std::string("ALERT dhcp starvation distinct_macs=") + std::to_string(distinct) +
                        " threshold=" + std::to_string(_threshold) +
                        " window_ms=" + std::to_string(
                            std::chrono::duration_cast<std::chrono::milliseconds>(_window).count()));
        }
        return true;
    }
    return false;
}