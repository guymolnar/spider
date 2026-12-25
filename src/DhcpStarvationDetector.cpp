#include "DhcpStarvationDetector.hpp"

#include "Logger.hpp"

#include <arpa/inet.h>
#include <chrono>
#include <string>
#include <algorithm>

DhcpStarvationDetector::DhcpStarvationDetector(uint32_t threshold, std::chrono::steady_clock::duration window,
                                               std::chrono::steady_clock::duration cooldown,
                                               double rate, double burst, Logger& logger)
    : _window(window), _cooldown(cooldown), _rate(rate), _burst(burst), _threshold(threshold), _logger(logger)
{
}

bool DhcpStarvationDetector::wants(const Packet& packet) const
{
    return packet.source == Source::Inline && packet.dhcp &&
           (packet.dhcpMsgType == 1 || packet.dhcpMsgType == 3);   // DISCOVER or REQUEST
}

// prune entries older than the window from one of the MAC maps
static void prune(std::unordered_map<uint64_t, std::chrono::steady_clock::time_point>& macs,
                  std::chrono::steady_clock::time_point now,
                  std::chrono::steady_clock::duration window)
{
    for (auto it = macs.begin(); it != macs.end(); )
    {
        if (now - it->second > window)
        {
            it = macs.erase(it);
        }
        else
        {
            ++it;
        }
    }
}

bool DhcpStarvationDetector::inspect(const Packet& packet)
{
    auto now = std::chrono::steady_clock::now();

    // pack the 6-byte client hardware address into one integer so it can key the maps
    uint64_t mac = 0;
    for (int i = 0; i < 6; ++i)
    {
        mac = (mac << 8) | packet.dhcp->chaddr[i];
    }

    // --- detection: count distinct MACs in the window, alert once per flood ---
    _seen[mac] = now;
    prune(_seen, now, _window);
    uint32_t distinct = static_cast<uint32_t>(_seen.size());
    const bool underAttack = distinct > _threshold;

    if (underAttack && now - _lastAlert > _cooldown)
    {
        _lastAlert = now;
        _logger.log(std::string("ALERT dhcp starvation distinct_macs=") + std::to_string(distinct) +
                    " threshold=" + std::to_string(_threshold) +
                    " window_ms=" + std::to_string(
                        std::chrono::duration_cast<std::chrono::milliseconds>(_window).count()));
    }

    // --- mitigation: only throttle while a flood is happening ---
    prune(_admitted, now, _window);

    if (!underAttack)
    {
        return false;   // normal times: let every DHCP client through
    }
    if (_admitted.count(mac))
    {
        _admitted[mac] = now;   // already admitted: refresh and let its handshake continue
        return false;
    }

    // a brand-new client during a flood: it has to spend a token to get in
    double elapsed = std::chrono::duration<double>(now - _lastRefill).count();
    _tokens = std::min(_burst, _tokens + elapsed * _rate);
    _lastRefill = now;

    if (_tokens >= 1.0)
    {
        _tokens -= 1.0;
        _admitted[mac] = now;   // admit it
        return false;
    }
    return true;   // bucket empty: drop this new client (the attacker, once throttled)
}