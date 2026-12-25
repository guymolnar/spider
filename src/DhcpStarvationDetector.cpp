#include "DhcpStarvationDetector.hpp"

#include "Logger.hpp"

#include <arpa/inet.h>
#include <chrono>
#include <string>

DhcpStarvationDetector::DhcpStarvationDetector(PacketCounter& counter, uint32_t threshold, Logger& logger)
    : _counter(counter), _threshold(threshold), _logger(logger)
{
}

bool DhcpStarvationDetector::wants(const Packet& packet) const
{
    return packet.dhcp && packet.dhcpMsgType == 1; // DHCPDISCOVER
}

bool DhcpStarvationDetector::inspect(const Packet& packet)
{
    auto now = std::chrono::steady_clock::now();
    const uint32_t key = 0; // one key for every DISCOVER, so this is the total rate

    _counter.record(key, now);

    uint32_t rate = _counter.rate(key, now);
    if (rate > _threshold)
    {
        // rate grows by one per packet, so it equals threshold + 1 once per flood: log only then
        if (rate == _threshold + 1)
        {
            _logger.log(std::string("ALERT dhcp starvation rate=") + std::to_string(rate) +
                        " threshold=" + std::to_string(_threshold) +
                        " path=" + (packet.source == Source::Inline ? "inline" : "mirror"));
        }
        return true;
    }
    return false;
}