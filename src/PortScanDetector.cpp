#include "PortScanDetector.hpp"

#include "Logger.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <string>

static bool isSyn(const Packet& packet)
{
    return packet.tcp && (packet.tcp->th_flags & (TH_SYN | TH_ACK)) == TH_SYN;
}

static bool isPortUnreachable(const Packet& packet)
{
    return packet.icmp && packet.icmp->type == ICMP_DEST_UNREACH && packet.icmp->code == ICMP_PORT_UNREACH;
}

// a server answering many clients (dns for example) also sends to many ports, but it is not scanning
static bool isUdpProbe(const Packet& packet)
{
    if (!packet.udp)
    {
        return false;
    }
    bool looksLikeReply = ntohs(packet.udp->source) < 1024 && ntohs(packet.udp->dest) >= 32768;
    return !looksLikeReply;
}

PortScanDetector::PortScanDetector(PortTracker& ports, PacketCounter& unreachables, uint32_t threshold,
                                   std::chrono::steady_clock::duration window, Logger& logger)
    : _ports(ports), _unreachables(unreachables), _threshold(threshold), _window(window), _logger(logger)
{
}

bool PortScanDetector::wants(const Packet& packet) const
{
    return packet.ip4 && (isSyn(packet) || isUdpProbe(packet) || isPortUnreachable(packet));
}

bool PortScanDetector::inspect(const Packet& packet)
{
    auto now = std::chrono::steady_clock::now();

    if (packet.icmp)
    {
        // sent by the scanned host, so the scanner is the destination
        _unreachables.record(packet.ip4->ip_dst.s_addr, now);
        return false;
    }

    uint32_t src = packet.ip4->ip_src.s_addr;
    uint16_t dstPort = ntohs(packet.tcp ? packet.tcp->dest : packet.udp->dest);
    _ports.record(src, dstPort, now);

    uint32_t ports = _ports.distinctPorts(src, now);
    // capped by ports, so forged icmp messages alone can't get an innocent host blocked
    uint32_t unreachable = std::min(_unreachables.rate(src, now), ports);

    if (ports + unreachable <= _threshold)
    {
        return false;
    }

    if (shouldAlert(src, now))
    {
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &packet.ip4->ip_src, ip, sizeof(ip));
        _logger.log(std::string("ALERT port scan src=") + ip +
                    " proto=" + (packet.tcp ? "tcp" : "udp") +
                    " ports=" + std::to_string(ports) +
                    " unreachable=" + std::to_string(unreachable) +
                    " threshold=" + std::to_string(_threshold) +
                    " path=" + (packet.source == Source::Inline ? "inline" : "mirror"));
    }
    return true;
}

// at most one alert per source per window
bool PortScanDetector::shouldAlert(uint32_t srcIp, std::chrono::steady_clock::time_point now)
{
    std::lock_guard<std::mutex> lock(_alertMutex);

    // drop old entries, so the map doesn't grow forever
    for (auto it = _lastAlert.begin(); it != _lastAlert.end();)
    {
        if (now - it->second >= _window)
        {
            it = _lastAlert.erase(it);
        }
        else
        {
            ++it;
        }
    }
    return _lastAlert.try_emplace(srcIp, now).second;   // true only if it wasn't there
}