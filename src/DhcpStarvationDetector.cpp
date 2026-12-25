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