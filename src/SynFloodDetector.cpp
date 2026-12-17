#include "SynFloodDetector.hpp"

#include "Logger.hpp"

#include <arpa/inet.h>
#include <chrono>
#include <string>

SynFloodDetector::SynFloodDetector(PacketCounter& counter, uint32_t threshold, Logger& logger)
    : _counter(counter), _threshold(threshold), _logger(logger)
{
}

bool SynFloodDetector::wants(const Packet& packet) const
{
    // syn packets only: counting acks would flag a host that is being scanned legitimately
    return packet.ip4 && packet.tcp && (packet.tcp->th_flags & (TH_SYN | TH_ACK)) == TH_SYN;
    //(TH_SYN | TH_ACK)) == TH_SYN filters out only packets with syn and no ack, which is the first packet of a TCP handshake
}