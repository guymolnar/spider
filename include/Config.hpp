#pragma once

#include <arpa/inet.h>
#include <chrono>
#include <cstdint>
#include <string>

/*
    The layout of spider.conf as typed values, one struct per [section].
    ConfigParser only gives text, ConfigLoader fills these structs from it.
    Every field has a default equal to what spider used before the config file,
    so a key missing from the file keeps today's behaviour.
*/

struct GeneralConfig
{
    std::string lanInterface = "eth0";
    uint32_t routerIp = inet_addr("10.0.1.254");   // network order, like Engine expects
    std::string logFile = "/var/log/spider.log";
    uint16_t queueNum = 0;
};

struct ArpSpoofingConfig
{
    bool enabled = true;
    std::chrono::milliseconds probeTimeout{1000};        // how long we collect answers to our probe
    std::chrono::milliseconds alertCooldown{5000};       // at most one alert per ip in this time
    std::chrono::milliseconds correctionInterval{1000};  // at most one corrective arp per ip in this time
};

struct IcmpFloodConfig
{
    bool enabled = true;
    uint32_t threshold = 100;                      // echo requests per source per window
    std::chrono::milliseconds window{1000};
};

struct SynFloodConfig
{
    bool enabled = true;
    uint32_t threshold = 100;                      // echo requests per source per window
    std::chrono::milliseconds window{1000};
};

struct UdpFloodConfig
{
    bool enabled = true;
    uint32_t threshold = 100;                      // packets per source per window
    std::chrono::milliseconds window{1000};
};

struct DhcpStarvationConfig
{
    bool enabled = true;
    uint32_t threshold = 40;                        // distinct client MACs per window before it is a flood
    std::chrono::milliseconds window{30000};        // how long a client MAC counts toward the total
    std::chrono::milliseconds alertCooldown{5000};  // at most one alert in this time
    uint32_t rate = 3;                              // new clients per second admitted while under attack
    uint32_t burst = 5;                             // new clients allowed at once before throttling kicks in
    
};

struct PortScanConfig
{
    bool enabled = true;
    uint32_t threshold = 20;                       // scan score per source per window
    std::chrono::milliseconds window{5000};
};

struct Config
{
    GeneralConfig general;
    ArpSpoofingConfig arpSpoofing;
    IcmpFloodConfig icmpFlood;
    SynFloodConfig synFlood;
    UdpFloodConfig udpFlood;
    DhcpStarvationConfig dhcpStarvation;
    PortScanConfig portScan;
};