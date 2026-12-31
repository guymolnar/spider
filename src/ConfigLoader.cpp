#include "ConfigLoader.hpp"

#include <arpa/inet.h>
#include <stdexcept>

/*
    Turns the text from ConfigParser into a Config.
    It starts from the defaults in Config.hpp, so the file only has to hold what it changes.
    Anything it does not know, a section, a key or a bad value, stops spider at startup
    with the exact place, instead of being ignored and running with a value nobody meant.
*/

Config ConfigLoader::load(const std::string& path)
{
    Config config;   // the defaults, the file only overrides them

    for (const auto& [name, section] : ConfigParser::parse(path))
    {
        if (name == "general")
        {
            loadGeneral(section, config.general);
        }
        else if (name == "arp_spoofing")
        {
            loadArpSpoofing(section, config.arpSpoofing);
        }
        else if (name == "icmp_flood")
        {
            loadIcmpFlood(section, config.icmpFlood);
        }
        else if (name == "syn_flood")
        {
            loadSynFlood(section, config.synFlood);
        }
        else if (name == "udp_flood")
        {
            loadUdpFlood(section, config.udpFlood);
        }
        else if (name == "dhcp_starvation")
        {
            loadDhcpStarvation(section, config.dhcpStarvation);
        }
        else if (name == "port_scan")
        {
            loadPortScan(section, config.portScan);
        }
        else
        {
            throw std::runtime_error("config: unknown section [" + name + "]");
        }
    }
    return config;
}

void ConfigLoader::loadGeneral(const RawSection& section, GeneralConfig& out)
{
    for (const auto& [key, value] : section.keys)
    {
        std::string where = "config [general] " + key + ": ";
        if (key == "lan_interface")
        {
            out.lanInterface = toText(where, value.text);
        }
        else if (key == "router_ip")
        {
            out.routerIp = toIp(where, value.text);
        }
        else if (key == "log_file")
        {
            out.logFile = toText(where, value.text);
        }
        else if (key == "queue_num")
        {
            out.queueNum = static_cast<uint16_t>(toUint(where, value.text, 0, 65535));
        }
        else
        {
            throw std::runtime_error(where + "unknown key");
        }
    }
}

void ConfigLoader::loadArpSpoofing(const RawSection& section, ArpSpoofingConfig& out)
{
    for (const auto& [key, value] : section.keys)
    {
        std::string where = "config [arp_spoofing] " + key + ": ";
        if (key == "enabled")
        {
            out.enabled = toBool(where, value.text);
        }
        else if (key == "probe_timeout_ms")
        {
            out.probeTimeout = toMs(where, value.text);
        }
        else if (key == "alert_cooldown_ms")
        {
            out.alertCooldown = toMs(where, value.text);
        }
        else if (key == "correction_interval_ms")
        {
            out.correctionInterval = toMs(where, value.text);
        }
        else
        {
            throw std::runtime_error(where + "unknown key");
        }
    }
}

void ConfigLoader::loadIcmpFlood(const RawSection& section, IcmpFloodConfig& out)
{
    for (const auto& [key, value] : section.keys)
    {
        std::string where = "config [icmp_flood] " + key + ": ";
        if (key == "enabled")
        {
            out.enabled = toBool(where, value.text);
        }
        else if (key == "threshold")
        {
            out.threshold = toUint(where, value.text, 1, UINT32_MAX);   // 0 would flag every ping
        }
        else if (key == "window_ms")
        {
            out.window = toMs(where, value.text);
        }
        else
        {
            throw std::runtime_error(where + "unknown key");
        }
    }
}

void ConfigLoader::loadSynFlood(const RawSection& section, SynFloodConfig& out)
{
    for (const auto& [key, value] : section.keys)
    {
        std::string where = "config [syn_flood] " + key + ": ";
        if (key == "enabled")
        {
            out.enabled = toBool(where, value.text);
        }
        else if (key == "threshold")
        {
            out.threshold = toUint(where, value.text, 1, UINT32_MAX);   // 0 would flag every ping
        }
        else if (key == "window_ms")
        {
            out.window = toMs(where, value.text);
        }
        else
        {
            throw std::runtime_error(where + "unknown key");
        }
    }
}

void ConfigLoader::loadUdpFlood(const RawSection& section, UdpFloodConfig& out)
{
    for (const auto& [key, value] : section.keys)
    {
        std::string where = "config [udp_flood] " + key + ": ";
        if (key == "enabled")
        {
            out.enabled = toBool(where, value.text);
        }
        else if (key == "threshold")
        {
            out.threshold = toUint(where, value.text, 1, UINT32_MAX);
        }
        else if (key == "window_ms")
        {
            out.window = toMs(where, value.text);
        }
        else
        {
            throw std::runtime_error(where + "unknown key");
        }
    }
}


void ConfigLoader::loadDhcpStarvation(const RawSection& section, DhcpStarvationConfig& out)
{
    for (const auto& [key, value] : section.keys)
    {
        std::string where = "config [dhcp_starvation] " + key + ": ";
        if (key == "enabled")
        {
            out.enabled = toBool(where, value.text);
        }
        else if (key == "threshold")
        {
            out.threshold = toUint(where, value.text, 1, UINT32_MAX);
        }
        else if (key == "window_ms")
        {
            out.window = toMs(where, value.text);
        }
        else if (key == "alert_cooldown_ms")
        {
            out.alertCooldown = toMs(where, value.text);
        }
        else if (key == "rate")
        {
            out.rate = toUint(where, value.text, 1, UINT32_MAX);
        }
        else if (key == "burst")
        {
            out.burst = toUint(where, value.text, 1, UINT32_MAX);
        }
        else
        {
            throw std::runtime_error(where + "unknown key");
        }
    }
}

void ConfigLoader::loadPortScan(const RawSection& section, PortScanConfig& out)
{
    for (const auto& [key, value] : section.keys)
    {
        std::string where = "config [port_scan] " + key + ": ";
        if (key == "enabled")
        {
            out.enabled = toBool(where, value.text);
        }
        else if (key == "threshold")
        {
            out.threshold = toUint(where, value.text, 1, UINT32_MAX);
        }
        else if (key == "window_ms")
        {
            out.window = toMs(where, value.text);
        }
        else
        {
            throw std::runtime_error(where + "unknown key");
        }
    }
}

bool ConfigLoader::toBool(const std::string& where, const std::string& text)
{
    if (text == "true")
    {
        return true;
    }
    if (text == "false")
    {
        return false;
    }
    throw std::runtime_error(where + "expected true or false, got '" + text + "'");
}

uint32_t ConfigLoader::toUint(const std::string& where, const std::string& text, uint32_t min, uint32_t max)
{
    // stoul alone would accept "-1" (it wraps around) and "12abc", so only plain digits get through
    if (text.empty() || text.find_first_not_of("0123456789") != std::string::npos)
    {
        throw std::runtime_error(where + "expected a whole number, got '" + text + "'");
    }
    // 10 digits or more may not fit in 32 bits, and no value of ours is that big
    if (text.size() > 9)
    {
        throw std::runtime_error(where + "number too large: " + text);
    }

    uint32_t value = static_cast<uint32_t>(std::stoul(text));
    if (value < min || value > max)
    {
        throw std::runtime_error(where + "must be between " + std::to_string(min) + " and " + std::to_string(max) + ", got " + text);
    }
    return value;
}

std::chrono::milliseconds ConfigLoader::toMs(const std::string& where, const std::string& text)
{
    // a time of 0 makes no sense anywhere, a window of 0 would even crash PacketCounter
    return std::chrono::milliseconds(toUint(where, text, 1, UINT32_MAX));
}

uint32_t ConfigLoader::toIp(const std::string& where, const std::string& text)
{
    in_addr addr;
    if (inet_pton(AF_INET, text.c_str(), &addr) != 1)
    {
        throw std::runtime_error(where + "expected an ipv4 address, got '" + text + "'");
    }
    return addr.s_addr;   // network order
}

std::string ConfigLoader::toText(const std::string& where, const std::string& text)
{
    // the parser allows "key =" with nothing after it, which is never a valid name or path
    if (text.empty())
    {
        throw std::runtime_error(where + "value is empty");
    }
    return text;
}