#pragma once

#include <chrono>
#include <cstdint>
#include <string>

#include "Config.hpp"
#include "ConfigParser.hpp"

class ConfigLoader
{
public:
    static Config load(const std::string& path);

private:
    static void loadGeneral(const RawSection& section, GeneralConfig& out);
    static void loadArpSpoofing(const RawSection& section, ArpSpoofingConfig& out);
    static void loadIcmpFlood(const RawSection& section, IcmpFloodConfig& out);
    static void loadSynFlood(const RawSection& section, SynFloodConfig& out);
    // each one turns the text of one value into its type, or throws with where it failed
    static void loadUdpFlood(const RawSection& section, UdpFloodConfig& out);
    static void loadDhcpStarvation(const RawSection& section, DhcpStarvationConfig& out);
    static void loadPortScan(const RawSection& section, PortScanConfig& out);
    static bool toBool(const std::string& where, const std::string& text);
    static uint32_t toUint(const std::string& where, const std::string& text, uint32_t min, uint32_t max);
    static std::chrono::milliseconds toMs(const std::string& where, const std::string& text);
    static uint32_t toIp(const std::string& where, const std::string& text);
    static std::string toText(const std::string& where, const std::string& text);
};