#include "Engine.hpp"
#include "ArpSpoofingDetector.hpp"
#include "IcmpFloodDetector.hpp"
#include "SynFloodDetector.hpp"
#include "UdpFloodDetector.hpp"
#include "DhcpStarvationDetector.hpp"
#include "Logger.hpp"
#include "Parser.hpp"
#include "PortScanDetector.hpp"

#include <chrono>


Engine::Engine(Logger& logger, const Config& config): _sender(config.general.lanInterface, config.general.routerIp), _responder(_sender, config.general.lanInterface, logger)
{
    // a detector that is off in the config is never registered, so it costs nothing per packet
    if (config.arpSpoofing.enabled)
    {
        _detectors.push_back(std::make_unique<ArpSpoofingDetector>(_state.arpTable(), _state.arpMutex(), _sender, _responder, logger, config.arpSpoofing));
        logger.log("engine: arp spoofing on");
    }
    if (config.icmpFlood.enabled)
    {
        _detectors.push_back(std::make_unique<IcmpFloodDetector>(_state.makeCounter(config.icmpFlood.window), config.icmpFlood.threshold, logger));
        logger.log("engine: icmp flood on, threshold=" + std::to_string(config.icmpFlood.threshold) +
                   " per " + std::to_string(config.icmpFlood.window.count()) + " ms");
    }
    if (config.synFlood.enabled)
    {
        _detectors.push_back(std::make_unique<SynFloodDetector>(_state.makeCounter(config.synFlood.window), config.synFlood.threshold, logger));
        logger.log("engine: syn flood on, threshold=" + std::to_string(config.synFlood.threshold) +
                   " per " + std::to_string(config.synFlood.window.count()) + " ms");
    }
    if (config.udpFlood.enabled)
    {
        _detectors.push_back(std::make_unique<UdpFloodDetector>(_state.makeCounter(config.udpFlood.window), config.udpFlood.threshold, logger));
        logger.log("engine: udp flood on, threshold=" + std::to_string(config.udpFlood.threshold) +
                   " per " + std::to_string(config.udpFlood.window.count()) + " ms");
    }
    if(config.dhcpStarvation.enabled)
    {
        _detectors.push_back(std::make_unique<DhcpStarvationDetector>(config.dhcpStarvation.threshold, config.dhcpStarvation.window, config.dhcpStarvation.alertCooldown, config.dhcpStarvation.rate, config.dhcpStarvation.burst, logger));
        logger.log("engine: dhcp starvation on, threshold=" + std::to_string(config.dhcpStarvation.threshold) +
                   " distinct macs per " + std::to_string(config.dhcpStarvation.window.count()) + " ms" +
                   ", mitigation rate=" + std::to_string(config.dhcpStarvation.rate) +
                   "/s burst=" + std::to_string(config.dhcpStarvation.burst));
    }
    if (config.portScan.enabled)
    {
        _detectors.push_back(std::make_unique<PortScanDetector>(_state.makePortTracker(config.portScan.window), _state.makeCounter(config.portScan.window), config.portScan.threshold, config.portScan.window, logger));
        logger.log("engine: port scan on, threshold=" + std::to_string(config.portScan.threshold) +
                   " per " + std::to_string(config.portScan.window.count()) + " ms");
    }
    _state.startCleanup();
}

Engine::~Engine()
{
    _state.stopCleanup();
}

Verdict Engine::process(const uint8_t* data, size_t len, Source source) const
{
    Packet pkt;
    if (!Parser::parse(data, len, source, pkt))
    {
        return Verdict::ALLOW;
    }

    bool attackDetected = false;
    for (const auto& detector : _detectors)
    {
        if (detector->wants(pkt) && detector->inspect(pkt))
        {
            attackDetected = true;
        }
    }

    return _responder.respond(attackDetected, pkt.source);
}