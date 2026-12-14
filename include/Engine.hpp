#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "Config.hpp"
#include "Detector.hpp"
#include "Packet.hpp"
#include "PacketSender.hpp"
#include "StateManager.hpp"
#include "Responder.hpp"

class Logger;

class Engine
{
public:
    Engine(Logger& logger, const Config& config);
    ~Engine();

    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    Verdict process(const uint8_t* data, size_t len, Source source) const;

private:
    StateManager _state;                    // declared first, so it is destroyed last
    PacketSender _sender;                   // detectors hold a reference, so it must outlive them
    Responder _responder;
    std::vector<std::unique_ptr<Detector>> _detectors;
    
};