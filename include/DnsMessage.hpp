#pragma once
#include <cstdint>
#include <string>
#include <vector>

struct DnsMessage
{
    uint16_t id = 0;
    bool isResponse = false;
    std::string name;                   // the question, lowercase
    uint16_t type = 0;
    std::vector<uint32_t> addresses;    // ipv4 answers, network byte order
};