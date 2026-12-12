#pragma once

#include <map>
#include <string>

struct RawValue
{
    std::string text;
};

struct RawSection
{
    std::map<std::string, RawValue> keys;
};


class ConfigParser
{
public:
    static std::map<std::string, RawSection> parse(const std::string& path);
private:
    static std::string trim(const std::string& s);
};