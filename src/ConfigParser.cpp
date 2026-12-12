#include "ConfigParser.hpp"

#include <fstream>
#include <stdexcept>

/*
    This only turns the text into strings: section -> key -> value.
    It knows nothing about spider, checking that a key exists or that a value is a number
    is the job of the loading stage, which comes later.
*/

std::string ConfigParser::trim(const std::string& s)
{
    // trimming also drops a '\r' left by a file edited on windows
    const char* spaces = " \t\r\n";
    size_t start = s.find_first_not_of(spaces);
    if (start == std::string::npos)
    {
        return "";
    }
    size_t end = s.find_last_not_of(spaces);
    return s.substr(start, end - start + 1);
}

std::map<std::string, RawSection> ConfigParser::parse(const std::string& path)
{
    std::ifstream file(path);
    if (!file)
    {
        throw std::runtime_error("config: cannot open " + path);
    }

    std::map<std::string, RawSection> raw;
    std::string section;
    std::string line;
    int lineNum = 0;

    while (std::getline(file, line))
    {
        lineNum++;
        std::string where = "config line " + std::to_string(lineNum) + ": ";
        line = trim(line.substr(0, line.find('#')));  // cut the comment, then the spaces around what is left
        if (line.empty())
        {
            continue;
        }

        if (line.front() == '[')
        {
            if (line.back() != ']')
            {
                throw std::runtime_error(where + "section header is missing ']'");
            }
            section = trim(line.substr(1, line.size() - 2));
            if (section.empty())
            {
                throw std::runtime_error(where + "empty section name");
            }
            if (!raw.emplace(section, RawSection{{}}).second)
            {
                throw std::runtime_error(where + "section [" + section + "] appears twice");
            }
            continue;
        }

        size_t eq = line.find('=');     // split on the first '=' only
        if (eq == std::string::npos)
        {
            throw std::runtime_error(where + "expected 'key = value', got '" + line + "'");
        }
        if (section.empty())
        {
            throw std::runtime_error(where + "key outside of any [section]");
        }

        std::string key = trim(line.substr(0, eq));
        std::string value = trim(line.substr(eq + 1));
        if (key.empty())
        {
            throw std::runtime_error(where + "missing key before '='");
        }
        if (!raw[section].keys.emplace(key, RawValue{value}).second)
        {
            throw std::runtime_error(where + "key '" + key + "' appears twice in [" + section + "]");
        }
    }
    return raw;
}