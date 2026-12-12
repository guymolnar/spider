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
