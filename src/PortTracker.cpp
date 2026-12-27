#include "PortTracker.hpp"

#include <stdexcept>

PortTracker::PortTracker(std::chrono::steady_clock::duration window) : _window(window)
{
    if (_window.count() <= 0)
    {
        throw std::invalid_argument("port tracker window must be positive");
    }
}
