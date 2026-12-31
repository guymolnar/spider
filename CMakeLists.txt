cmake_minimum_required(VERSION 3.16)
project(spider CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(NFQ REQUIRED IMPORTED_TARGET libnetfilter_queue)
pkg_check_modules(PCAP REQUIRED IMPORTED_TARGET libpcap)
find_package(Threads REQUIRED)

add_executable(spider
    src/main.cpp
    src/NfqCapture.cpp
    src/PcapCapture.cpp
    src/Parser.cpp
    src/PacketCounter.cpp
    src/PortTracker.cpp
    src/StateManager.cpp
    src/IcmpFloodDetector.cpp
    src/Engine.cpp
    src/Responder.cpp
    src/Logger.cpp
    src/PacketSender.cpp
    src/ArpSpoofingDetector.cpp
    src/ConfigParser.cpp
    src/ConfigLoader.cpp
    src/SynFloodDetector.cpp
    src/UdpFloodDetector.cpp
    src/DhcpStarvationDetector.cpp
    src/PortScanDetector.cpp
)

target_include_directories(spider PRIVATE include)
target_compile_options(spider PRIVATE -Wall -Wextra)
target_link_libraries(spider PRIVATE
    PkgConfig::NFQ
    PkgConfig::PCAP
    Threads::Threads
)