#include "PcapCapture.hpp"
#include "NfqCapture.hpp"
#include "Engine.hpp"
#include "ConfigLoader.hpp"
#include <iostream>
#include <stdexcept>
#include <thread>
#include "Logger.hpp"
#include <csignal>
#include <atomic>
std::atomic<bool> g_stop{false};

static void onSignal(int) { g_stop = true; } 

int main(int argc, char* argv[])
{
    if(argc != 2)
    {
        std::cerr << "Usage: " << argv[0] << " <config-file>\n";
        return 1;
    }
    try
    {
        // a bad config stops spider here, before anything starts
        Config config = ConfigLoader::load(argv[1]);

        Logger logger(config.general.logFile);
        Engine engine(logger, config);

        NfqCapture nfq(config.general.queueNum, engine, logger);
        PcapCapture pcap(config.general.lanInterface, engine, logger);

        logger.log("spider started on " + config.general.lanInterface + " with config " + argv[1]);
        struct sigaction sa{};
        sa.sa_handler = onSignal;
        sigaction(SIGINT,  &sa, nullptr);
        sigaction(SIGTERM, &sa, nullptr);
        std::thread nfqThread(&NfqCapture::run, &nfq);
        std::thread pcapThread(&PcapCapture::run, &pcap);

        nfqThread.join();
        pcapThread.join();

        logger.log("spider stopped");
    }
    catch (const std::exception& e)
    {
        std::cerr << "startup failed: " << e.what() << '\n';
        return 1;
    }
}