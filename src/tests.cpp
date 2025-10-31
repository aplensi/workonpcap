#include <iostream>
#include "../include/ownpcapreader.h"
#include "../include/readAndWrite.h"

#if _WIN32
#include <Windows.h>
#endif

#define ASSERT_EQ(actual, expected) \
    if ((actual) != (expected)) { \
        std::cerr << "FAIL: " << __FUNCTION__ \
                  << " | " << #actual << " != " << #expected \
                  << " (" << actual << " != " << expected << ")\n"; \
        return false; \
    }

#define TEST_CASE(name) \
    bool name(); \
    int main_##name = (name(), 0); \
    bool name()

#define RUN_TEST(test_name) \
    do { \
        std::cout << #test_name << ": "; \
        if (test_name()) \
            std::cout << "PASS\n"; \
        else \
            std::cout << "FAIL\n"; \
    } while (0)


TEST_CASE(test_read){
    ownPcap::Pcap pcap;
    ownPcap::PayloadOfPcap payload;
    ownPcapIo::ReadPcap readPcap(pcap, "record.pcap");
    ownPcap::ParsPcapForPackets parsPcap(pcap,payload);
    readPcap.process();

    ASSERT_EQ(parsPcap.pars(), 1);

    return 1;
}

TEST_CASE(test_read_broken_file){
    ownPcap::Pcap pcap;
    ownPcap::PayloadOfPcap payload;
    ownPcapIo::ReadPcap readBrokenPcap(pcap, "recordBrokenGH.pcap");
    ownPcap::ParsPcapForPackets parsBrokenPcap(pcap, payload);
    readBrokenPcap.process();
    
    ASSERT_EQ(parsBrokenPcap.pars(), 0)

    return 1;
}

TEST_CASE(test_read_broken_packets){
    ownPcap::Pcap pcap;
    ownPcap::PayloadOfPcap payload;
    ownPcapIo::ReadPcap readBrokenPcapPacket(pcap, "recordBrokenPH.pcap");
    ownPcap::ParsPcapForPackets parsBrokenPcapPacket(pcap,payload);
    readBrokenPcapPacket.process();

    ASSERT_EQ(parsBrokenPcapPacket.pars(), 0)

    return 1;
}

int main(){

    #ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    #endif

    RUN_TEST(test_read);
    RUN_TEST(test_read_broken_file);
    RUN_TEST(test_read_broken_packets);

    return 0;
}