#ifndef OWNPCAPREADER_H
#define OWNPCAPREADER_H

#include "includes.h"

namespace ownPcap{

#pragma pack(push, 1)
struct PcapGlobalHeader {
    uint32_t m_magic_number;
    uint16_t m_version_minor;
    int32_t m_thiszone;
    uint32_t m_sigfigs;
    uint16_t m_version_major;
    uint32_t m_snaplen;
    uint32_t m_network;
};
struct PcapPacketHeader {
    uint32_t m_ts_sec;
    uint32_t m_ts_usec;
    uint32_t m_incl_len;
    uint32_t m_orig_len;
};
struct Packet {
    size_t m_size;
    const uint8_t* m_data;
};
#pragma pack(pop)

enum FileType
{
    OneByte,
    TwoBytes,
    FourBytes,
    EightBytes
};

struct Pcap{
    PcapGlobalHeader* m_globalHeader;
    std::vector<uint8_t> m_buffer;
};

struct PayloadOfPcap{
    std::vector<ownPcap::Packet> m_vecOfPackages;
    std::unordered_map<std::string, size_t> m_mapSizeOfPacketsAndCount;
    std::unordered_map<std::string, size_t> m_mapIPandCount;
    std::unordered_map<std::string, size_t> m_mapIPv6andCount;
    std::unordered_map<std::string, size_t> m_mapMACandCount;
};

class SetPcapData{
    Pcap& m_pcap;
public: 
    explicit SetPcapData(Pcap& pcap) : m_pcap(pcap){};

    void readToBuffer(const char* file);
};

class GetPcapData{
    const Pcap& m_pcap;
public:
    explicit GetPcapData(const Pcap& pcap) : m_pcap(pcap){};

    int getLinkType() const;
    std::string getLinkTypeName() const;
    const std::vector<uint8_t>& getBuffer() const;
};

class ParsPcapForPackets{
    const Pcap& m_pcap;
    PayloadOfPcap& m_payloadOfPcap;
public:
    ParsPcapForPackets(const Pcap& pcap, PayloadOfPcap& payloadOfPcap) : m_pcap(pcap), m_payloadOfPcap(payloadOfPcap){};

    std::vector<ownPcap::Packet>& pars() const;
};

class ParsPackets{
public:
    virtual ~ParsPackets() = default;
    virtual void pars() = 0;
};

class ParsIPInPackets : ParsPackets{
    PayloadOfPcap& m_payloadOfPcap;
    std::string parsOnePacket(const uint8_t* m_data);
public:
    explicit ParsIPInPackets(PayloadOfPcap& payloadOfPcap) : m_payloadOfPcap(payloadOfPcap){};
    void pars() override;
};

class ParsIPv6InPackets : ParsPackets{
    PayloadOfPcap& m_payloadOfPcap;
    std::string parsOnePacket(const uint8_t* m_data);
public:
    explicit ParsIPv6InPackets(PayloadOfPcap& payloadOfPcap) : m_payloadOfPcap(payloadOfPcap){};
    void pars() override;
};

class ParsMACInPackets : ParsPackets{
    PayloadOfPcap& m_payloadOfPcap;
    std::string parsOnePacket(const uint8_t* m_data);
public:
    explicit ParsMACInPackets(PayloadOfPcap& payloadOfPcap) : m_payloadOfPcap(payloadOfPcap){};
    void pars() override;
};

}

#endif
