#ifndef OWNPCAPREADER_H
#define OWNPCAPREADER_H

#include "includes.h"

namespace ownConverter{
class Converter{
public:
    virtual ~Converter() = default;
    virtual std::string convert(const int & numb) = 0;
};

class ConvertToHex : Converter{
    std::stringstream hexStr;
public:
    std::string convert(const int & numb) override;
};
}

namespace ownSecurityOrganize{
    struct CRC{
        virtual ~CRC() = default;
        virtual uint16_t get() = 0; 
        virtual void set(const uint8_t& byte) = 0; 
    };

    class CRC16CCITT : CRC{
    uint16_t m_crc = 0xFFFF;
    public:
        uint16_t get() override;
        void set(const uint8_t& byte) override; 
        void null();
    };

    class HDLC{
    public:
        static void set(const uint8_t& byte, std::vector<uint8_t>& outBuffer);
    };
}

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
#pragma pack(pop)

struct Pcap{
    PcapGlobalHeader* m_globalHeader;
    std::vector<uint8_t> m_buffer;
};

struct Packet {
    size_t m_size;
    const uint8_t* m_data; // = m_size byte
    const uint8_t* m_MACs; // 6 byte
    const uint8_t* m_MACt; // 6 byte
    const uint8_t* m_eth_type; // 2 byte
};

struct PayloadOfPcap{
    std::vector<Packet> m_vecOfPackages;
    std::map<size_t, size_t> m_mapSizeOfPacketsAndCount;
    std::map<size_t, size_t> m_mapSizeOfIPPacketsAndCount;
    std::map<std::array<uint8_t, 12>, size_t> m_mapMACPairAndCount;
    size_t m_ipPacketsCount = 0;
    size_t m_ipV6PacketsCount = 0;
    size_t m_anotherProtoPacketsCount = 0;
};

class GetHeaderPcapData{
    const Pcap& m_pcap;
public:
    explicit GetHeaderPcapData(const Pcap& pcap) : m_pcap(pcap){};

    int getLinkType() const;
    std::string getLinkTypeName() const;
};

class GetPayloadData{
    const PayloadOfPcap& m_payloadOfPcap;
public:
    explicit GetPayloadData(const PayloadOfPcap& payloadOfPcap) : m_payloadOfPcap(payloadOfPcap){};

    void printPacketData() const;
    int getCountOfPackets() const;
    int getCountOfIPPackets() const;
    int getCountOfIPv6Packets() const;
    int getCountOfAnotherProtoPackets() const;
    const std::map<size_t, size_t>& getMapSizeOfIPPacketsAndCount() const;
    const std::map<size_t, size_t>& getMapSizeOfPacketsAndCount() const;
    const std::map<std::array<uint8_t, 12>, size_t>& getMapMACPairAndCount() const;
};

class SetPayloadData{
    PayloadOfPcap& m_payloadOfPcap;

    void setMacPair(const Packet& packet, std::array<uint8_t, 12>& pair) const;
public:
    explicit SetPayloadData(PayloadOfPcap& payloadOfPcap) : m_payloadOfPcap(payloadOfPcap){};

    void setCountOfIpAndIpV6Packets() const;
    void setMapMACPairAndCount() const;
    void setMapSizeOfPacketsAndCount() const;
    void setMapSizeOfIPPacketsAndCount() const;
};

class ParsPcapForPackets{
    Pcap& m_pcap;
    PayloadOfPcap& m_payloadOfPcap;

    bool setHeader();
    bool setPacket(Packet& packet, size_t& offset);
public:
    ParsPcapForPackets(Pcap& pcap, PayloadOfPcap& payloadOfPcap) : m_pcap(pcap), m_payloadOfPcap(payloadOfPcap){};

    bool pars();
};

}

#endif