#ifndef READANDWRITE_H
#define READANDWRITE_H

#include "ownpcapreader.h"

namespace ownPcapIo{

struct Field {
    virtual std::vector<uint8_t> read() = 0;
    virtual ~Field() = default;
};

template <typename T>
class TypedField : public Field {
public:
    std::vector<uint8_t> read() override
    {
        T value;
        std::vector<uint8_t> buffer(sizeof(value));
        return buffer;
    }
};

class SizedField : public Field {
    size_t m_size;
public:
    explicit SizedField(size_t size) : m_size(size){};
    std::vector<uint8_t> read() override;
};

struct WriteConfig{
    std::shared_ptr<Field> m_field;
    std::function<bool(const uint8_t*)> m_condition;
};

class WriteConfigSetter{
    WriteConfig& m_config;
public:
    explicit WriteConfigSetter(WriteConfig& config) : m_config(config) {};

    void setField(const std::shared_ptr<Field>& ptr);
    void setCondition(std::function<bool(const uint8_t*)> cond);
};

struct PacketIO{
    virtual void process() = 0;
    virtual ~PacketIO() = default;
};

class WritePackets : PacketIO{
    ownPcap::PayloadOfPcap& m_payload;
    WriteConfig& m_config;
public:
    WritePackets(ownPcap::PayloadOfPcap& payload, WriteConfig& config) : m_payload(payload), m_config(config) {};

    void process() override;
};

class WriteVecOfBytes : PacketIO{
    std::vector<uint8_t>& m_buffer;
    std::string m_fileName;
public:
    WriteVecOfBytes(std::vector<uint8_t>& buffer, std::string fileName) : m_buffer(buffer), m_fileName(fileName){};
    void process() override;
};

class ReadPcap : PacketIO{
    ownPcap::Pcap& m_pcap;
    const char* m_path;
public:
    ReadPcap(ownPcap::Pcap& pcap, const char* path) : m_pcap(pcap), m_path(path) {};

    void process() override;
};

}

#endif