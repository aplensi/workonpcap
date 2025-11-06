#include "../include/ownpcapreader.h"

bool ownPcap::ParsPcapForPackets::setHeader(){
    if(sizeof(PcapGlobalHeader) > m_pcap.m_buffer.size()){
        std::cerr << "Ошибка: длина заголовка выходят за пределы файла!" << std::endl;
        return 0;
    }
    m_pcap.m_globalHeader = reinterpret_cast<PcapGlobalHeader*>(m_pcap.m_buffer.data());
    return 1;
}

bool ownPcap::ParsPcapForPackets::setPacket(Packet& packet, size_t& offset){
    uint8_t* dataPtr = m_pcap.m_buffer.data();
    PcapPacketHeader* header = reinterpret_cast<PcapPacketHeader*>(m_pcap.m_buffer.data() + offset);
    offset += sizeof(PcapPacketHeader);
    if (offset + header->m_incl_len > m_pcap.m_buffer.size()) {
        std::cerr << "Ошибка: данные пакета выходят за пределы файла!" << std::endl;
        return 0;
    }
    packet.m_MACt = dataPtr + offset;
    packet.m_MACs = dataPtr + offset + 6;
    packet.m_eth_type = dataPtr + offset + 12;
    packet.m_size = header->m_incl_len;
    packet.m_data = dataPtr + offset;
    offset += header->m_incl_len;
    return 1;
}

bool ownPcap::ParsPcapForPackets::pars(){
    m_payloadOfPcap.m_vecOfPackages.clear();
    if(!setHeader()){
        return 0;
    }
    Packet packet;
    size_t offset = sizeof(PcapGlobalHeader);
    ownConverter::ConvertToHex hex;
    while(offset + sizeof(PcapPacketHeader) <= m_pcap.m_buffer.size())
    {
        if (!setPacket(packet, offset)) {
            return 0;
        }
        m_payloadOfPcap.m_vecOfPackages.emplace_back(packet);
    }
    return 1;
}

void ownPcap::GetPayloadData::printPacketData() const{
    int countOfSavedPackages = 0;
    std::string stringOfPayload;
    std::vector<uint8_t> payload;
    ownConverter::ConvertToHex hex;

    #if _WIN32
    DWORD written;
    #endif

    for(const auto &packet : m_payloadOfPcap.m_vecOfPackages){

        stringOfPayload += "Размер пакета: " + std::to_string(packet.m_size) + "\n";
        for (int i = 0; i < static_cast<int>(packet.m_size); ++i) {
            stringOfPayload += hex.convert(static_cast<int>(*(packet.m_data + i))) + " ";
        }
        stringOfPayload += "\n\n";
        ++countOfSavedPackages;
        if(countOfSavedPackages >= 1000 || countOfSavedPackages == m_payloadOfPcap.m_vecOfPackages.size()){

            #if _WIN32
            WriteConsoleA(GetStdHandle(STD_OUTPUT_HANDLE), stringOfPayload.c_str(), stringOfPayload.size(), &written, nullptr);
            #else
            std::cout << stringOfPayload;
            #endif

            countOfSavedPackages = 0;
            stringOfPayload = "";
        }
    }
}

int ownPcap::GetHeaderPcapData::getLinkType() const{
    return m_pcap.m_globalHeader->m_network;
}

int ownPcap::GetPayloadData::getCountOfPackets() const{
    return m_payloadOfPcap.m_vecOfPackages.size();
}

const std::map<size_t, size_t>& ownPcap::GetPayloadData::getMapSizeOfPacketsAndCount() const{
    return m_payloadOfPcap.m_mapSizeOfPacketsAndCount;
}

const std::map<size_t, size_t>& ownPcap::GetPayloadData::getMapSizeOfIPPacketsAndCount() const{
    return m_payloadOfPcap.m_mapSizeOfIPPacketsAndCount;
}

const std::map<std::array<uint8_t, 12>, size_t>& ownPcap::GetPayloadData::getMapMACPairAndCount() const{
    return m_payloadOfPcap.m_mapMACPairAndCount;
}

int ownPcap::GetPayloadData::getCountOfIPPackets() const{
    return m_payloadOfPcap.m_ipPacketsCount;
}

int ownPcap::GetPayloadData::getCountOfIPv6Packets() const{
    return m_payloadOfPcap.m_ipV6PacketsCount;
}

int ownPcap::GetPayloadData::getCountOfAnotherProtoPackets() const{
    return m_payloadOfPcap.m_anotherProtoPacketsCount;
}

void ownPcap::SetPayloadData::setMacPair(const Packet& packet, std::array<uint8_t, 12>& pair) const{
    for(int i = 0; i < 12; ++i){
        pair[i] = packet.m_MACt[i];
    }
}

void ownPcap::SetPayloadData::setMapSizeOfPacketsAndCount() const{
    for(auto & packet : m_payloadOfPcap.m_vecOfPackages){
        if(m_payloadOfPcap.m_mapSizeOfPacketsAndCount[packet.m_size] == 0){
            m_payloadOfPcap.m_mapSizeOfPacketsAndCount[packet.m_size] = 1;
        }else{
            ++m_payloadOfPcap.m_mapSizeOfPacketsAndCount[packet.m_size];
        }
    }
}

void ownPcap::SetPayloadData::setMapSizeOfIPPacketsAndCount() const{
    for(auto & packet : m_payloadOfPcap.m_vecOfPackages){
        if(packet.m_eth_type[0] == 8 && packet.m_eth_type[1] == 0){
            if(m_payloadOfPcap.m_mapSizeOfIPPacketsAndCount[packet.m_size] == 0){
                m_payloadOfPcap.m_mapSizeOfIPPacketsAndCount[packet.m_size] = 1;
            }else{
                ++m_payloadOfPcap.m_mapSizeOfIPPacketsAndCount[packet.m_size];
            }
        }
    }
}

void ownPcap::SetPayloadData::setMapMACPairAndCount() const{
    std::array<uint8_t, 12> pair = {};
    for(const auto& packet : m_payloadOfPcap.m_vecOfPackages){
        setMacPair(packet, pair);
        if(m_payloadOfPcap.m_mapMACPairAndCount[pair] == 0){
            m_payloadOfPcap.m_mapMACPairAndCount[pair] = 1;
        }else{
            ++m_payloadOfPcap.m_mapMACPairAndCount[pair];
        }
    }
}

void ownPcap::SetPayloadData::setCountOfIpAndIpV6Packets() const{
    for(const auto& packet : m_payloadOfPcap.m_vecOfPackages){
        if(packet.m_eth_type[0] == 0x08 && packet.m_eth_type[1] == 0x00){
            ++m_payloadOfPcap.m_ipPacketsCount;
        }else if(packet.m_eth_type[0] == 0x86 && packet.m_eth_type[1] == 0xdd){
            ++m_payloadOfPcap.m_ipV6PacketsCount;
        }else{
            ++m_payloadOfPcap.m_anotherProtoPacketsCount;
        }
    }
}

std::string ownConverter::ConvertToHex::convert(const int & numb){
    hexStr.str("");
    hexStr << std::hex << std::setw(2) << std::setfill('0') << numb;
    return hexStr.str();
}

uint16_t ownSecurityOrganization::CRC16CCITT::get(const std::vector<uint8_t>& data){
    for (uint8_t byte : data) {
        m_crc ^= static_cast<uint16_t>(byte) << 8;
        for (int i = 0; i < 8; ++i){
            if (m_crc & 0x8000){
                m_crc = (m_crc << 1) ^ 0x1021;
            }
            else{
                m_crc = (m_crc << 1);
            }
        }
    }
    return m_crc;
}

void ownSecurityOrganization::HDLC::set(uint8_t* buffer, size_t size, std::vector<uint8_t>& outBuffer){
    outBuffer.clear();
    for(int i = 0; i << static_cast<int>(size); ++i){
        if (buffer[i] == 0x7E) {
            outBuffer.push_back(0x7D);
            outBuffer.push_back(0x5E);
        } else if (buffer[i] == 0x7D) {
            outBuffer.push_back(0x7D);
            outBuffer.push_back(0x5D);
        } else {
            outBuffer.push_back(buffer[i]);
        }
    }
}

std::string ownPcap::GetHeaderPcapData::getLinkTypeName() const
{
    switch (m_pcap.m_globalHeader->m_network) {
        case 0: return "LINKTYPE_NULL";
        case 1: return "LINKTYPE_ETHERNET";
        case 6: return "LINKTYPE_IEEE802_5";
        case 7: return "LINKTYPE_ARCNET_BSD";
        case 8: return "LINKTYPE_SLIP";
        case 9: return "LINKTYPE_PPP";
        case 10: return "LINKTYPE_FDDI";
        case 100: return "LINKTYPE_RAW";
        case 101: return "LINKTYPE_IEEE802_11";
        case 104: return "LINKTYPE_C_HDLC";
        case 105: return "LINKTYPE_IEEE802_11_RADIO";
        case 108: return "LINKTYPE_PPP_HDLC";
        case 113: return "LINKTYPE_LINUX_SLL";
        case 114: return "LINKTYPE_LTALK";
        default: return "UNKNOWN";
    }
}
