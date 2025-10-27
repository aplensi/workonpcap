#include "ownpcapreader.h"

void ownPcap::ParsPcapForPackets::setHeader(){
    m_pcap.m_globalHeader = reinterpret_cast<PcapGlobalHeader*>(m_pcap.m_buffer.data());
}

bool ownPcap::ParsPcapForPackets::setPacket(Packet& packet, size_t& offset){
    uint8_t* dataPtr = m_pcap.m_buffer.data();
    PcapPacketHeader* header = reinterpret_cast<PcapPacketHeader*>(m_pcap.m_buffer.data() + offset);
    offset += sizeof(PcapPacketHeader);
    if (offset + header->m_incl_len > m_pcap.m_buffer.size()) {
        std::cerr << "Ошибка: данные пакета выходят за пределы файла!" << std::endl;
        return 0;
    }
    packet.m_MACs = dataPtr + offset;
    packet.m_MACt = dataPtr + offset + 6;
    packet.m_eth_type = dataPtr + offset + 12;
    packet.m_size = header->m_incl_len;
    offset += header->m_incl_len;
    packet.m_data = dataPtr + offset;
    return 1;
}

void ownPcap::ParsPcapForPackets::pars(){
    setHeader();
    Packet packet;
    size_t offset = sizeof(PcapGlobalHeader);
    ownConverter::ConvertToHex hex;
    while(offset + sizeof(PcapPacketHeader) <= m_pcap.m_buffer.size())
    {
        if (!setPacket(packet, offset)) {
            std::cerr << "Ошибка: данные пакета выходят за пределы файла!" << std::endl;
            break;
        }
        if(packet.m_eth_type[1] == 0){
            std::cout << "==> " << hex.convert(packet.m_eth_type[0]) << hex.convert(packet.m_eth_type[1]) << std::endl;
            for(int i = 0; i < 6; ++i){
                std::cout << hex.convert(packet.m_MACs[i]) << " ";
            }
            std::cout << std::endl;
        }
        m_payloadOfPcap.m_vecOfPackages.emplace_back(packet);
    }
}

void ownPcap::SetPcapData::readToBuffer(const char* file){
    std::ifstream ifs(file, std::ios::binary);
    std::string newPath;
    while(true){
        if (!ifs) {
            std::cerr << "Не удалось открыть файл." << std::endl;
            std::cout << "Введите новый путь: " << std::endl;
            std::cin >> newPath;
            ifs.open(newPath, std::ios::binary);
        }else{
            break;
        }
    }
    ifs.seekg(0, std::ios::end);
    std::streamsize fileSize = ifs.tellg();
    ifs.seekg(0, std::ios::beg);
    m_pcap.m_buffer.resize(static_cast<unsigned int>(fileSize));
    if (!ifs.read(reinterpret_cast<char*>(m_pcap.m_buffer.data()), fileSize)) {
        throw std::runtime_error("Ошибка чтения файла: " + std::string(file));
    }
    ifs.close();
}

const std::vector<uint8_t>& ownPcap::GetPcapData::getBuffer() const{
    return m_pcap.m_buffer;
}

int ownPcap::GetPcapData::getLinkType() const{
    return m_pcap.m_globalHeader->m_network;
}

int ownPcap::GetPayloadData::getCountOfPackets() const{
    return m_payloadOfPcap.m_vecOfPackages.size();
}

const std::map<size_t, size_t> ownPcap::GetPayloadData::getMapSizeOfPacketsAndCount() const{
    return m_payloadOfPcap.m_mapSizeOfPacketsAndCount;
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

std::string ownConverter::ConvertToHex::convert(const int & numb){
    hexStr.str("");
    hexStr << std::hex << std::setw(2) << std::setfill('0') << numb;
    return hexStr.str();
}

std::string ownPcap::GetPcapData::getLinkTypeName() const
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
