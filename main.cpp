#include "includes.h"
#include "ownpcapreader.h"
#include "readAndWrite.h"

using std::cout;
using std::cin;

int main(int argc, char *argv[])
{
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
#endif
    std::string path = "record.pcap";
    ownPcap::Pcap pcap;
    ownPcap::PayloadOfPcap payload;
    ownConverter::ConvertToHex hex;
    ownPcapIo::WriteConfig config;
    auto IpField = std::make_shared<ownPcapIo::TypedField<uint16_t>>();
    auto IpV6Field = std::make_shared<ownPcapIo::TypedField<uint32_t>>();

    ownPcapIo::WriteConfigSetter setConfig(config);
    ownPcapIo::WritePackets writePackets(payload, config);
    ownPcapIo::ReadPcap readPcap(pcap, path.c_str());
    ownPcap::GetHeaderPcapData getHeaderPcapData(pcap);
    ownPcap::SetPayloadData setPayloadData(payload);
    ownPcap::GetPayloadData getPayloadData(payload);
    ownPcap::ParsPcapForPackets parsPcapForPackets(pcap, payload);

    if(argc > 1){
        path = argv[1];
    }
    
    readPcap.process();
    parsPcapForPackets.pars();
    setPayloadData.setMapSizeOfPacketsAndCount();
    setPayloadData.setMapMACPairAndCount();
    setPayloadData.setCountOfIpAndIpV6Packets();
    setPayloadData.setMapSizeOfIPPacketsAndCount();


    auto packetMap = getPayloadData.getMapSizeOfPacketsAndCount();
    auto mapMACPair = getPayloadData.getMapMACPairAndCount();
    auto mapIp = getPayloadData.getMapSizeOfIPPacketsAndCount();
    std::vector<const std::pair<const size_t, size_t>*> packetVec;

    //getPayloadData.printPacketData();

    packetVec.reserve(packetMap.size());
    for (const auto& i : packetMap){
        packetVec.push_back(&i);
    }
    std::sort(packetVec.begin(), packetVec.end(),
    [](const std::pair<const size_t, size_t>* a, const std::pair<const size_t, size_t>* b) {
        return a->second > b->second;
    });

    cout << "Карта размеров всех пакетов: " << std::endl;
    cout << "Размер:\t Количество:\tРазмер:\t\tКоличество:" << std::endl;
    auto itr = --end(packetMap);
    for (const auto& i : packetVec) {
        std::cout << i->first << "\t " << i->second << "\t\t" << itr->first << "\t\t" << itr->second << std::endl;
        --itr;
    }

    cout << std::endl << "Карта размеров ip пакетов: " << std::endl;
    for (const auto& i : mapIp) {
        std::cout << i.first << "\t" << i.second << std::endl;
    }

    cout << std::endl << "Карта MAC адресов: " << std::endl;
    for(auto & i : mapMACPair){
        for(int j = 0; j < 12; ++j){
            cout << hex.convert(i.first[j]);
            if(j == 5 || j == 11){
                cout << " ";
                continue;
            }
            cout << ":";
        }
        cout << "\t" << i.second << std::endl;
    }
    cout << std::endl;
    cout << "Количество пакетов ip: " << getPayloadData.getCountOfIPPackets() << "\tКоличество ipv6 пакетов: " << getPayloadData.getCountOfIPv6Packets() 
        << "\tКоличество остальных пакетов: " << getPayloadData.getCountOfAnotherProtoPackets() << std::endl;
    cout << "Всего пакетов: " << getPayloadData.getCountOfPackets() << std::endl;
    cout << "LinkType: " << getHeaderPcapData.getLinkType() << std::endl;
    cout << "LinkType name: " << getHeaderPcapData.getLinkTypeName() << std::endl;
    setConfig.setField(IpField);
    setConfig.setCondition([](const uint8_t * data){if(data[12] == 0x08 && data[13] == 0x00)return 1;return 0;});
    writePackets.process();
    setConfig.setField(IpV6Field);
    setConfig.setCondition([](const uint8_t * data){if(data[12] == 0x86 && data[13] == 0xdd)return 1;return 0;});
    writePackets.process();
    return 0;
}
