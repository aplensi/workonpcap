#include "includes.h"
#include "ownpcapreader.h"
//#include "readAndWrite.h"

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

    ownPcap::SetPcapData setPcapData(pcap);
    ownPcap::GetPcapData getPcapData(pcap);
    ownPcap::SetPayloadData setPayloadData(payload);
    ownPcap::GetPayloadData getPayloadData(payload);
    ownPcap::ParsPcapForPackets parsPcapForPackets(pcap, payload);

    if(argc > 1){
        path = argv[1];
    }
    
    setPcapData.readToBuffer(path.c_str());
    parsPcapForPackets.pars();
    setPayloadData.setMapSizeOfPacketsAndCount();
    setPayloadData.setMapMACPairAndCount();
    setPayloadData.setCountOfIpAndIpV6Packets();
    setPayloadData.setMapSizeOfIPPacketsAndCount();


    // packetIO pIo;

    // SizedField field(4);
    // TypedField<uint32_t> field1;
    // pIo.processWrite(ownreader.getBuffer(), field);
    // pIo.processRead("file.sig4", field1);

    auto packetMap = getPayloadData.getMapSizeOfPacketsAndCount();
    auto mapMACPair = getPayloadData.getMapMACPairAndCount();
    auto mapIp = getPayloadData.getMapSizeOfIPPacketsAndCount();
    std::vector<const std::pair<const size_t, size_t>*> packetVec;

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
    auto itr = packetMap.begin();
    for (const auto& i : packetVec) {
        std::cout << i->first << "\t " << i->second << "\t\t" << itr->first << "\t\t" << itr->second << std::endl;
        ++itr;
    }

    cout << std::endl << "Карта размеров ip пакетов: " << std::endl;
    for (const auto& i : mapIp) {
        std::cout << i.first << "\t| " << i.second << std::endl;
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
    cout << "LinkType: " << getPcapData.getLinkType() << std::endl;
    cout << "LinkType name: " << getPcapData.getLinkTypeName() << std::endl;
    return 0;
}
