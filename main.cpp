#include "include/includes.h"
#include "include/ownpcapreader.h"
#include "include/readAndWrite.h"

using std::cout;
using std::cin;

namespace pcapController{

class Controller{
    std::string path;
    ownPcap::Pcap pcap;
    ownPcapIo::WriteConfig config;
    ownPcap::PayloadOfPcap payload;
    ownConverter::ConvertToHex hex;

    ownPcapIo::ReadPcap readPcap;
    ownPcapIo::WritePackets writePackets;
    ownPcap::SetPayloadData setPayloadData;
    ownPcap::GetPayloadData getPayloadData;
    ownPcapIo::WriteConfigSetter setConfig;
    ownPcap::GetHeaderPcapData getHeaderPcapData;
    ownPcap::ParsPcapForPackets parsPcapForPackets;

    std::shared_ptr<ownPcapIo::TypedField<uint16_t>> IpField;
    std::shared_ptr<ownPcapIo::TypedField<uint32_t>> IpV6Field;

public:
    Controller() : path("record.pcap"), pcap(), payload(), hex(), config(), setConfig(config),
                writePackets(payload, config), readPcap(pcap, path.c_str()), getHeaderPcapData(pcap),
                setPayloadData(payload), getPayloadData(payload), parsPcapForPackets(pcap, payload){
        IpField = std::make_shared<ownPcapIo::TypedField<uint16_t>>();
        IpV6Field = std::make_shared<ownPcapIo::TypedField<uint32_t>>();
    };
    
    bool setAllContainers(int argc, char *argv[]){
        if(argc > 1){
            path = argv[1];
        }
        readPcap.process();
        if(!parsPcapForPackets.pars()){
            return 0;
        }
        setPayloadData.setMapSizeOfPacketsAndCount();
        setPayloadData.setMapMACPairAndCount();
        setPayloadData.setCountOfIpAndIpV6Packets();
        setPayloadData.setMapSizeOfIPPacketsAndCount();
        return 1;
    }

    void printPayload(){
        getPayloadData.printPacketData();
    }
    void printMapOfSizes(){
        const auto& packetMap = getPayloadData.getMapSizeOfPacketsAndCount(); 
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
        auto itr = --end(packetMap);
        for (const auto& i : packetVec) {
            std::cout << i->first << "\t " << i->second << "\t\t" << itr->first << "\t\t" << itr->second << std::endl;
            --itr;
        }
        cout << std::endl;
    }
    void pringIpMap(){
        const auto& mapIp = getPayloadData.getMapSizeOfIPPacketsAndCount(); 
        cout << std::endl << "Карта размеров ip пакетов: " << std::endl;
        for (const auto& i : mapIp) {
            std::cout << i.first << "\t" << i.second << std::endl;
        }
        cout << std::endl;
    }
    void printMacMap(){
        const auto& mapMACPair = getPayloadData.getMapMACPairAndCount(); 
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
    }
    void printGeneralData(){
        cout << "Количество пакетов ip: " << getPayloadData.getCountOfIPPackets() << "\tКоличество ipv6 пакетов: " << getPayloadData.getCountOfIPv6Packets() 
             << "\tКоличество остальных пакетов: " << getPayloadData.getCountOfAnotherProtoPackets() << std::endl;
        cout << "Всего пакетов: " << getPayloadData.getCountOfPackets() << std::endl;
        cout << "LinkType: " << getHeaderPcapData.getLinkType() << std::endl;
        cout << "LinkType name: " << getHeaderPcapData.getLinkTypeName() << std::endl;
        cout << std::endl;
    }
    void saveIpAndIpV6Packets(){
        std::cout << "Создание файлов..." << std::endl;
        setConfig.setField(IpField);
        setConfig.setCondition([](const uint8_t * data){if(data[12] == 0x08 && data[13] == 0x00)return 1;return 0;});
        writePackets.process();
        if(payload.m_ipV6PacketsCount == 0){
            std::cout << "IpV6 пакеты отсутствуют" << std::endl;
        }else{
            setConfig.setField(IpV6Field);
            setConfig.setCondition([](const uint8_t * data){if(data[12] == 0x86 && data[13] == 0xdd)return 1;return 0;});
            writePackets.process();
        }
        std::cout << "Файлы созданы" << std::endl;
    }
};

}

int main(int argc, char *argv[])
{
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
#endif
    
    pcapController::Controller controller;
    if(!controller.setAllContainers(argc, argv)){
        std::cerr << "Ошибка чтения файла." << std::endl;
        return 0;
    }
    controller.printPayload();
    controller.printMapOfSizes();
    controller.pringIpMap();
    controller.printMacMap();
    controller.printGeneralData();
    controller.saveIpAndIpV6Packets();

    cin.get();

    return 0;
}
