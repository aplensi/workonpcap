#include "include/includes.h"
#include "include/ownpcapreader.h"
#include "include/readAndWrite.h"

using std::cout;
using std::cin;

namespace pcapController{

class Controller final{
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
    ownSecurityOrganize::CRC16CCITT crc16ccitt;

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

    void writeHDLCBuffer(){
        cout << "Создание HDLS файла..." << std::endl;
        std::vector<uint8_t> buffer;
        std::vector<uint8_t> packetBuffer;
        ownPcapIo::WriteVecOfBytes writeVecOfBytes(buffer, "HDLS_Packets");
        uint16_t crc = 0;
        for(const auto & data : payload.m_vecOfPackages){
            for(int i = 0; i < static_cast<int>(data.m_size); ++i){
                ownSecurityOrganize::HDLC::set(data.m_data[i], packetBuffer);
                crc16ccitt.set(data.m_data[i]);
            }
            crc = crc16ccitt.get();
            buffer.push_back((crc >> 8) & 0xFF);
            buffer.push_back(crc & 0xFF);
            buffer.insert(buffer.end(), std::make_move_iterator(packetBuffer.begin()), std::make_move_iterator(packetBuffer.end()));
            packetBuffer.clear();
            crc = 0;
        }
        writeVecOfBytes.process();
        cout << "Файлы созданы." << std::endl;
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
    controller.writeHDLCBuffer();

    cin.get();

    return 0;
}
