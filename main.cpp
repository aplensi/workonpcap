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


    // packetIO pIo;

    // SizedField field(4);
    // TypedField<uint32_t> field1;
    // pIo.processWrite(ownreader.getBuffer(), field);
    // pIo.processRead("file.sig4", field1);
    for(auto & i : getPayloadData.getMapSizeOfPacketsAndCount()){
        cout << i.first << "\t| " << i.second << std::endl;
    }
    cout << std::endl;
    for(auto & i : getPayloadData.getMapMACPairAndCount()){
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
    cout << std::endl << "Количество пакетов: " << getPayloadData.getCountOfPackets() << std::endl;
    cout << "LinkType: " << getPcapData.getLinkType() << std::endl;
    cout << "LinkType name: " << getPcapData.getLinkTypeName() << std::endl;
    return 0;
}
