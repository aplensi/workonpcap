#ifdef _WIN32
#include <windows.h>
#endif

#include "ownpcapreader.h"
#include "readAndWrite.h"

int main(int argc, char *argv[])
{
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
#endif

    std::cout << "\033c";
    ownPcapReader ownreader;
    if(argc > 1){
        ownreader = ownPcapReader(argv[1]);
    }else{
        ownreader = ownPcapReader("record.pcap");
    }
    packetIO pIo;

    SizedField field(4);
    TypedField<uint32_t> field1;
    pIo.processWrite(ownreader.getBuffer(), field);
    pIo.processRead("file.sig4", field1);

    // std::map<int, int> sizes = ownreader.getMapOfPackages();
    // for(auto [size, count] : sizes){
    //     std::cout << size << " => " << count << std::endl;
    // }

    std::cout << std::endl << "Количество пакетов: " << ownreader.getCountPackages() << std::endl;
    std::cout << "LinkType: " << ownreader.getLinkType() << std::endl;
    std::cout << "LinkType name: " << ownreader.getLinkTypeName().c_str() << std::endl;
    
}
