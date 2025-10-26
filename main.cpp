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
    std::cout << "\033c";
    std::string path = "record.pcap";
    if(argc > 1){
        path = argv[1];
    }
    ownPcapReader ownreader(path.c_str());
    packetIO pIo;

    SizedField field(4);
    TypedField<uint32_t> field1;
    pIo.processWrite(ownreader.getBuffer(), field);
    pIo.processRead("file.sig4", field1);

    std::cout << std::endl << "Количество пакетов: " << ownreader.getCountPackages() << std::endl;
    std::cout << "LinkType: " << ownreader.getLinkType() << std::endl;
    std::cout << "LinkType name: " << ownreader.getLinkTypeName().c_str() << std::endl;
    return 0;
}
