#include "readAndWrite.h"

SizedField::SizedField(size_t size) : m_size(size){}

std::vector<uint8_t> SizedField::read()
{
    std::vector<uint8_t> buffer(m_size);
    return buffer;
}

void packetIO::processRead(const std::string &filename, Field &reader)
{
    ownPcapReader fReader;
    fReader.readToBuffer(m_buffer, filename.c_str());
    //readFromBuffer(m_buffer, reader);
}

std::string ConvertToHex::convert(const int & numb){
    hexStr.str("");
    hexStr << std::hex << std::setw(2) << std::setfill('0') << numb;
    return hexStr.str();
}

void packetIO::readFromBuffer(const std::vector<uint8_t>& buffer, Field& reader)
{
    size_t offset = 0;
    uint64_t length = 0;
    int countOfSavedPackages = 0;
    std::string stringOfPayload;
    ConvertToHex hexConverter;
    std::vector<uint8_t> payload;
    #if _WIN32
    DWORD written;
    #endif
    while (offset < buffer.size())
    {

        std::vector<uint8_t> sizeOfData = reader.read();
        if (offset + sizeOfData.size() > buffer.size()) {
            std::cerr << "Ошибка: недостаточно данных для чтения размера пакета." << std::endl;
            break;
        }

        for (uint8_t i = 0; i < sizeOfData.size(); i++) {
            length += static_cast<uint64_t>(buffer[offset + i]) << (8 * i);
        }
        offset += sizeOfData.size();

        if (offset + length > buffer.size()) {
            std::cerr << "Ошибка: недостаточно данных для чтения полезной нагрузки." << std::endl;
            break;
        }

        payload.assign(buffer.begin() + static_cast<int>(offset), buffer.begin() + offset + static_cast<size_t>(length));
        offset += static_cast<size_t>(length);

        stringOfPayload += "Размер пакета: " + std::to_string(length) + "\n";
        for (const uint8_t & byte : payload) {
            stringOfPayload += hexConverter.convert(static_cast<int>(byte)) + " ";
        }
        stringOfPayload += "\n\n";
        ++countOfSavedPackages;
        if(countOfSavedPackages >= 1000 || countOfSavedPackages == buffer.size()){
            #if _WIN32
            WriteConsoleA(GetStdHandle(STD_OUTPUT_HANDLE), stringOfPayload.c_str(), stringOfPayload.size(), &written, nullptr);
            #else
            std::cout << stringOfPayload;
            #endif
            countOfSavedPackages = 0;
            stringOfPayload = "";
        }
        length = 0;
    }
}

void packetIO::processWrite(std::vector<uint8_t> buffer, Field &reader)
{
    m_buffer.clear();
    m_buffer.insert(m_buffer.end(), buffer.begin(), buffer.end());
    
    convertPcapBuffer(m_buffer, reader);
    writeToFile(m_buffer, reader);
}

void packetIO::convertPcapBuffer(std::vector<uint8_t> &buffer, Field &reader)
{
    std::vector<uint8_t> sizeOfData = reader.read();
    std::vector<uint8_t> fileBuffer;
    const uint8_t* dataPtr = reinterpret_cast<const uint8_t*>(buffer.data());
    PcapPacketHeader* packetHeader;
    size_t offset = sizeof(PcapGlobalHeader);
    while(offset + sizeof(PcapPacketHeader) <= buffer.size())
    {
        packetHeader = reinterpret_cast<PcapPacketHeader*>(buffer.data() + offset);
        offset += sizeof(PcapPacketHeader);
        for (size_t i = 0; i < sizeOfData.size(); ++i) {
            if (i < sizeof(packetHeader->m_incl_len)) {
                sizeOfData[i] = (packetHeader->m_incl_len >> (i * 8)) & 0xFF;
            } else {
                sizeOfData[i] = 0;
            }
        }
        fileBuffer.insert(fileBuffer.end(), sizeOfData.begin(), sizeOfData.end()); 
        fileBuffer.insert(fileBuffer.end(), dataPtr + offset, dataPtr + offset + packetHeader->m_incl_len);

        offset += packetHeader->m_incl_len;
    }
    buffer.clear();
    buffer = std::move(fileBuffer);
}

void packetIO::writeToFile(const std::vector<uint8_t> &buffer, Field &reader)
{
    std::ofstream ofs("file.sig" + std::to_string(reader.read().size()), std::ios::binary);
    if (!ofs) {
        throw std::runtime_error("Ошибка: не удалось открыть файл для записи.");
    }

    ofs.write(reinterpret_cast<const char*>(buffer.data()), buffer.size());
    ofs.close();
}

// использование вектора - на самый подходящий способ (хотя и рабочий)
//    мне переписать все под deque? Я просто не вижу более подходящей замены вектору