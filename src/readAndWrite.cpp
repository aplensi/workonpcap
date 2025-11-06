#include "../include/readAndWrite.h"

std::vector<uint8_t> ownPcapIo::SizedField::read()
{
    std::vector<uint8_t> buffer(m_size);
    return buffer;
}

void ownPcapIo::WriteConfigSetter::setField(const std::shared_ptr<Field>& ptr){
    m_config.m_field = ptr;
}

void ownPcapIo::WriteConfigSetter::setCondition(std::function<bool(const uint8_t*)> cond){
    m_config.m_condition = cond;
}

void ownPcapIo::WritePackets::process(){
    std::vector<uint8_t> buffer;
    std::vector<uint8_t> size;
    std::ofstream ofs((std::to_string(m_config.m_field->read().size()) + "byte.bin"), std::ios::binary | std::ios::trunc);
    for(auto & packet : m_payload.m_vecOfPackages){
        if(m_config.m_condition != NULL && !m_config.m_condition(packet.m_data)){
            continue;
        }
        for(int i = 0; i < static_cast<int>(m_config.m_field->read().size()); ++i){
            buffer.emplace_back((packet.m_size >> (8 * i)) & 0xFF);
        }
        for(int i = 0; i < static_cast<int>(packet.m_size); ++i){
            for(int j = 0; j < static_cast<int>(m_config.m_field->read().size()); ++j){
                buffer.emplace_back((packet.m_data[i] >> (8 * j)) & 0xFF);
            }
        }
        ofs.write(reinterpret_cast<char*>(buffer.data()), buffer.size());
        buffer.clear();
    }
    ofs.close();
}

void ownPcapIo::WriteVecOfBytes::process(){
    std::ofstream ofs((m_fileName.c_str() + ".bin"), std::ios::binary | std::ios::trunc);
    ofs.write(reinterpret_cast<char*>(m_buffer.data()), m_buffer.size());
    ofs.close();
}

void ownPcapIo::ReadPcap::process(){
    m_pcap.m_buffer.clear();
    std::ifstream ifs(m_path, std::ios::binary);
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
        throw std::runtime_error("Ошибка чтения файла: " + std::string(m_path));
    }
    ifs.close();
}