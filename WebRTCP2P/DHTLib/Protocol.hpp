#pragma once
#include "Id.hpp"
#include "RoutingTable.hpp"
#include <vector>
#include <cstdint>
#include <cstring>
#include <sstream>
#include <string>

// Типы сообщений протокола Kademlia
enum class MessageType : uint8_t {
    PING = 1,
    PONG = 2,
    STORE_REQ = 3,
    STORE_RES = 4,
    FIND_NODE_REQ = 5,
    FIND_NODE_RES = 6,
    FIND_VALUE_REQ = 7,
    FIND_VALUE_RES = 8
};

// Фиксированный заголовок любого пакета (Размер: 1 + 1 + 4 + 20 = 26 байт)
#pragma pack(push, 1)
struct PacketHeader {
    uint8_t magic = 0x4B;         // Маркер нашей сети 'K' (0x4B)
    MessageType type;             // Тип команды
    uint32_t transactionId = 0;   // ID транзакции для отслеживания ответов
    std::array<uint8_t, 20> senderId{}; // ID отправителя
};
#pragma pack(pop)

class PacketSerializer {
public:
    // 1. Сборка базового заголовка пакета
    static std::vector<uint8_t> SerializeHeader(MessageType type, uint32_t txId, const NodeId& senderId) {
        std::vector<uint8_t> buffer(sizeof(PacketHeader));
        PacketHeader header;
        header.type = type;
        header.transactionId = txId;
        std::memcpy(header.senderId.data(), senderId.bytes.data(), 20);
        std::memcpy(buffer.data(), &header, sizeof(PacketHeader));
        return buffer;
    }

    // 2. Сборка пакета STORE_REQ: [Заголовок] + [Ключ данных (20б)] + [Данные]
    static std::vector<uint8_t> SerializeStoreRequest(uint32_t txId, const NodeId& senderId, const NodeId& key, const std::string& value) {
        auto buffer = SerializeHeader(MessageType::STORE_REQ, txId, senderId);
        buffer.insert(buffer.end(), key.bytes.begin(), key.bytes.end());
        buffer.insert(buffer.end(), value.begin(), value.end());
        return buffer;
    }

    // 3. Распаковка запроса STORE_REQ
    static bool DeserializeStoreRequest(const uint8_t* payload, size_t payloadSize, NodeId& outKey, std::string& outValue) {
        if (payloadSize < 20) return false;
        std::memcpy(outKey.bytes.data(), payload, 20);
        size_t dataSize = payloadSize - 20;
        if (dataSize > 0) {
            outValue.assign(reinterpret_cast<const char*>(payload + 20), dataSize);
        }
        else {
            outValue.clear();
        }
        return true;
    }

    // 4. Сборка ответа FIND_NODE_RES
    static std::vector<uint8_t> SerializeFindNodeResponse(uint32_t txId, const NodeId& senderId, const std::vector<NodeInfo>& nodes) {
        auto buffer = SerializeHeader(MessageType::FIND_NODE_RES, txId, senderId);
        size_t rawCount = nodes.size() > 20 ? 20 : nodes.size();
        uint8_t count = static_cast<uint8_t>(rawCount);
        buffer.push_back(count);

        for (uint8_t i = 0; i < count; ++i) {
            buffer.insert(buffer.end(), nodes[i].id.bytes.begin(), nodes[i].id.bytes.end());
            std::stringstream ss(nodes[i].ipAddress);
            int b1 = 0, b2 = 0, b3 = 0, b4 = 0;
            char dot;
            if (ss >> b1 >> dot >> b2 >> dot >> b3 >> dot >> b4) {
                buffer.push_back(static_cast<uint8_t>(b1));
                buffer.push_back(static_cast<uint8_t>(b2));
                buffer.push_back(static_cast<uint8_t>(b3));
                buffer.push_back(static_cast<uint8_t>(b4));
            }
            else {
                for (int j = 0; j < 4; ++j) buffer.push_back(0);
            }
            uint16_t port = nodes[i].port;
            buffer.push_back(static_cast<uint8_t>(port & 0xFF));
            buffer.push_back(static_cast<uint8_t>((port >> 8) & 0xFF));
        }
        return buffer;
    }

    // 5. Десериализация списка узлов
    static std::vector<NodeInfo> DeserializeFindNodeResponse(const uint8_t* payload, size_t payloadSize) {
        std::vector<NodeInfo> result;
        if (payloadSize < 1) return result;
        uint8_t count = payload[0];
        size_t offset = 1;
        for (uint8_t i = 0; i < count; ++i) {
            if (offset + 26 > payloadSize) break;
            NodeInfo node;
            std::memcpy(node.id.bytes.data(), &payload[offset], 20);
            offset += 20;
            node.ipAddress = std::to_string(static_cast<int>(payload[offset])) + "." +
                std::to_string(static_cast<int>(payload[offset + 1])) + "." +
                std::to_string(static_cast<int>(payload[offset + 2])) + "." +
                std::to_string(static_cast<int>(payload[offset + 3]));
            offset += 4;
            uint16_t port = payload[offset] | (payload[offset + 1] << 8);
            node.port = port;
            offset += 2;
            node.lastSeen = std::chrono::steady_clock::now();
            result.push_back(node);
        }
        return result;
    }

    // 6. Сборка запроса FIND_VALUE_REQ: [Заголовок] + [Искомый Ключ (20б)]
    static std::vector<uint8_t> SerializeFindValueRequest(uint32_t txId, const NodeId& senderId, const NodeId& key) {
        auto buffer = SerializeHeader(MessageType::FIND_VALUE_REQ, txId, senderId);
        buffer.insert(buffer.end(), key.bytes.begin(), key.bytes.end());
        return buffer;
    }

    // 7. Сборка ответа FIND_VALUE_RES: [Заголовок] + [Флаг (1б): 1=Найдено, 2=Не найдено] + [Данные ИЛИ Список узлов]
    static std::vector<uint8_t> SerializeFindValueResponse(uint32_t txId, const NodeId& senderId, bool found, const std::string& data, const std::vector<NodeInfo>& nodes) {
        auto buffer = SerializeHeader(MessageType::FIND_VALUE_RES, txId, senderId);
        if (found) {
            buffer.push_back(1); // Данные найдены
            buffer.insert(buffer.end(), data.begin(), data.end());
        }
        else {
            buffer.push_back(2); // Данные не найдены, возвращаем ближайшие узлы
            // Переиспользуем логику упаковки узлов: записываем количество и контакты
            size_t rawCount = nodes.size() > 20 ? 20 : nodes.size();
            uint8_t count = static_cast<uint8_t>(rawCount);
            buffer.push_back(count);
            for (uint8_t i = 0; i < count; ++i) {
                buffer.insert(buffer.end(), nodes[i].id.bytes.begin(), nodes[i].id.bytes.end());
                std::stringstream ss(nodes[i].ipAddress);
                int b1 = 0, b2 = 0, b3 = 0, b4 = 0;
                char dot;
                if (ss >> b1 >> dot >> b2 >> dot >> b3 >> dot >> b4) {
                    buffer.push_back(static_cast<uint8_t>(b1)); buffer.push_back(static_cast<uint8_t>(b2));
                    buffer.push_back(static_cast<uint8_t>(b3)); buffer.push_back(static_cast<uint8_t>(b4));
                }
                else { for (int j = 0; j < 4; ++j) buffer.push_back(0); }
                uint16_t port = nodes[i].port;
                buffer.push_back(static_cast<uint8_t>(port & 0xFF));
                buffer.push_back(static_cast<uint8_t>((port >> 8) & 0xFF));
            }
        }
        return buffer;
    }

    // 8. Десериализация ответа FIND_VALUE_RES: возвращает true, если данные были найдены
    static bool DeserializeFindValueResponse(const uint8_t* payload, size_t payloadSize, std::string& outData, std::vector<NodeInfo>& outNodes) {
        if (payloadSize < 1) return false;
        uint8_t status = payload[0];
        if (status == 1) {
            // Данные найдены, копируем их в строку
            outData = std::string(reinterpret_cast<const char*>(payload + 1), payloadSize - 1);
            return true;
        }
        else {
            // Данные не найдены, парсим список возвращенных альтернативных узлов
            outNodes = DeserializeFindNodeResponse(payload + 1, payloadSize - 1);
            return false;
        }
    }

};
