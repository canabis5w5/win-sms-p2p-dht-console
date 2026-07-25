#pragma once
#include "NatTraversal.hpp"
#include "Protocol.hpp"
#include "RoutingTable.hpp"
#include "KeyValueStore.hpp"

#ifdef _WIN32
// Настройки сокетов для Windows
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "Ws2_32.lib")
#else
// Настройки сокетов для Linux / Android
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

// Алиасы типов, чтобы не переписывать логику кода
typedef int SOCKET;
#define INVALID_SOCKET (-1)
#define SOCKET_ERROR   (-1)
#endif

// Выносим заголовок логов на самый верх, чтобы макросы были видны везде
#ifdef __ANDROID__
#include <android/log.h>
#endif

#include <thread>
#include <atomic>
#include <vector>
#include <unordered_map>
#include <mutex>
#include <cstring>
#include "nlohmann/json.hpp"

inline NodeId GenerateIdFromString(const std::string& str) {
    NodeId id{};
    // КРОСС-КОМПИЛЯТОРНЫЙ ДЕТЕРМИНИРОВАННЫЙ АЛГОРИТМ (Смесь DJB2 и XOR)
    uint32_t hash = 5381;
    for (char c : str) {
        hash = ((hash << 5) + hash) + static_cast<uint8_t>(c);
    }

    for (size_t i = 0; i < 20; ++i) {
        uint8_t strChar = str.empty() ? 0 : static_cast<uint8_t>(str[i % str.length()]);
        id.bytes[i] = static_cast<uint8_t>((hash >> ((i % 4) * 8)) ^ i ^ strChar);
    }
    return id;
}

class UdpTransport {
private:
    SOCKET udpSocket = INVALID_SOCKET;
    std::thread listenThread;           // ИСПРАВЛЕНО: используем std::thread вместо jthread
    std::atomic<bool> isRunning{ false };
    RoutingTable& routingTable;
    KeyValueStore& kvStore;
    NatTraversal nat;
    uint16_t activePort = 0;

    std::unordered_map<uint32_t, NodeId> pendingRequests;
    std::mutex pendingMutex;

    // Кроссплатформенное получение кода ошибки сокета
    int GetSocketError() {
#ifdef _WIN32
        return WSAGetLastError();
#else
        return errno;
#endif
    }

    // Фоновая функция чтения из сокета
    void ListenLoop() {
        std::vector<uint8_t> recvBuffer(65535);
        sockaddr_in clientAddr{};

#ifdef _WIN32
        int clientAddrLen = sizeof(clientAddr);
#else
        socklen_t clientAddrLen = sizeof(clientAddr);
#endif

        // ИСПРАВЛЕНО: Обычный цикл по флагу атомика без stop_token
        while (isRunning) {
            int bytesReceived = recvfrom(
                udpSocket,
                reinterpret_cast<char*>(recvBuffer.data()),
                static_cast<int>(recvBuffer.size()),
                0,
                (sockaddr*)&clientAddr,
                &clientAddrLen
            );

            if (bytesReceived == SOCKET_ERROR) {
                int errorCode = GetSocketError();

#ifdef _WIN32
                if (errorCode == WSAEINTR || !isRunning) break;
                if (errorCode == WSAEWOULDBLOCK) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(10));
                    continue;
                }
#else
                if (errorCode == EINTR || !isRunning) break;
                if (errorCode == EAGAIN || errorCode == EWOULDBLOCK) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(10));
                    continue;
                }
#endif
                continue;
            }

            if (bytesReceived < sizeof(PacketHeader)) {
                continue;
            }

            ProcessIncomingPacket(recvBuffer.data(), bytesReceived, clientAddr);
        }
    }

    // Логика разбора входящих байт
    void ProcessIncomingPacket(const uint8_t* buffer, int size, const sockaddr_in& senderAddr) {
        PacketHeader header;
        std::memcpy(&header, buffer, sizeof(PacketHeader));

        if (header.magic != 0x4B) return;

        char ipStr[INET_ADDRSTRLEN] = { 0 };
        inet_ntop(AF_INET, &(senderAddr.sin_addr), ipStr, INET_ADDRSTRLEN);
        uint16_t port = ntohs(senderAddr.sin_port);

        NodeInfo senderNode;
        std::memcpy(senderNode.id.bytes.data(), header.senderId.data(), 20);
        senderNode.ipAddress = ipStr;
        senderNode.port = port;

        NodeInfo oldestNodeToPing;
        routingTable.AddNode(senderNode, oldestNodeToPing);

        const uint8_t* payload = buffer + sizeof(PacketHeader);
        size_t payloadSize = size - sizeof(PacketHeader);

        switch (header.type) {
        case MessageType::PING: {
            auto pongPacket = PacketSerializer::SerializeHeader(
                MessageType::PONG,
                header.transactionId,
                routingTable.GetMyId()
            );
            SendRaw(pongPacket.data(), pongPacket.size(), ipStr, port);
            break;
        }
        case MessageType::STORE_REQ: {
            NodeId dataKey;
            std::string dataValue;

            if (PacketSerializer::DeserializeStoreRequest(payload, payloadSize, dataKey, dataValue)) {
                kvStore.Put(dataKey, dataValue);

                auto resPacket = PacketSerializer::SerializeHeader(
                    MessageType::STORE_RES,
                    header.transactionId,
                    routingTable.GetMyId()
                );
                SendRaw(resPacket.data(), resPacket.size(), ipStr, port);
            }
            break;
        }
        case MessageType::FIND_NODE_REQ: {
            if (payloadSize < 20) return;

            NodeId targetId;
            std::memcpy(targetId.bytes.data(), payload, 20);

            auto closestNodes = routingTable.FindClosestNodes(targetId, 20);
            auto resPacket = PacketSerializer::SerializeFindNodeResponse(
                header.transactionId,
                routingTable.GetMyId(),
                closestNodes
            );
            SendRaw(resPacket.data(), resPacket.size(), ipStr, port);
            break;
        }
        case MessageType::FIND_VALUE_REQ: {
            if (payloadSize < 20) return;
            NodeId searchKey;
            std::memcpy(searchKey.bytes.data(), payload, 20);

            std::string foundData;
            bool isFound = kvStore.Get(searchKey, foundData);

            std::vector<NodeInfo> closestNodes;
            if (!isFound) {
                closestNodes = routingTable.FindClosestNodes(searchKey, 20);
            }

            auto resPacket = PacketSerializer::SerializeFindValueResponse(
                header.transactionId,
                routingTable.GetMyId(),
                isFound,
                foundData,
                closestNodes
            );
            SendRaw(resPacket.data(), resPacket.size(), ipStr, port);
            break;
        }
        case MessageType::STORE_RES: {
#ifdef __ANDROID__
            __android_log_print(ANDROID_LOG_INFO, "DHT_NATIVE", "[DHT LOG] Данные успешно сохранены на удаленном узле %s:%d", ipStr, port);
#else
            std::cout << "[DHT LOG] Данные успешно сохранены на удаленном узле " << ipStr << ":" << port << std::endl;
#endif
            break;
        }
        case MessageType::FIND_VALUE_RES: {
            std::string foundData;
            std::vector<NodeInfo> alternativeNodes;

            if (PacketSerializer::DeserializeFindValueResponse(payload, payloadSize, foundData, alternativeNodes)) {
                try {
                    auto msg = nlohmann::json::parse(foundData);
                    std::string sdpType = msg.value("sdpType", "");

                    if (sdpType == "offer") {
                        NodeId localKey;
                        std::fill(localKey.bytes.begin(), localKey.bytes.end(), 1);
                        kvStore.Put(localKey, foundData);
#ifdef __ANDROID__
                        __android_log_print(ANDROID_LOG_INFO, "DHT_NATIVE", "[DHT LOG] Offer parsed and saved safely!");
#else
                        std::cout << "[DHT LOG] Offer parsed and saved safely!" << std::endl;
#endif
                    }
                    else if (sdpType == "answer") {
                        NodeId localKey;
                        std::fill(localKey.bytes.begin(), localKey.bytes.end(), 2);
                        kvStore.Put(localKey, foundData);
#ifdef __ANDROID__
                        __android_log_print(ANDROID_LOG_INFO, "DHT_NATIVE", "[DHT LOG] Answer parsed and saved safely!");
#else
                        std::cout << "[DHT LOG] Answer parsed and saved safely!" << std::endl;
#endif
                    }
                }
                catch (const std::exception& e) {
#ifdef __ANDROID__
                    __android_log_print(ANDROID_LOG_ERROR, "DHT_NATIVE", "[DHT ERROR] JSON parsing failed: %s", e.what());
#else
                    std::cerr << "[DHT ERROR] JSON parsing failed: " << e.what() << std::endl;
#endif
                }
            }
            break;
        }
        default:
            break;
        }
    }

public:
    bool StoreValue(const std::string& ip, uint16_t port, const NodeId& key, const std::string& value) {
        if (!isRunning) return false;

        uint32_t txId = static_cast<uint32_t>(rand());

        auto packet = PacketSerializer::SerializeHeader(
            MessageType::STORE_REQ,
            txId,
            routingTable.GetMyId()
        );

        packet.insert(packet.end(), key.bytes.begin(), key.bytes.end());
        packet.insert(packet.end(), value.begin(), value.end());

        return SendRaw(packet.data(), packet.size(), ip, port);
    }

    bool FindValue(const std::string& ip, uint16_t port, const NodeId& key) {
        if (!isRunning) return false;

        uint32_t txId = static_cast<uint32_t>(rand());

        {
            std::lock_guard<std::mutex> lock(pendingMutex);
            pendingRequests[txId] = key;
        }

        auto packet = PacketSerializer::SerializeFindValueRequest(txId, routingTable.GetMyId(), key);
        return SendRaw(packet.data(), packet.size(), ip, port);
    }

    bool BootstrapNode(const std::string& bootstrapIp, uint16_t bootstrapPort) {
        if (!isRunning) return false;

        uint32_t txId = 1111;
        auto pingPacket = PacketSerializer::SerializeHeader(MessageType::PING, txId, routingTable.GetMyId());

        bool sent = SendRaw(pingPacket.data(), pingPacket.size(), bootstrapIp, bootstrapPort);
        if (!sent) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        uint32_t txId2 = 2222;
        auto findNodePacket = PacketSerializer::SerializeHeader(MessageType::FIND_NODE_REQ, txId2, routingTable.GetMyId());
        NodeId myId = routingTable.GetMyId();
        findNodePacket.insert(findNodePacket.end(), myId.bytes.begin(), myId.bytes.end());
        return SendRaw(findNodePacket.data(), findNodePacket.size(), bootstrapIp, bootstrapPort);
    }

    UdpTransport(RoutingTable& table, KeyValueStore& store)
        : routingTable(table), kvStore(store) {}

    bool Start(uint16_t port) {
        if (isRunning) return true;

#ifdef _WIN32
        WSADATA wsaData;
        if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) return false;
#endif

        udpSocket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (udpSocket == INVALID_SOCKET) {
#ifdef _WIN32
            WSACleanup();
#endif
            return false;
        }

        sockaddr_in serverAddr{};
        serverAddr.sin_family = AF_INET;
        serverAddr.sin_addr.s_addr = INADDR_ANY;
        serverAddr.sin_port = htons(port);

        if (bind(udpSocket, (sockaddr*)&serverAddr, sizeof(serverAddr)) == SOCKET_ERROR) {
#ifdef _WIN32
            closesocket(udpSocket);
            WSACleanup();
#else
            close(udpSocket);
#endif
            return false;
        }

#ifdef _WIN32
        u_long mode = 1;
        if (ioctlsocket(udpSocket, FIONBIO, &mode) != 0) {
            closesocket(udpSocket);
            WSACleanup();
            return false;
        }
#else
        int flags = fcntl(udpSocket, F_GETFL, 0);
        if (flags == -1 || fcntl(udpSocket, F_SETFL, flags | O_NONBLOCK) == -1) {
            close(udpSocket);
            return false;
        }
#endif

        std::string nodeName = "Kadelia_Node_" + std::to_string(port);
        if (nat.ForwardPort(port, nodeName)) {
            activePort = port;
        }

        isRunning = true;
        // Кроссплатформенный запуск классического std::thread
        listenThread = std::thread([this]() { ListenLoop(); });

        return true;
    }

    bool SendRaw(const uint8_t* data, size_t size, const std::string& targetIp, uint16_t targetPort) {
        if (udpSocket == INVALID_SOCKET || !isRunning) return false;

        sockaddr_in targetAddr{};
        targetAddr.sin_family = AF_INET;
        targetAddr.sin_port = htons(targetPort);
        inet_pton(AF_INET, targetIp.c_str(), &targetAddr.sin_addr);

        int bytesSent = sendto(
            udpSocket,
            reinterpret_cast<const char*>(data),
            static_cast<int>(size),
            0,
            (sockaddr*)&targetAddr,
            sizeof(targetAddr)
        );

        return bytesSent != SOCKET_ERROR;
    }

    void Stop() {
        if (!isRunning) return;
        isRunning = false;

        if (udpSocket != INVALID_SOCKET) {
#ifdef _WIN32
            closesocket(udpSocket);
#else
            close(udpSocket);
#endif
            udpSocket = INVALID_SOCKET;
        }

#ifdef _WIN32
        WSACleanup();
#endif

        // Безопасное завершение и очистка классического std::thread
        if (listenThread.joinable()) {
            listenThread.join();
        }

        if (activePort != 0) {
            nat.RemovePort(activePort);
            activePort = 0;
        }
    }

    ~UdpTransport() { Stop(); }
};
