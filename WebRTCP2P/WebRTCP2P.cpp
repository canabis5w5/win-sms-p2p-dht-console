#include <iostream>
#include <memory>
#include <string>
#include <future>
#include <thread>
#include <chrono>
#include <windows.h>
#include <vector>
#include <cstring>
#include <limits>
#include <algorithm>
#include <chrono>

#include "rtc/rtc.hpp"
#include "nlohmann/json.hpp"

// Подключаем заголовочные файлы вашей DHT-библиотеки
#include "DHTLib/Id.hpp"
#include "DHTLib/RoutingTable.hpp"
#include "DHTLib/KeyValueStore.hpp"
#include "DHTLib/UdpTransport.hpp"
#include "DHTLib/Protocol.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <fstream>
#include <filesystem>
namespace fs = std::filesystem;

// Переменные для входящего файла (Прием со смартфона)
std::ofstream fileWriter;
std::string incomingFileName = "";
long long incomingFileSize = 0;
long long incomingBytesReceived = 0;
bool isReceivingFile = false;

// Переменные для исходящего файла (Отправка на смартфон)
std::string outgoingFilePath = "";
std::string outgoingFileName = "";
long long outgoingFileSize = 0;
bool isWaitingForFileAccept = false;


using json = nlohmann::json;

// Точки входа для теста локальной сети DHT
const std::string BOOTSTRAP_IP = "127.0.0.1";
const uint16_t BOOTSTRAP_PORT = 8080;

class CryptoHelper {
private:
    static const int IV_LENGTH_BYTE = 12;
    static const int TAG_LENGTH_BYTE = 16;
    static const int KEY_LENGTH_BYTE = 16;

    // Вспомогательная функция для подготовки 16-байтного ключа
    static std::vector<uint8_t> prepareKey(const std::string& secretKey) {
        std::vector<uint8_t> keyBytes(KEY_LENGTH_BYTE, 0);
        size_t toCopy = (std::min)(secretKey.length(), (size_t)KEY_LENGTH_BYTE);
        std::memcpy(keyBytes.data(), secretKey.c_str(), toCopy);
        return keyBytes;
    }

public:
    static std::vector<uint8_t> encrypt(const std::string& plaintext, const std::string& secretKey) {
        std::vector<uint8_t> key = prepareKey(secretKey);

        // 1. Генерируем вектор инициализации (12 байт)
        std::vector<uint8_t> iv(IV_LENGTH_BYTE);
        RAND_bytes(iv.data(), IV_LENGTH_BYTE);

        int plaintext_len = static_cast<int>(plaintext.length());

        // Создаем буфер под шифротекст
        std::vector<uint8_t> ciphertext;
        ciphertext.resize(plaintext_len);

        // Инициализация контекста OpenSSL EVP
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();

        EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), nullptr, nullptr, nullptr);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LENGTH_BYTE, nullptr);
        EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data());

        int len = 0;
        int ciphertext_len = 0;

        // Шифруем сам текст
        EVP_EncryptUpdate(ctx, ciphertext.data(), &len, reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext_len);
        ciphertext_len = len;

        // Финализируем контекст GCM
        EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &len);
        ciphertext_len += len;

        // 2. Получаем 16-байтный TAG аутентификации
        std::vector<uint8_t> tag(TAG_LENGTH_BYTE);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LENGTH_BYTE, tag.data());

        EVP_CIPHER_CTX_free(ctx);

        // 3. Сборка пакета: [IV] + [Ciphertext] + [TAG]
        std::vector<uint8_t> encryptedMessage;
        encryptedMessage.reserve(IV_LENGTH_BYTE + ciphertext_len + TAG_LENGTH_BYTE);

        encryptedMessage.insert(encryptedMessage.end(), iv.begin(), iv.end());
        encryptedMessage.insert(encryptedMessage.end(), ciphertext.begin(), ciphertext.begin() + ciphertext_len);
        encryptedMessage.insert(encryptedMessage.end(), tag.begin(), tag.end());

        return encryptedMessage;
    }
    static std::string decrypt(const std::vector<uint8_t>& encryptedMessage, const std::string& secretKey) {
        if (encryptedMessage.size() < (size_t)(IV_LENGTH_BYTE + TAG_LENGTH_BYTE)) {
            return ""; // Неверный размер пакета
        }

        std::vector<uint8_t> key = prepareKey(secretKey);

        // 1. Извлекаем IV из начала пакета
        std::vector<uint8_t> iv(encryptedMessage.begin(), encryptedMessage.begin() + IV_LENGTH_BYTE);

        // 2. Разделяем шифротекст и TAG
        size_t ciphertext_len = encryptedMessage.size() - IV_LENGTH_BYTE - TAG_LENGTH_BYTE;
        std::vector<uint8_t> ciphertext(encryptedMessage.begin() + IV_LENGTH_BYTE, encryptedMessage.end() - TAG_LENGTH_BYTE);
        std::vector<uint8_t> tag(encryptedMessage.end() - TAG_LENGTH_BYTE, encryptedMessage.end());

        // Инициализируем дешифратор OpenSSL
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), nullptr, nullptr, nullptr);
        EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data());

        // 3. Дешифруем
        std::vector<uint8_t> plaintext(ciphertext_len + 1, 0);
        int len = 0;
        int plaintext_len = 0;

        EVP_DecryptUpdate(ctx, plaintext.data(), &len, ciphertext.data(), static_cast<int>(ciphertext_len));
        plaintext_len = len;

        // 4. Передаем TAG для проверки подлинности пакета
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LENGTH_BYTE, tag.data());

        int ret = EVP_DecryptFinal_ex(ctx, plaintext.data() + len, &len);
        EVP_CIPHER_CTX_free(ctx);

        if (ret > 0) {
            plaintext_len += len;
            return std::string((const char*)plaintext.data(), plaintext_len);
        }
        else {
            return "[ОШИБКА ДЕШИФРОВАНИЯ: Неверный ключ или данные повреждены]";
        }
    }
};

int main() {
    // 1. Настройка консоли и кодировки
    SetConsoleCP(65001);
    SetConsoleOutputCP(65001);

    // ВКЛЮЧАЕМ РЕЖИМ ОБРАБОТКИ ANSI ESCAPE-ПОСЛЕДОВАТЕЛЬНОСТЕЙ
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut != INVALID_HANDLE_VALUE) {
        DWORD dwMode = 0;
        if (GetConsoleMode(hOut, &dwMode)) {
            dwMode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
            SetConsoleMode(hOut, dwMode);
        }
    }

    std::cout << "=== Decentralized WebRTC P2P Messenger (DHT) ===" << std::endl;

    // Инициализируем компоненты DHT ноды
    NodeId myNodeId = NodeId::GenerateRandom();
    RoutingTable routingTable(myNodeId);
    KeyValueStore kvStore;
    UdpTransport udpTransport(routingTable, kvStore);

    // // 2. НАСТРОЙКА СЕТИ И ДИНАМИЧЕСКИЙ ВХОД В DHT
    std::wstring wBootstrapIp;
    std::wstring wMyPortStr;
    std::wstring wRoomName;
    DWORD cchRead;
    HANDLE hStdin = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hStdout = GetStdHandle(STD_OUTPUT_HANDLE);
    wchar_t setupBuffer[256];

    // Безопасный Юникод-запрос Никнейма пользователя консоли
    std::wstring wMyName;
    std::wstring msgName = L"Введите ваш никнейм для чата (например, Админ): ";
    WriteConsoleW(hStdout, msgName.c_str(), (DWORD)msgName.length(), NULL, NULL);
    if (ReadConsoleW(hStdin, setupBuffer, 256, &cchRead, NULL)) {
        wMyName.assign(setupBuffer, cchRead);
        // Очищаем от переносов строк \r\n
        while (!wMyName.empty() && (wMyName.back() == L'\r' || wMyName.back() == L'\n')) wMyName.pop_back();
    }

    // Если пользователь просто нажал Enter — даем дефолтное имя
    if (wMyName.empty()) wMyName = L"ПК-Узел";

    // Конвертируем введенное имя в std::string UTF-8 для отправки по сети в JSON
    int nameSize = WideCharToMultiByte(CP_UTF8, 0, wMyName.c_str(), (int)wMyName.length(), NULL, 0, NULL, NULL);
    std::string myChatName(nameSize, 0);
    WideCharToMultiByte(CP_UTF8, 0, wMyName.c_str(), (int)wMyName.length(), myChatName.data(), nameSize, NULL, NULL);

    cchRead = 0;

    // Безопасный Юникод-запрос IP адреса
    std::wstring msgIp = L"Введите IP-адрес узла для входа в сеть \n(или нажмите ENTER, если вы запускаетесь первым): ";
    WriteConsoleW(hStdout, msgIp.c_str(), (DWORD)msgIp.length(), NULL, NULL);
    if (ReadConsoleW(hStdin, setupBuffer, 256, &cchRead, NULL)) {
        wBootstrapIp.assign(setupBuffer, cchRead);
        while (!wBootstrapIp.empty() && (wBootstrapIp.back() == L'\r' || wBootstrapIp.back() == L'\n')) wBootstrapIp.pop_back();
    }

    // Конвертируем введенный IP в std::string для библиотеки DHT
    int ipSize = WideCharToMultiByte(CP_UTF8, 0, wBootstrapIp.c_str(), (int)wBootstrapIp.length(), NULL, 0, NULL, NULL);
    std::string bootstrapIp(ipSize, 0);
    WideCharToMultiByte(CP_UTF8, 0, wBootstrapIp.c_str(), (int)wBootstrapIp.length(), bootstrapIp.data(), ipSize, NULL, NULL);

    uint16_t bootstrapPort = 8080;

    // Безопасный Юникод-запрос Порта
    std::wstring msgPort = L"Введите ваш локальный UDP порт (например, 8080): ";
    WriteConsoleW(hStdout, msgPort.c_str(), (DWORD)msgPort.length(), NULL, NULL);
    if (ReadConsoleW(hStdin, setupBuffer, 256, &cchRead, NULL)) {
        wMyPortStr.assign(setupBuffer, cchRead);
        while (!wMyPortStr.empty() && (wMyPortStr.back() == L'\r' || wMyPortStr.back() == L'\n')) wMyPortStr.pop_back();
    }
    uint16_t myPort = (!wMyPortStr.empty()) ? static_cast<uint16_t>(std::stoul(wMyPortStr)) : 8080;

    if (!udpTransport.Start(myPort)) {
        std::wstring errMsg = L"[ERROR] Could not start UDP transport on port " + std::to_wstring(myPort) + L"\n";
        WriteConsoleW(hStdout, errMsg.c_str(), (DWORD)errMsg.length(), NULL, NULL);
        return -1;
    }

    if (!bootstrapIp.empty()) {
        std::wstring logMsg = L"[DHT] Вход в сеть через узел: " + wBootstrapIp + L":8080...\n";
        WriteConsoleW(hStdout, logMsg.c_str(), (DWORD)logMsg.length(), NULL, NULL);
        udpTransport.BootstrapNode(bootstrapIp, bootstrapPort);
    }
    else {
        std::wstring logMsg = L"[DHT] Вы запустились первым. Ваш ПК — точка входа.\n";
        WriteConsoleW(hStdout, logMsg.c_str(), (DWORD)logMsg.length(), NULL, NULL);
    }

    // Безопасный Юникод-запрос Имени комнаты
    std::wstring msgRoom = L"Enter room name: ";
    WriteConsoleW(hStdout, msgRoom.c_str(), (DWORD)msgRoom.length(), NULL, NULL);
    if (ReadConsoleW(hStdin, setupBuffer, 256, &cchRead, NULL)) {
        wRoomName.assign(setupBuffer, cchRead);
        while (!wRoomName.empty() && (wRoomName.back() == L'\r' || wRoomName.back() == L'\n')) wRoomName.pop_back();
    }

    // Конвертируем Имя комнаты в std::string для генерации ключей DHT
    int roomSize = WideCharToMultiByte(CP_UTF8, 0, wRoomName.c_str(), (int)wRoomName.length(), NULL, 0, NULL, NULL);
    std::string roomName(roomSize, 0);
    WideCharToMultiByte(CP_UTF8, 0, wRoomName.c_str(), (int)wRoomName.length(), roomName.data(), roomSize, NULL, NULL);

    // Вычисляем ключи строго ПОСЛЕ того, как получили roomName
    NodeId offerKey = GenerateIdFromString(roomName + "_offer");
    NodeId answerKey = GenerateIdFromString(roomName + "_answer");
    NodeId hostCandKey = GenerateIdFromString(roomName + "_host_cand");
    NodeId clientCandKey = GenerateIdFromString(roomName + "_client_cand");

    // 4. Настройка WebRTC
    rtc::Configuration config;
    config.iceServers.clear();
    config.enableIceTcp = false;
    config.enableIceUdpMux = true;
    config.iceServers.emplace_back("stun:ipcamssss.online:3478");

    auto peerConnection = std::make_shared<rtc::PeerConnection>(config);

    std::shared_ptr<rtc::DataChannel> dataChannel;

    std::promise<void> channelReadyPromise;
    auto channelReadyFuture = channelReadyPromise.get_future();
    // Лямбда настройки дата-канала (Полный ваш оригинальный код с логированием байт от Android)
    auto setupDataChannel = [&](std::shared_ptr<rtc::DataChannel> dc) {
        dataChannel = dc;
        dataChannel->onOpen([]() {
            // Просто выводим лог, поток main теперь разблокируется сам через цикл выше
            std::cout << "\n[Система] Канал данных успешно открыт!" << std::endl;
        });

        dataChannel->onMessage([&](rtc::message_variant data) {
            // 1. ПЕРЕХВАТ СЫРЫХ БАЙТ ФАЙЛА (В обход криптографии чата)
            if (isReceivingFile && std::holds_alternative<rtc::binary>(data)) {
                auto binData = std::get<rtc::binary>(data);

                // Записываем кусок на диск
                fileWriter.write(reinterpret_cast<const char*>(binData.data()), binData.size());
                incomingBytesReceived += binData.size();

                // Динамический прогресс-бар на одной строке консоли
                int progress = static_cast<int>((incomingBytesReceived * 100) / incomingFileSize);
                std::wstring progMsg = L"\r\x1b[2K[Файл] Получено: " + std::to_wstring(progress) + L"% (" +
                    std::to_wstring(incomingBytesReceived / 1024) + L" / " + std::to_wstring(incomingFileSize / 1024) + L" КБ)";
                WriteConsoleW(GetStdHandle(STD_OUTPUT_HANDLE), progMsg.c_str(), (DWORD)progMsg.length(), NULL, NULL);

                // Если все байты собраны — финализируем
                if (incomingBytesReceived >= incomingFileSize) {
                    isReceivingFile = false;
                    fileWriter.close();

                    std::wstring doneMsg = L"\n[Система]: Файл успешно скачан и сохранен как: " +
                        std::wstring(incomingFileName.begin(), incomingFileName.end()) + L"\n[Вы]: ";
                    WriteConsoleW(GetStdHandle(STD_OUTPUT_HANDLE), doneMsg.c_str(), (DWORD)doneMsg.length(), NULL, NULL);
                }
                return;
            }

            // 2. РАЗБОР ТЕКСТОВОГО ТРАФИКА (Сообщения и JSON сигналинг файлов)
            std::vector<uint8_t> encryptedBytes;
            if (std::holds_alternative<rtc::binary>(data)) {
                auto binData = std::get<rtc::binary>(data);
                encryptedBytes.resize(binData.size());
                std::memcpy(encryptedBytes.data(), binData.data(), binData.size());
            }
            else if (std::holds_alternative<std::string>(data)) {
                std::string strData = std::get<std::string>(data);
                encryptedBytes.assign(strData.begin(), strData.end());
            }

            if (!encryptedBytes.empty()) {
                std::string decryptedText = CryptoHelper::decrypt(encryptedBytes, roomName);

                if (decryptedText.find("[ОШИБКА") == std::string::npos) {
                    try {
                        auto parsedJson = nlohmann::json::parse(decryptedText);
                        std::string msgType = parsedJson.value("type", "");

                        // А. Смартфон предлагает нам файл
                        if (msgType == "file_meta") {
                            incomingFileName = parsedJson.value("fileName", "file.dat");
                            incomingFileSize = parsedJson.value("fileSize", 0LL);

                            std::wstring reqMsg = L"\n[Система]: Смартфон хочет отправить вам файл: " +
                                std::wstring(incomingFileName.begin(), incomingFileName.end()) +
                                L" (" + std::to_wstring(incomingFileSize / 1024) + L" КБ)\n" +
                                L"[Система]: Введите команду /accept чтобы ПРИНЯТЬ или /reject чтобы ОТКЛОНИТЬ\n[Вы]: ";
                            WriteConsoleW(GetStdHandle(STD_OUTPUT_HANDLE), reqMsg.c_str(), (DWORD)reqMsg.length(), NULL, NULL);
                            return;
                        }

                        // Б. Смартфон согласился принять наш файл -> Начинаем асинхронный стриминг чанков по 16 KB!
                        if (msgType == "file_accept" && isWaitingForFileAccept) {
                            isWaitingForFileAccept = false;

                            // Запускаем отправку в отдельном потоке C++20, чтобы консоль не зависала
                            std::jthread([&](std::string path, auto dc) {
                                std::ifstream fileReader(path, std::ios::binary);
                                if (!fileReader.is_open()) return;

                                std::vector<char> fileBuffer(16384); // Ровно CHUNK_SIZE = 16 KB
                                long long totalSent = 0;

                                while (fileReader.read(fileBuffer.data(), fileBuffer.size()) || fileReader.gcount() > 0) {
                                    size_t bytesRead = fileReader.gcount();

                                    // ИСПРАВЛЕНО: Явно создаем вектор rtc::binary и копируем туда байты через reinterpret_cast
                                    rtc::binary rtcBin(bytesRead);
                                    std::memcpy(rtcBin.data(), fileBuffer.data(), bytesRead);

                                    dc->send(rtcBin);

                                    totalSent += bytesRead;
                                    std::this_thread::sleep_for(std::chrono::milliseconds(1)); // Задержка 1 мс из Java!
                                }
                                fileReader.close();

                                std::wstring sendedMsg = L"\n[Система]: Файл успешно передан на смартфон!\n[Вы]: ";
                                WriteConsoleW(GetStdHandle(STD_OUTPUT_HANDLE), sendedMsg.c_str(), (DWORD)sendedMsg.length(), NULL, NULL);
                            }, outgoingFilePath, dataChannel).detach();
                            return;
                        }

                        // В. Смартфон отклонил наш файл
                        if (msgType == "file_reject") {
                            isWaitingForFileAccept = false;
                            std::wstring rejMsg = L"\n[Система]: Смартфон отклонил ваш файл.\n[Вы]: ";
                            WriteConsoleW(GetStdHandle(STD_OUTPUT_HANDLE), rejMsg.c_str(), (DWORD)rejMsg.length(), NULL, NULL);
                            return;
                        }

                        // Г. ОБЫЧНЫЙ ТЕКСТОВЫЙ ЧАТ
                        if (parsedJson.contains("senderName") && parsedJson.contains("text")) {
                            std::string finalSender = parsedJson["senderName"].get<std::string>();
                            std::string finalText = parsedJson["text"].get<std::string>();

                            // 1. Получаем текущее системное время компьютера
                            auto now = std::chrono::system_clock::now();
                            std::time_t now_time = std::chrono::system_clock::to_time_t(now);
                            std::tm local_tm;
                            localtime_s(&local_tm, &now_time);

                            // ИСПРАВЛЕНО: Массив широких символов (Си-строка) фиксированного размера
                            wchar_t wTimeBuf[16] = { 0 };
                            wcsftime(wTimeBuf, 16, L"%H:%M", &local_tm);

                            // 2. Конвертируем текст сообщения в широкие символы Юникода
                            int wsizeText = MultiByteToWideChar(CP_UTF8, 0, finalText.c_str(), -1, NULL, 0);
                            std::wstring wDecrypted(wsizeText, 0);
                            MultiByteToWideChar(CP_UTF8, 0, finalText.c_str(), -1, wDecrypted.data(), wsizeText);

                            // 3. Конвертируем имя отправителя в широкие символы Юникода
                            int wsizeSender = MultiByteToWideChar(CP_UTF8, 0, finalSender.c_str(), -1, NULL, 0);
                            std::wstring wSender(wsizeSender, 0);
                            MultiByteToWideChar(CP_UTF8, 0, finalSender.c_str(), -1, wSender.data(), wsizeSender);

                            // ИСПРАВЛЕНО: Приводим очистку концевых нулей к единым именам переменных
                            if (!wDecrypted.empty() && wDecrypted.back() == L'\0') wDecrypted.pop_back();
                            if (!wSender.empty() && wSender.back() == L'\0') wSender.pop_back();

                            // ИСПРАВЛЕНО: Конструируем финальную Юникод-строку вывода
                            std::wstring output = L"\r\x1b[2K[" + std::wstring(wTimeBuf) + L"] [" + wSender + L"]: " + wDecrypted + L"\n[Вы]: ";

                            WriteConsoleW(GetStdHandle(STD_OUTPUT_HANDLE), output.c_str(), (DWORD)output.length(), NULL, NULL);
                        }
                    }
                    catch (...) {
                        // Фолбек на сырой зашифрованный текст
                    }
                }
            }
        });
    };

    std::cout << "Выберите роль:\n1. Я создаю подключение (Host)\n2. Я подключаюсь (Join)\nВыбор: ";
    int choice;
    std::cin >> choice;
    std::cin.ignore((std::numeric_limits<std::streamsize>::max)(), '\n'); // Полная очистка буфера ввода

    if (choice == 1) {
        // --- СЦЕНАРИЙ ХОСТА ---
        std::cout << "[Host] Creating Data Channel..." << std::endl;
        auto dc = peerConnection->createDataChannel("chat-channel");
        setupDataChannel(dc);

        auto iceGatheringPromise = std::make_shared<std::promise<std::string>>();
        auto iceGatheringFuture = iceGatheringPromise->get_future();

        peerConnection->onLocalDescription([iceGatheringPromise, peerConnection](rtc::Description description) {
            if (peerConnection->gatheringState() == rtc::PeerConnection::GatheringState::Complete) {
                try { iceGatheringPromise->set_value(std::string(description)); }
                catch (...) {}
            }
        });

        peerConnection->onGatheringStateChange([iceGatheringPromise, peerConnection](rtc::PeerConnection::GatheringState state) {
            if (state == rtc::PeerConnection::GatheringState::Complete) {
                std::cout << "[Host] ICE Gathering fully complete! All ports collected." << std::endl;
                auto localDesc = peerConnection->localDescription();
                if (localDesc) {
                    try { iceGatheringPromise->set_value(std::string(localDesc.value())); }
                    catch (...) {}
                }
            }
        });

        std::cout << "[Host] Gathering network candidates (STUN)..." << std::endl;
        peerConnection->setLocalDescription();

        std::string finalSdpOffer = iceGatheringFuture.get();

        json msg = { {"type", "sdp"}, {"sdp", finalSdpOffer}, {"sdpType", "offer"} };
        std::cout << "[Host] Publishing complete Offer to DHT..." << std::endl;
        udpTransport.StoreValue(BOOTSTRAP_IP, BOOTSTRAP_PORT, offerKey, msg.dump());
        std::cout << "[Host] Waiting for Answer from client via DHT..." << std::endl;
        std::string rawAnswerJson;
        NodeId checkAnswerKey;
        std::fill(checkAnswerKey.bytes.begin(), checkAnswerKey.bytes.end(), 2);

        while (true) {
            // ШАГ 1: Просто проверяем, не положил ли Клиент нам Answer напрямую в наш локальный kvStore
            if (kvStore.Get(answerKey, rawAnswerJson)) {
                if (!rawAnswerJson.empty()) {
                    try {
                        auto msgAnswer = json::parse(rawAnswerJson);
                        std::string sdpText = msgAnswer.value("sdp", "");
                        std::string sdpType = msgAnswer.value("sdpType", "answer");

                        if (!sdpText.empty()) {
                            std::cout << "[Host] Success! Answer found in local DHT store!" << std::endl;
                            std::cout << "[Host] Setting remote description..." << std::endl;
                            peerConnection->setRemoteDescription(rtc::Description(sdpText, sdpType));
                            break;
                        }
                    }
                    catch (...) {}
                }
            }

            // ШАГ 2: Проверяем ячейку из двоек, куда UdpTransport складывает прилетевший Answer
            NodeId localAnswerKey;
            std::fill(localAnswerKey.bytes.begin(), localAnswerKey.bytes.end(), 2); // Заполняем двойками

            if (kvStore.Get(localAnswerKey, rawAnswerJson)) {
                if (!rawAnswerJson.empty()) {
                    try {
                        auto msgAnswer = json::parse(rawAnswerJson);
                        std::string sdpText = msgAnswer.value("sdp", "");
                        std::string sdpType = msgAnswer.value("sdpType", "answer");

                        if (!sdpText.empty()) {
                            std::cout << "[Host] Answer detected in local kvStore cell! Establishing P2P..." << std::endl;
                            peerConnection->setRemoteDescription(rtc::Description(sdpText, sdpType));

                            // Очищаем ячейку памяти от старых сессий
                            kvStore.Put(localAnswerKey, "");
                            break;
                        }
                    }
                    catch (...) {}
                }
            }

            // Никаких FindValue Хосту слать не нужно. Просто ждем подключения Клиента.
            std::this_thread::sleep_for(std::chrono::milliseconds(1000));
        }
    }
    else {
        // =========================================================================
        // --- СЦЕНАРИЙ КЛИЕНТА (Join) ---
        // =========================================================================
        std::cout << "[Client] Checking local DHT store for incoming Android Offer..." << std::endl;
        std::string rawOfferJson;
        std::string sdpText;
        std::string sdpType;

        // ИСПРАВЛЕНО: Генерируем NodeId из имени комнаты прямо внутри сценария Клиента!
        // БЫЛО:
        // NodeId dhtKey = GenerateIdFromString(roomName);

        // ДОЛЖНО БЫТЬ (Добавляем суффикс _offer в точности как на Android!):
        int size_rn = WideCharToMultiByte(CP_UTF8, 0, wRoomName.c_str(), (int)wRoomName.length(), NULL, 0, NULL, NULL);
        std::string roomNameStr(size_rn, 0);
        WideCharToMultiByte(CP_UTF8, 0, wRoomName.c_str(), (int)wRoomName.length(), roomNameStr.data(), size_rn, NULL, NULL);

        // Генерируем хэш от полной строки с суффиксом!
        NodeId dhtKey = GenerateIdFromString(roomNameStr + "_offer");


        // Даем сети буквально пару секунд обработать входящий STORE_REQ от смартфона
        std::this_thread::sleep_for(std::chrono::milliseconds(2000));

        while (true) {

            // ИСПРАВЛЕНО: Опрашиваем локальный kvStore по оригинальному dhtKey (хэшу комнаты).
            // Куда Android уже записал Offer с помощью нативного сетевого вызова STORE_REQ!
            if (kvStore.Get(dhtKey, rawOfferJson)) {
                if (!rawOfferJson.empty()) {
                    try {
                        auto msgOffer = json::parse(rawOfferJson);
                        sdpText = msgOffer.value("sdp", "");
                        sdpType = msgOffer.value("sdpType", "offer");

                        if (!sdpText.empty()) {
                            std::cout << "[Client] Success! Offer detected and extracted from local storage!" << std::endl;

                            // Очищаем ячейку памяти от старых сессий
                            kvStore.Put(dhtKey, "");
                            break;
                        }
                    }
                    catch (...) {}
                }
            }

            // Если телефон еще не успел достучаться из-за задержек Wi-Fi — мягко пингуем его через FindValue
            udpTransport.FindValue(bootstrapIp, bootstrapPort, dhtKey);
            std::this_thread::sleep_for(std::chrono::milliseconds(1500));
        }

        std::cout << "[Client] Setting remote description..." << std::endl;
        peerConnection->setRemoteDescription(rtc::Description(sdpText, sdpType));

        peerConnection->onDataChannel([&](std::shared_ptr<rtc::DataChannel> dc) {
            setupDataChannel(dc);
        });

        auto clientIcePromise = std::make_shared<std::promise<std::string>>();
        auto clientIceFuture = clientIcePromise->get_future();

        peerConnection->onLocalDescription([clientIcePromise, peerConnection](rtc::Description description) {
            if (peerConnection->gatheringState() == rtc::PeerConnection::GatheringState::Complete) {
                try { clientIcePromise->set_value(std::string(description)); }
                catch (...) {}
            }
        });

        peerConnection->onGatheringStateChange([clientIcePromise, peerConnection](rtc::PeerConnection::GatheringState state) {
            if (state == rtc::PeerConnection::GatheringState::Complete) {
                std::cout << "[Client] ICE Gathering complete! All ports collected." << std::endl;
                auto localDesc = peerConnection->localDescription();
                if (localDesc) {
                    try { clientIcePromise->set_value(std::string(localDesc.value())); }
                    catch (...) {}
                }
            }
        });

        // Запускаем сборку ответа
        try {
            peerConnection->setLocalDescription();
        }
        catch (const std::exception& e) {
            std::cout << "[Client] CRITICAL ERROR during setLocalDescription: " << e.what() << std::endl;
        }

        std::string finalSdpAnswer;
        try {
            finalSdpAnswer = clientIceFuture.get();
        }
        catch (const std::exception& e) {
            std::cout << "[Client] CRITICAL ERROR waiting for ICE future: " << e.what() << std::endl;
        }

        // Принудительно исправляем actpass на active для корректной Answer роли WebRTC
        size_t pos = finalSdpAnswer.find("a=setup:actpass");
        if (pos != std::string::npos) {
            finalSdpAnswer.replace(pos, 15, "a=setup:active");
        }

        // Формируем JSON с гарантированно валидным типом "answer"
        json msgAnswer = {
            {"type", "sdp"},
            {"sdp", finalSdpAnswer},
            {"sdpType", "answer"}
        };

        std::cout << "[Client] Publishing complete Answer to Android via DHT local cell..." << std::endl;

        // ИСПРАВЛЕНО: Принудительно генерируем ключ из двоек для синхронизации с Android JNI!
        NodeId localAnswerKey;
        std::fill(localAnswerKey.bytes.begin(), localAnswerKey.bytes.end(), 2); // Забиваем массив двойками

        // Отправляем RPC STORE напрямую в «ячейку из двоек» оперативной памяти смартфона
        udpTransport.StoreValue(bootstrapIp, bootstrapPort, localAnswerKey, msgAnswer.dump());
    }


    // 4. ОЖИДАНИЕ ПРЯМОГО ПОДКЛЮЧЕНИЯ И ЗАПУСК ВАШЕГО ОРИГИНАЛЬНОГО ЧАТА
std::cout << "[P2P] Ожидание прямого подключения собеседника..." << std::endl;
while (true) {
    if (dataChannel && dataChannel->isOpen()) {
        break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
}

std::cout << "\n[УСПЕХ] P2P Соединение установлено напрямую! Начните чат." << std::endl;
std::cout << "[Вы]: " << std::flush;


    hStdin = GetStdHandle(STD_INPUT_HANDLE);
    wchar_t wbuffer[1024];
    cchRead = 0;

    // Исправленный цикл чтения Юникода для Windows консоли
    hStdout = GetStdHandle(STD_OUTPUT_HANDLE);

    // Выводим первичное приглашение к вводу
    std::wstring initialPrompt = L"[Вы]: ";
    WriteConsoleW(hStdout, initialPrompt.c_str(), (DWORD)initialPrompt.length(), NULL, NULL);

    // Исправленный цикл чтения Юникода для Windows консоли
    while (ReadConsoleW(hStdin, wbuffer, 1024, &cchRead, NULL)) {
        std::wstring wmsg(wbuffer, cchRead);
        while (!wmsg.empty() && (wmsg.back() == L'\r' || wmsg.back() == L'\n')) {
            wmsg.pop_back();
        }

        if (wmsg == L"exit") break;

        if (!wmsg.empty() && dataChannel && dataChannel->isOpen()) {

            // 1. КОМАНДА: ПРИНЯТЬ ВХОДЯЩИЙ ФАЙЛ ОТ СМАРТФОНА
            if (wmsg == L"/accept") {
                if (incomingFileName.empty()) continue;

                fileWriter.open(incomingFileName, std::ios::binary);
                incomingBytesReceived = 0;
                isReceivingFile = true;

                nlohmann::json acceptPack = { {"type", "file_accept"} };
                std::vector<uint8_t> enc = CryptoHelper::encrypt(acceptPack.dump(), roomName);
                dataChannel->send(reinterpret_cast<const rtc::binary&>(enc));

                std::wstring acceptLog = L"[Система]: Запрос подтвержден. Начинается скачивание...\n[Вы]: ";
                WriteConsoleW(hStdout, acceptLog.c_str(), (DWORD)acceptLog.length(), NULL, NULL);
                continue;
            }

            // 2. КОМАНДА: ОТКЛОНИТЬ ВХОДЯЩИЙ ФАЙЛ
            if (wmsg == L"/reject") {
                incomingFileName = "";
                nlohmann::json rejectPack = { {"type", "file_reject"} };
                std::vector<uint8_t> enc = CryptoHelper::encrypt(rejectPack.dump(), roomName);
                dataChannel->send(reinterpret_cast<const rtc::binary&>(enc));

                std::wstring rejectLog = L"[Система]: Запрос отклонен.\n[Вы]: ";
                WriteConsoleW(hStdout, rejectLog.c_str(), (DWORD)rejectLog.length(), NULL, NULL);
                continue;
            }

            // 3. КОМАНДА: ИНИЦИАЛИЗАЦИЯ ОТПРАВКИ ФАЙЛА С ПК НА СМАРТФОН
            if (wmsg.rfind(L"/file ", 0) == 0) {
                std::wstring wPath = wmsg.substr(6);

                int size_p = WideCharToMultiByte(CP_UTF8, 0, wPath.c_str(), (int)wPath.length(), NULL, 0, NULL, NULL);
                std::string filePath(size_p, 0);
                WideCharToMultiByte(CP_UTF8, 0, wPath.c_str(), (int)wPath.length(), filePath.data(), size_p, NULL, NULL);

                if (fs::exists(wPath)) {
                    outgoingFilePath = filePath;
                    isWaitingForFileAccept = true;

                    // Формируем метаданные для Java-файлового менеджера смартфона
                    nlohmann::json metaPack = {
                        {"type", "file_meta"},
                        {"fileId", "pc_session_file"},
                        {"fileName", fs::path(filePath).filename().string()},
                        {"fileSize", static_cast<long long>(fs::file_size(filePath))}
                    };

                    std::vector<uint8_t> enc = CryptoHelper::encrypt(metaPack.dump(), roomName);
                    dataChannel->send(reinterpret_cast<const rtc::binary&>(enc));

                    std::wstring fileLog = L"[Система]: Запрос на отправку отправлен на телефон. Ожидание согласия...\n[Вы]: ";
                    WriteConsoleW(hStdout, fileLog.c_str(), (DWORD)fileLog.length(), NULL, NULL);
                }
                else {
                    std::wstring errLog = L"[Ошибка]: Файл не найден по указанному пути!\n[Вы]: ";
                    WriteConsoleW(hStdout, errLog.c_str(), (DWORD)errLog.length(), NULL, NULL);
                }
                continue;
            }

            // 4. СТАНДАРТНАЯ ОТПРАВКА СООБЩЕНИЙ ЧАТА (Твой исходный код)
            int size_needed = WideCharToMultiByte(CP_UTF8, 0, wmsg.c_str(), (int)wmsg.length(), NULL, 0, NULL, NULL);
            std::string message(size_needed, 0);
            WideCharToMultiByte(CP_UTF8, 0, wmsg.c_str(), (int)wmsg.length(), message.data(), size_needed, NULL, NULL);

            nlohmann::json chatPacket = {
                {"senderName", myChatName},
                {"text", message}
            };
            std::string serializedPacket = chatPacket.dump();

            std::vector<uint8_t> encryptedBytes = CryptoHelper::encrypt(serializedPacket, roomName);
            dataChannel->send(reinterpret_cast<const rtc::binary&>(encryptedBytes));
        }

        else {
            // Если ввели пустую строку, просто возвращаем префикс
            std::wstring nextPrompt = L"[Вы]: ";
            WriteConsoleW(hStdout, nextPrompt.c_str(), (DWORD)nextPrompt.length(), NULL, NULL);
        }
    }


    udpTransport.Stop();
    std::cout << "DHT Нода остановлена. Выход." << std::endl;
    return 0;
}
