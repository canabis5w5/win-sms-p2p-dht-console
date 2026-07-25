#pragma once
#include <array>
#include <cstdint>
#include <string>
#include <sstream>
#include <iomanip>
#include <compare>
#include <algorithm>
#include <random> // Добавлено для кроссплатформенного генератора случайных чисел

#ifdef _WIN32
// Подключаем Windows CNG API только для ПК версии
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib, "Bcrypt.lib")
#endif

class NodeId {
public:
    std::array<uint8_t, 20> bytes{};

    NodeId() = default;
    explicit NodeId(const std::array<uint8_t, 20>& rawBytes) : bytes(rawBytes) {}

    // КРОСС-ПЛАТФОРМЕННЫЙ СТАТИЧЕСКИЙ МЕТОД: Генерация случайного ID
    static NodeId GenerateRandom() {
        NodeId newId;

#ifdef _WIN32
        // На ПК генерируем криптографически стойкие байты через Windows CNG API
        NTSTATUS status = BCryptGenRandom(
            nullptr,
            newId.bytes.data(),
            static_cast<ULONG>(newId.bytes.size()),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG
        );

        if (status != 0) { // 0 означает STATUS_SUCCESS
            std::fill(newId.bytes.begin(), newId.bytes.end(), 0);
        }
#else
        // На Android генерируем аппаратно-независимые случайные числа средствами C++
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<int> dis(0, 255);

        for (size_t i = 0; i < 20; ++i) {
            newId.bytes[i] = static_cast<uint8_t>(dis(gen));
        }
#endif

        return newId;
    }

    // Операция XOR
    NodeId operator^(const NodeId& other) const {
        NodeId result;
        for (size_t i = 0; i < 20; ++i) {
            result.bytes[i] = this->bytes[i] ^ other.bytes[i];
        }
        return result;
    }

    // Оператор сравнения C++20 (Идеально поддерживается NDK Clang)
    auto operator<=>(const NodeId& other) const = default;

    // Определение индекса k-ведра (k-bucket) относительно текущего узла
    int GetBucketIndex(const NodeId& other) const {
        NodeId distance = *this ^ other;
        for (size_t i = 0; i < 20; ++i) {
            if (distance.bytes[i] == 0) continue;

            for (int bit = 7; bit >= 0; --bit) {
                if ((distance.bytes[i] >> bit) & 1) {
                    return static_cast<int>((i * 8) + (7 - bit));
                }
            }
        }
        return -1; // Совпадающие ID
    }

    // Вывод в HEX
    std::string ToHexString() const {
        std::stringstream ss;
        ss << std::hex << std::setfill('0');
        for (const auto& byte : bytes) {
            ss << std::setw(2) << static_cast<unsigned int>(byte);
        }
        return ss.str();
    }
};
