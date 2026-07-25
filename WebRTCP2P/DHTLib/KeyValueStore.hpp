#pragma once
#include "Id.hpp"
#include <string>
#include <unordered_map>
#include <shared_mutex>
#include <vector>

// Хэш-функция для использования NodeId в качестве ключа в std::unordered_map
struct NodeIdHash {
    size_t operator()(const NodeId& id) const {
        size_t hash = 0;
        // Задействуем все 20 байт идентификатора
        for (const auto& byte : id.bytes) {
            // Классический алгоритм комбинирования хэшей (Boost hash_combine)
            hash ^= static_cast<size_t>(byte) + 0x9e3779b9 + (hash << 6) + (hash >> 2);
        }
        return hash;
    }
};

class KeyValueStore {
private:
    // Хранилище: Ключ (NodeId) -> Значение (строка / бинарные данные)
    std::unordered_map<NodeId, std::string, NodeIdHash> store;
    mutable std::shared_mutex storeMutex;

public:
    KeyValueStore() = default;

    // Сохранить значение по ключу
    void Put(const NodeId& key, const std::string& value) {
        std::unique_lock lock(storeMutex);
        store[key] = value;
    }

    // Получить значение по ключу (возвращает true, если найдено)
    bool Get(const NodeId& key, std::string& outValue) const {
        std::shared_lock lock(storeMutex);
        auto it = store.find(key);
        if (it != store.end()) {
            outValue = it->second;
            return true;
        }
        return false;
    }
};
