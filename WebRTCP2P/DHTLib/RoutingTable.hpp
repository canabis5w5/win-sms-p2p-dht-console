#pragma once
#include "Id.hpp"
#include <string>
#include <list>
#include <shared_mutex>
#include <chrono>
#include <algorithm>

// Структура, описывающая контакт удаленного узла в сети
struct NodeInfo {
    NodeId id;
    std::string ipAddress;
    uint16_t port;
    std::chrono::steady_clock::time_point lastSeen;

    // Оператор равенства для поиска узла в списке по его ID
    bool operator==(const NodeInfo& other) const {
        return id == other.id;
    }
};

// Класс k-ведра (K-Bucket)
class KBucket {
private:
    static constexpr size_t K = 20; // Классическая емкость ведра в Kademlia
    std::list<NodeInfo> nodes;
    mutable std::shared_mutex bucketMutex; // Потокобезопасность на уровне отдельного ведра

public:
    KBucket() = default;

    // Метод обновления или добавления узла в ведро
    // Возвращает true, если узел успешно добавлен или обновлен.
    // Возвращает false, если ведро переполнено (требуется пинг самого старого узла).
    bool Update(const NodeInfo& node, NodeInfo& outOldestNodeToPing) {
        std::unique_lock lock(bucketMutex);

        // Ищем, есть ли уже такой узел в ведре
        auto it = std::find_if(nodes.begin(), nodes.end(), [&node](const NodeInfo& n) {
            return n.id == node.id;
            });

        if (it != nodes.end()) {
            // Узел уже существует: обновляем его данные и перемещаем в конец списка (как самый свежий)
            it->ipAddress = node.ipAddress;
            it->port = node.port;
            it->lastSeen = std::chrono::steady_clock::now();

            // Перемещаем элемент в конец (splice переносит узел без выделения памяти)
            nodes.splice(nodes.end(), nodes, it);
            return true;
        }

        // Если узла нет и в ведре есть свободное место
        if (nodes.size() < K) {
            NodeInfo newNode = node;
            newNode.lastSeen = std::chrono::steady_clock::now();
            nodes.push_back(newNode);
            return true;
        }

        // Если ведро переполнено (size == K):
        // Возвращаем самый старый узел (он в начале списка nodes.front()), чтобы транспортный уровень его пинганул.
        outOldestNodeToPing = nodes.front();
        return false;
    }

    // Удаление узла (если он не ответил на ПИНГ)
    void Remove(const NodeId& id) {
        std::unique_lock lock(bucketMutex);
        nodes.remove_if([&id](const NodeInfo& n) { return n.id == id; });
    }

    // Получить копию всех узлов в ведре для безопасной итерации
    std::vector<NodeInfo> GetNodes() const {
        std::shared_lock lock(bucketMutex);
        return std::vector<NodeInfo>(nodes.begin(), nodes.end());
    }

    size_t Size() const {
        std::shared_lock lock(bucketMutex);
        return nodes.size();
    }
};
// Класс таблицы маршрутизации, объединяющий 160 ведер
class RoutingTable {
private:
    NodeId myId;                                 // Собственный ID узла
    std::array<KBucket, 160> buckets;            // 160 ведер для каждого бита расстояния

public:
    // Конструктор инициализируется собственным ID узла
    explicit RoutingTable(const NodeId& selfId) : myId(selfId) {}

    // Добавление или обновление контакта в таблице
    // Возвращает true, если узел добавлен.
    // Возвращает false, если ведро полно (в outOldest возвращается кандидат на пинг).
    bool AddNode(const NodeInfo& node, NodeInfo& outOldest) {
        // Мы не добавляем в таблицу самих себя
        if (node.id == myId) return true;

        // Определяем, в какое ведро должен попасть узел
        int bucketIndex = myId.GetBucketIndex(node.id);
        if (bucketIndex >= 0 && bucketIndex < 160) {
            return buckets[bucketIndex].Update(node, outOldest);
        }
        return true;
    }

    // Удаление узла из таблицы (например, если он не ответил на ПИНГ)
    void RemoveNode(const NodeId& id) {
        int bucketIndex = myId.GetBucketIndex(id);
        if (bucketIndex >= 0 && bucketIndex < 160) {
            buckets[bucketIndex].Remove(id);
        }
    }

    // Алгоритм поиска K ближайших узлов к целевому ID (Критически важно для FIND_NODE)
    std::vector<NodeInfo> FindClosestNodes(const NodeId& targetId, size_t count = 20) const {
        std::vector<NodeInfo> closest;

        // 1. Собираем вообще все узлы, которые нам известны на данный момент
        // (Для оптимизации в огромных сетях обычно берут целевое ведро и соседние, 
        // но для надежности и простоты старта соберем доступные контакты)
        for (const auto& bucket : buckets) {
            auto bucketNodes = bucket.GetNodes();
            closest.insert(closest.end(), bucketNodes.begin(), bucketNodes.end());
        }

        // 2. Сортируем узлы по метрике XOR относительно targetId.
        // Используем лямбда-выражение и наш перегруженный оператор XOR и сравнения.
        std::sort(closest.begin(), closest.end(), [&targetId](const NodeInfo& a, const NodeInfo& b) {
            NodeId distA = a.id ^ targetId;
            NodeId distB = b.id ^ targetId;
            return distA < distB; // Меньше — значит математически ближе к цели
            });

        // 3. Обрезаем результат до запрошенного количества (count = k = 20)
        if (closest.size() > count) {
            closest.resize(count);
        }

        return closest;
    }

    // Геттер собственного ID
    NodeId GetMyId() const { return myId; }
};
