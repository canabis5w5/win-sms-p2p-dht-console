// DHTLib.cpp : Определяет функции для статической библиотеки.
//

#include "pch.h"
#include "framework.h"
#pragma once

// Включаем заголовочные файлы Windows для работы с сетью
#include <winsock2.h>
#include <ws2tcpip.h>

// Магия MSVC: автоматически указывает линковщику конечного 
// приложения подключить системную библиотеку сокетов
#pragma comment(lib, "Ws2_32.lib")
#pragma comment(lib, "Bcrypt.lib") // пригодится позже для генерации ID через Crypto API


// TODO: Это пример библиотечной функции.
void fnDHTLib()
{
}
