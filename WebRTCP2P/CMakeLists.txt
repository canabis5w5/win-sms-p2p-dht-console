cmake_minimum_required(VERSION 3.15)
project(WebRTCP2P LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(WIN32)
    add_compile_definitions(WIN32_LEAN_AND_MEAN)
endif()

# 1. Вместо add_subdirectory, который ломает генерацию, 
# просто добавим исходники DHTLib напрямую в проект
file(GLOB DHT_SOURCES 
    "${CMAKE_CURRENT_SOURCE_DIR}/../DHTLib/DHTLib/*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/../DHTLib/DHTLib/*.hpp"
)

# 2. Создаем исполняемый файл и сразу скармливаем ему ваш код и код библиотеки
add_executable(WebRTCP2P WebRTCP2P.cpp ${DHT_SOURCES})

# Настройка сокетов для Windows
if(WIN32)
    set(SOCKET_LIBS ws2_32 wsock32)
endif()

# 3. Пути к заголовочным файлам (включая путь к папке rtc и вашей DHTLib)
target_include_directories(WebRTCP2P PRIVATE 
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/../DHTLib/DHTLib"
)

# 4. ЛИНКОВКА: Указываем точные пути ко всем .lib файлам в проекте
target_link_libraries(WebRTCP2P PRIVATE 
    "${CMAKE_CURRENT_SOURCE_DIR}/datachannel.lib" 
    "${CMAKE_CURRENT_SOURCE_DIR}/libcrypto.lib"
    "${CMAKE_CURRENT_SOURCE_DIR}/libssl.lib"
    ${SOCKET_LIBS}
)

# Автоматически копируем все необходимые DLL в папку с .exe файлом после сборки
add_custom_command(TARGET WebRTCP2P POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "${CMAKE_CURRENT_SOURCE_DIR}/datachannel.dll"
    "${CMAKE_CURRENT_SOURCE_DIR}/libcrypto-3-x64.dll"
    "${CMAKE_CURRENT_SOURCE_DIR}/libssl-3-x64.dll"
    "$<TARGET_FILE_DIR:WebRTCP2P>"
)
