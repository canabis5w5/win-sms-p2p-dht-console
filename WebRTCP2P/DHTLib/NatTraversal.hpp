#pragma once
#include <iostream>
#include <string>

#ifdef _WIN32
// Включаем Windows-зависимости ТОЛЬКО при сборке под ПК
#include <windows.h>
#include <natupnp.h>
#include <comutil.h>
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#endif

class NatTraversal {
private:
#ifdef _WIN32
    IUPnPNAT* pUPnPNAT = nullptr;
    IStaticPortMappingCollection* pPortMappings = nullptr;
    bool comInitialized = false;
#endif

public:
    NatTraversal() {
#ifdef _WIN32
        // 1. Инициализируем многопоточную подсистему COM Windows
        HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (SUCCEEDED(hr)) {
            comInitialized = true;
        }
#endif
    }

    bool ForwardPort(uint16_t port, const std::string& description) {
#ifdef _WIN32
        if (!comInitialized) {
            std::cout << "[UPnP Debug] COM not initialized!" << std::endl;
            return false;
        }

        HRESULT hr = CoCreateInstance(
            CLSID_UPnPNAT, NULL, CLSCTX_INPROC_SERVER,
            IID_IUPnPNAT, reinterpret_cast<void**>(&pUPnPNAT)
        );

        if (FAILED(hr) || !pUPnPNAT) {
            std::cout << "[UPnP Debug] CoCreateInstance failed with code: " << std::hex << hr << std::endl;
            return false;
        }

        hr = pUPnPNAT->get_StaticPortMappingCollection(&pPortMappings);
        if (FAILED(hr) || !pPortMappings) {
            std::cout << "[UPnP Debug] get_StaticPortMappingCollection failed (Router UPnP disabled) Code: " << std::hex << hr << std::endl;
            if (pUPnPNAT) pUPnPNAT->Release();
            pUPnPNAT = nullptr;
            return false;
        }

        BSTR bstrProtocol = SysAllocString(L"UDP");
        std::wstring wdesc(description.begin(), description.end());
        BSTR bstrDescription = SysAllocString(wdesc.c_str());
        BSTR bstrLocalClient = SysAllocString(L"192.168.0.183"); // Ваш IP устройства

        IStaticPortMapping* pNewMapping = nullptr;

        hr = pPortMappings->Add(
            port, bstrProtocol, port, bstrLocalClient,
            VARIANT_TRUE, bstrDescription, &pNewMapping
        );

        SysFreeString(bstrProtocol);
        SysFreeString(bstrDescription);
        SysFreeString(bstrLocalClient);

        if (SUCCEEDED(hr)) {
            std::cout << "[UPnP Debug] Port " << port << " successfully opened on Router!" << std::endl;
            if (pNewMapping) pNewMapping->Release();
            return true;
        }

        std::cout << "[UPnP Debug] Router rejected port " << port << ". Code: " << std::hex << hr << std::endl;
        return hr == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS);
#else
        // На Android (Linux) UPnP-проброс портов на роутере невозможен и не нужен
        return true;
#endif
    }

    // Метод для удаления правила проброса при закрытии узла
    void RemovePort(uint16_t port) {
#ifdef _WIN32
        if (pPortMappings) {
            BSTR bstrProtocol = SysAllocString(L"UDP");
            pPortMappings->Remove(port, bstrProtocol);
            SysFreeString(bstrProtocol);
        }
#endif
    }

    ~NatTraversal() {
#ifdef _WIN32
        // Корректно освобождаем все COM-интерфейсы в Windows
        if (pPortMappings) {
            pPortMappings->Release();
            pPortMappings = nullptr;
        }
        if (pUPnPNAT) {
            pUPnPNAT->Release();
            pUPnPNAT = nullptr;
        }
        if (comInitialized) {
            CoUninitialize();
        }
#endif
    }
};
