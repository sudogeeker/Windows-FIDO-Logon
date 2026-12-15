#pragma once

#include <Windows.h>
#include <memory>
#include <stdexcept>
#include <string>
#include <system_error>
#include <type_traits>
#include <vector>

class IsolatedRegistry
{
	using Key = std::unique_ptr<std::remove_pointer_t<HKEY>, decltype(&RegCloseKey)>;
	const std::wstring _path = L"Software\\WflRegistryTest-" + std::to_wstring(GetCurrentProcessId()) +
		L"-" + std::to_wstring(GetTickCount64());
	HKEY _root = nullptr;
	bool _redirected = false;

	static void Check(LSTATUS status, const char* operation)
	{
		if (status != ERROR_SUCCESS)
			throw std::system_error(static_cast<int>(status), std::system_category(),
				std::string(operation) + " (Win32 " + std::to_string(status) + ")");
	}

public:
	IsolatedRegistry()
	{
		DWORD disposition = 0;
		Check(RegCreateKeyExW(HKEY_CURRENT_USER, _path.c_str(), 0, nullptr, REG_OPTION_VOLATILE, KEY_READ | KEY_WRITE,
			nullptr, &_root, &disposition), "Create test registry");
		if (disposition != REG_CREATED_NEW_KEY)
		{
			RegCloseKey(_root);
			throw std::runtime_error("Test registry already exists");
		}
	}

	IsolatedRegistry(const IsolatedRegistry&) = delete;
	IsolatedRegistry& operator=(const IsolatedRegistry&) = delete;

	~IsolatedRegistry()
	{
		if (_redirected) RegOverridePredefKey(HKEY_LOCAL_MACHINE, nullptr);
		RegCloseKey(_root);
		RegDeleteTreeW(HKEY_CURRENT_USER, _path.c_str());
	}

	Key CreateKey(PCWSTR path) const
	{
		HKEY key = nullptr;
		Check(RegCreateKeyExW(_root, path, 0, nullptr, REG_OPTION_VOLATILE, KEY_SET_VALUE, nullptr, &key, nullptr),
			"Create test subkey");
		return Key(key, RegCloseKey);
	}

	void Set(PCWSTR path, PCWSTR name, DWORD type, const void* data, DWORD bytes) const
	{
		const auto key = CreateKey(path);
		Check(RegSetValueExW(key.get(), name, 0, type, static_cast<const BYTE*>(data), bytes), "Write test value");
	}

	void CopyMachineValue(PCWSTR path, PCWSTR name) const
	{
		constexpr DWORD flags = RRF_RT_ANY | RRF_NOEXPAND;
		DWORD bytes = 0, type = 0;
		const auto status = RegGetValueW(HKEY_LOCAL_MACHINE, path, name, flags, &type, nullptr, &bytes);
		if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) return;
		Check(status, "Read platform value size");
		std::vector<BYTE> data(bytes);
		Check(RegGetValueW(HKEY_LOCAL_MACHINE, path, name, flags, &type, data.data(), &bytes), "Read platform value");
		Set(path, name, type, data.data(), bytes);
	}

	void Redirect()
	{
		wchar_t computer[MAX_COMPUTERNAME_LENGTH + 1]{};
		DWORD length = ARRAYSIZE(computer);
		if (!GetComputerNameW(computer, &length)) Check(static_cast<LSTATUS>(GetLastError()), "Read computer name");
		Set(L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName", L"ComputerName", REG_SZ,
			computer, static_cast<DWORD>((length + 1) * sizeof(wchar_t)));
		Check(RegOverridePredefKey(HKEY_LOCAL_MACHINE, _root), "Redirect test HKLM");
		_redirected = true;
	}
};
