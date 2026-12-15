#pragma once

#include <Windows.h>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace localfido
{
	inline constexpr wchar_t kOurFilterClsid[] = L"{54B25B17-C7AE-4C2B-B3C4-E3B29A73D9B1}";
	inline constexpr wchar_t kFilterRegistry[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Provider Filters";

	inline bool IsKnownWindowsFilter(const std::wstring& clsid)
	{
		PCWSTR module = nullptr;
		if (!_wcsicmp(clsid.c_str(), L"{DDC0EED2-ADBE-40B6-A217-EDE16A79A0DE}"))
			module = L"credprovs.dll";
		else if (!_wcsicmp(clsid.c_str(), L"{ABAB58FA-6248-41B2-8A93-BC708BDA572D}"))
			module = L"RemoteDeviceLockCredProvider.dll";
		else return false;

		wchar_t systemDirectory[MAX_PATH]{};
		const UINT length = GetSystemDirectoryW(systemDirectory, ARRAYSIZE(systemDirectory));
		if (!length || length >= ARRAYSIZE(systemDirectory)) return false;
		const std::wstring expected = std::wstring(systemDirectory) + L"\\" + module;
		const std::wstring key = L"SOFTWARE\\Classes\\CLSID\\" + clsid + L"\\InprocServer32";
		wchar_t server[32768]{};
		DWORD bytes = sizeof(server);
		if (RegGetValueW(HKEY_LOCAL_MACHINE, key.c_str(), nullptr,
			RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND | RRF_SUBKEY_WOW6464KEY,
			nullptr, server, &bytes) != ERROR_SUCCESS || bytes != (wcslen(server) + 1) * sizeof(wchar_t)) return false;
		if (!_wcsicmp(server, module))
		{
			const DWORD attributes = GetFileAttributesW(expected.c_str());
			return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT));
		}
		const DWORD size = ExpandEnvironmentStringsW(server, nullptr, 0);
		if (!size) return false;
		std::vector<wchar_t> expanded(size);
		if (ExpandEnvironmentStringsW(server, expanded.data(), size) != size) return false;
		std::wstring path(expanded.data());
		if (path.size() >= 2 && path.front() == L'"' && path.back() == L'"')
			path = path.substr(1, path.size() - 2);
		return !_wcsicmp(path.c_str(), expected.c_str());
	}

	struct FilterConflict
	{
		std::wstring clsid;
		std::wstring name;
	};

	inline std::optional<FilterConflict> FindConflictingFilter()
	{
		HKEY raw = nullptr;
		const LONG opened = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kFilterRegistry, 0,
			KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY, &raw);
		if (opened == ERROR_FILE_NOT_FOUND) return std::nullopt;
		if (opened != ERROR_SUCCESS) throw std::runtime_error("Unable to inspect installed Credential Provider Filters.");
		std::unique_ptr<std::remove_pointer_t<HKEY>, decltype(&RegCloseKey)> key(raw, RegCloseKey);
		for (DWORD index = 0;; ++index)
		{
			wchar_t name[256]{};
			DWORD length = ARRAYSIZE(name);
			const LONG status = RegEnumKeyExW(raw, index, name, &length, nullptr, nullptr, nullptr, nullptr);
			if (status == ERROR_NO_MORE_ITEMS) return std::nullopt;
			if (status != ERROR_SUCCESS) throw std::runtime_error("Unable to enumerate Credential Provider Filters.");
			if (!_wcsicmp(name, kOurFilterClsid) || IsKnownWindowsFilter(name)) continue;
			wchar_t display[256]{};
			DWORD bytes = sizeof(display);
			const LONG read = RegGetValueW(raw, name, nullptr, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
				nullptr, display, &bytes);
			return FilterConflict{ name, read == ERROR_SUCCESS && *display ? display : L"Unknown provider filter" };
		}
	}
}
