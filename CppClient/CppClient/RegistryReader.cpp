/*
 * Copyright 2019 NetKnights GmbH
 * Licensed under the Apache License, Version 2.0.
 */
#include "RegistryReader.h"

#include <Windows.h>
#include <Sddl.h>
#include <algorithm>
#include <cwchar>
#include <new>
#include <vector>

namespace
{
	struct ScopedHKEY
	{
		HKEY value = nullptr;
		~ScopedHKEY() { if (value) RegCloseKey(value); }
		HKEY* operator&() { return &value; }
		operator HKEY() const { return value; }
	};

	std::optional<bool> ReadSwitch(PCWSTR path, PCWSTR name, std::optional<bool> absent) noexcept
	{
		DWORD value = 0, size = sizeof(value), type = 0;
		const LONG status = RegGetValueW(HKEY_LOCAL_MACHINE, path, name,
			RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, &type, &value, &size);
		if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) return absent;
		if (status != ERROR_SUCCESS || type != REG_DWORD || size != sizeof(value) || value > 1) return std::nullopt;
		return value == 1;
	}
}

std::optional<bool> RegistryReader::FilterEnabled() noexcept
{
	return ReadSwitch(CONFIG_REGISTRY_PATH, L"enable_filter", std::nullopt);
}

bool RegistryReader::EnforcementDisabled() noexcept
{
	if (FilterEnabled() != false) return false;
	try
	{
		const auto sids = EnforcedSids();
		return sids && sids->empty();
	}
	catch (const std::bad_alloc&) { return false; }
}

bool RegistryReader::PolicyEnabled(const wchar_t* name, bool defaultEnabled) noexcept
{
	return ReadSwitch(POLICY_REGISTRY_PATH, name, defaultEnabled).value_or(true);
}

bool RegistryReader::UseHostUsbForRdp() noexcept
{
	return ReadSwitch(POLICY_REGISTRY_PATH, L"UseHostUsbForRdp", false) == true;
}

std::optional<std::vector<std::wstring>> RegistryReader::EnforcedSids()
{
	ScopedHKEY key;
	if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, CONFIG_REGISTRY_PATH, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS)
		return std::nullopt;

	DWORD type = 0;
	DWORD size = 0;
	LONG status = RegQueryValueExW(key, ENFORCED_SIDS_REGISTRY_VALUE, nullptr, &type, nullptr, &size);
	if (status != ERROR_SUCCESS || type != REG_MULTI_SZ || size < 2 * sizeof(wchar_t) ||
		size > 512 * 1024 || size % sizeof(wchar_t)) return std::nullopt;

	std::vector<wchar_t> buffer(size / sizeof(wchar_t));
	status = RegQueryValueExW(key, ENFORCED_SIDS_REGISTRY_VALUE, nullptr, &type,
		reinterpret_cast<BYTE*>(buffer.data()), &size);
	if (status != ERROR_SUCCESS || type != REG_MULTI_SZ || size != buffer.size() * sizeof(wchar_t) ||
		buffer.back() || buffer[buffer.size() - 2]) return std::nullopt;

	std::vector<std::wstring> result;
	if (buffer.size() == 2) return result;
	for (const wchar_t* cursor = buffer.data(); cursor < &buffer.back(); cursor += wcslen(cursor) + 1)
	{
		PSID parsed = nullptr;
		if (!*cursor || wcslen(cursor) > 184 || !ConvertStringSidToSidW(cursor, &parsed)) return std::nullopt;
		LocalFree(parsed);
		result.emplace_back(cursor);
	}
	return result;
}

bool RegistryReader::AllowsPasswordOnly(const std::wstring& sid)
{
	const auto sids = EnforcedSids();
	return sids && FilterEnabled() == !sids->empty() && std::none_of(sids->begin(), sids->end(),
		[&](const auto& value) { return !_wcsicmp(value.c_str(), sid.c_str()); });
}
