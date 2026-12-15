/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
**
** Copyright	2012 Dominik Pretzsch
**				2017 NetKnights GmbH
**
** Author		Dominik Pretzsch
**				Nils Behlen
**
**    Licensed under the Apache License, Version 2.0 (the "License");
**    you may not use this file except in compliance with the License.
**    You may obtain a copy of the License at
**
**        http://www.apache.org/licenses/LICENSE-2.0
**
**    Unless required by applicable law or agreed to in writing, software
**    distributed under the License is distributed on an "AS IS" BASIS,
**    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
**    See the License for the specific language governing permissions and
**    limitations under the License.
**
** * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

#include "helpers.h"
#include "Secret.h"
#include <wincred.h>

HRESULT FieldDescriptorCoAllocCopy(const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR& source,
	CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** output)
{
	*output = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(CoTaskMemAlloc(sizeof(source)));
	if (!*output) return E_OUTOFMEMORY;
	**output = source;
	(*output)->pszLabel = nullptr;
	const HRESULT status = source.pszLabel ? SHStrDupW(source.pszLabel, &(*output)->pszLabel) : S_OK;
	if (FAILED(status))
	{
		CoTaskMemFree(*output);
		*output = nullptr;
	}
	return status;
}

HRESULT ProtectIfNecessaryAndCopyPassword(PCWSTR password, PWSTR* output)
{
	*output = nullptr;
	if (!password || !*password) return E_INVALIDARG;
	std::wstring copy(password);
	SecretGuard guard(copy);
	CRED_PROTECTION_TYPE protection{};
	if (!CredIsProtectedW(copy.data(), &protection)) return HRESULT_FROM_WIN32(GetLastError());
	if (protection != CredUnprotected) return SHStrDupW(copy.c_str(), output);
	const DWORD characters = static_cast<DWORD>(copy.size() + 1);
	DWORD needed = 0;
	if (CredProtectW(FALSE, copy.data(), characters, nullptr, &needed, nullptr)) return E_UNEXPECTED;
	const DWORD error = GetLastError();
	if (error != ERROR_INSUFFICIENT_BUFFER) return HRESULT_FROM_WIN32(error);
	const size_t bytes = static_cast<size_t>(needed) * sizeof(wchar_t);
	auto buffer = static_cast<PWSTR>(CoTaskMemAlloc(bytes));
	if (!buffer) return E_OUTOFMEMORY;
	if (!CredProtectW(FALSE, copy.data(), characters, buffer, &needed, nullptr))
	{
		const HRESULT status = HRESULT_FROM_WIN32(GetLastError());
		SecureZeroMemory(buffer, bytes);
		CoTaskMemFree(buffer);
		return status;
	}
	*output = buffer;
	return S_OK;
}

HRESULT PackCredUi(std::wstring username, std::wstring& password, DWORD flags,
	CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION& output)
{
	if ((flags & CREDUIWIN_GENERIC) || username.empty() || password.empty()) return E_INVALIDARG;
	const DWORD packing = flags & CREDUIWIN_PACK_32_WOW ? CRED_PACK_WOW_BUFFER : 0;
	DWORD bytes = 0;
	if (CredPackAuthenticationBufferW(packing, username.data(), password.data(), nullptr, &bytes)) return E_UNEXPECTED;
	const DWORD error = GetLastError();
	if (error != ERROR_INSUFFICIENT_BUFFER) return HRESULT_FROM_WIN32(error);
	const DWORD capacity = bytes;
	auto buffer = static_cast<BYTE*>(CoTaskMemAlloc(capacity));
	if (!buffer) return E_OUTOFMEMORY;
	if (!CredPackAuthenticationBufferW(packing, username.data(), password.data(), buffer, &bytes))
	{
		const HRESULT status = HRESULT_FROM_WIN32(GetLastError());
		SecureZeroMemory(buffer, capacity);
		CoTaskMemFree(buffer);
		return status;
	}
	output.rgbSerialization = buffer;
	output.cbSerialization = bytes;
	return S_OK;
}
