#include "LocalAccount.h"
#include "LocalCredentialStore.h"

#include <sddl.h>

bool localfido::ValidateLocalPassword(const std::wstring& username, const std::wstring& sid,
	const std::wstring& password, DWORD* error)
{
	HANDLE token = nullptr;
	if (!LogonUserW(username.c_str(), L".", password.c_str(), LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, &token))
	{
		if (error) *error = GetLastError();
		return false;
	}
	alignas(TOKEN_USER) BYTE buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
	DWORD size = 0;
	PSID expected = nullptr;
	const bool matches = GetTokenInformation(token, TokenUser, buffer, sizeof(buffer), &size) &&
		ConvertStringSidToSidW(sid.c_str(), &expected) &&
		EqualSid(expected, reinterpret_cast<TOKEN_USER*>(buffer)->User.Sid);
	if (expected) LocalFree(expected);
	CloseHandle(token);
	if (error) *error = matches ? ERROR_SUCCESS : ERROR_LOGON_FAILURE;
	return matches;
}

bool localfido::LocalCredentialStore::SecureDirectory(const std::wstring& directory, DWORD* error)
{
	PSECURITY_DESCRIPTOR descriptor = nullptr;
	if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
		L"O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FR;;;BA)", SDDL_REVISION_1, &descriptor, nullptr))
	{
		if (error) *error = GetLastError();
		return false;
	}
	const BOOL secured = SetFileSecurityW(directory.c_str(), OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
		DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, descriptor);
	const DWORD securityError = secured ? ERROR_SUCCESS : GetLastError();
	LocalFree(descriptor);
	if (error) *error = securityError;
	return secured == TRUE;
}

HANDLE localfido::LocalCredentialStore::CreateVaultFile(const std::wstring& path, DWORD* error)
{
	PSECURITY_DESCRIPTOR descriptor = nullptr;
	if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
		L"O:SYG:SYD:P(A;;FA;;;SY)(A;;FR;;;BA)", SDDL_REVISION_1, &descriptor, nullptr))
	{
		if (error) *error = GetLastError();
		return INVALID_HANDLE_VALUE;
	}
	SECURITY_ATTRIBUTES attributes{ sizeof(attributes), descriptor, FALSE };
	HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, &attributes, CREATE_NEW,
		FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, nullptr);
	if (error) *error = file == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
	LocalFree(descriptor);
	return file;
}
