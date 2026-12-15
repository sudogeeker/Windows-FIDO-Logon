#pragma once

#include <Windows.h>
#include <credentialprovider.h>
#include <wincred.h>
#include <string>

namespace localfido
{
	enum class SignInMode { Unhandled, Native, Fido };

	inline constexpr DWORD kProtectedCredUiFlags = CREDUIWIN_ENUMERATE_ADMINS | CREDUIWIN_SECURE_PROMPT;

	struct SignInPolicy
	{
		bool protectRdp = true;
		bool protectCredUI = true;
		bool useFido = true;

		static SignInPolicy Read() noexcept;
		SignInMode Mode(CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, DWORD flags, bool remote,
			bool uacHost = false) const noexcept
		{
			if (scenario == CPUS_CREDUI)
			{
				if (!protectCredUI || (flags & CREDUIWIN_GENERIC) ||
					(!(flags & kProtectedCredUiFlags) && !uacHost))
					return SignInMode::Unhandled;
			}
			else if ((scenario != CPUS_LOGON && scenario != CPUS_UNLOCK_WORKSTATION) || (remote && !protectRdp))
				return SignInMode::Unhandled;
			return useFido ? SignInMode::Fido : SignInMode::Native;
		}
	};

	bool RemoteSession() noexcept;
	bool UacCredUiHost() noexcept;
	bool CurrentLocalSid(std::wstring& sid);
	bool PermittedCredUiUser(DWORD flags, const std::wstring& username, const std::wstring& sid);
	HRESULT NegotiatePackage(ULONG& package) noexcept;
	HRESULT PackInteractive(const std::wstring& computer, const std::wstring& username, PCWSTR password,
		bool unlock, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION& output);
	HRESULT PackChange(const std::wstring& computer, const std::wstring& username,
		const std::wstring& password, const std::wstring& replacement, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION& output);
	HRESULT ReadIdentity(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION& input, bool wow,
		std::wstring& identity);
	HRESULT RedirectRemoteIdentity(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION& input, const GUID& provider,
		CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION& output);
}
