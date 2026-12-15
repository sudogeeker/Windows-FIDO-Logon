#pragma once

#include "FIDOSignRequest.h"
#include "FIDOSignResponse.h"

#include <Windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace localfido
{
	inline constexpr int kSchemaVersion = 1;
	inline constexpr int kEs256Algorithm = -7;
	inline constexpr DWORD kBrokerProtocolVersion = 1;
	inline constexpr size_t kMaximumCredentialsPerAccount = 64;
	inline constexpr size_t kMaximumCredentialIdBytes = 1024;
	inline constexpr size_t kMaximumLabelBytes = 128;
	inline constexpr size_t kMaximumTimestampBytes = 64;
	inline constexpr DWORD kMaxBrokerMessageBytes = 160 * 1024;
	inline constexpr size_t kMaximumStatusEntryBytes = (kMaximumCredentialIdBytes * 4 + 2) / 3 +
		2 * kMaximumLabelBytes + 6 * kMaximumTimestampBytes + 256;
	static_assert(kMaxBrokerMessageBytes >= 4096 + kMaximumCredentialsPerAccount * kMaximumStatusEntryBytes);
	inline constexpr DWORD kMaximumVaultBytes = 4 * 1024 * 1024;
	inline constexpr ULONGLONG kSessionLifetimeMs = 120000;
	inline constexpr ULONGLONG kCompletionReserveMs = 5000;
	inline constexpr wchar_t kBrokerPipeName[] = L"\\\\.\\pipe\\WindowsFidoLogon.Broker.v1";
	inline constexpr wchar_t kServiceName[] = L"WindowsFidoLogonBroker";
	inline constexpr wchar_t kProductDirectory[] = L"Windows FIDO Logon";

	inline ULONGLONG DeviceDeadline(ULONGLONG expiresAtMs, ULONGLONG now)
	{
		if (expiresAtMs <= now || expiresAtMs - now <= kCompletionReserveMs ||
			expiresAtMs - now > kSessionLifetimeMs) return 0;
		return expiresAtMs - kCompletionReserveMs;
	}

	inline int RemainingTime(ULONGLONG deadlineMs, ULONGLONG now, int maximumMs)
	{
		if (!deadlineMs) return maximumMs;
		if (now >= deadlineMs) return 0;
		return deadlineMs - now < static_cast<ULONGLONG>(maximumMs) ? static_cast<int>(deadlineMs - now) : maximumMs;
	}

	struct CredentialRecord
	{
		std::string credentialId;
		std::string cosePublicKey;
		int algorithm = kEs256Algorithm;
		std::string aaguid;
		std::string label;
		std::string createdAt;
		uint32_t signCount = 0;
	};

	struct AccountRecord
	{
		std::wstring sid;
		std::wstring username;
		bool enforced = false;
		std::vector<CredentialRecord> credentials;
	};

	struct Vault
	{
		int schemaVersion = kSchemaVersion;
		uint64_t revision = 0;
		std::string machineId;
		std::string rpId;
		std::vector<AccountRecord> accounts;

		AccountRecord* FindAccount(const std::wstring& sid);
	};

	struct AuthenticationChallenge
	{
		bool enforced = false;
		std::string sessionId;
		std::string rpId;
		std::string origin;
		FIDOSignRequest request;
	};

	struct RegistrationChallenge
	{
		std::string sessionId;
		ULONGLONG deadlineMs = 0;
		std::string rpId;
		std::string origin;
		std::string challenge;
		std::string userId;
		std::vector<std::string> excludeCredentials;
	};

	struct RegistrationResult
	{
		std::string credentialId;
		std::string cosePublicKey;
		std::string aaguid;
		std::string clientDataJson;
		std::string authenticatorData;
		std::string attestationStatement;
		std::string attestationFormat;
		int algorithm = kEs256Algorithm;
		uint32_t signCount = 0;
	};
}
