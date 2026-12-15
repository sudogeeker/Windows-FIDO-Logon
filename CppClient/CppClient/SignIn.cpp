#include "SignIn.h"
#include "LocalAccount.h"
#include "RegistryReader.h"

#include <Lm.h>
#include <ntsecapi.h>
#include <WtsApi32.h>
#include <cstring>
#include <cwchar>
#include <memory>
#include <string_view>

#pragma comment(lib, "Secur32.lib")
#pragma comment(lib, "Wtsapi32.lib")

namespace
{
	struct PackedField
	{
		UNICODE_STRING& destination;
		std::wstring_view text;
	};

	template<typename Request>
	HRESULT Pack(Request& request, std::initializer_list<PackedField> fields,
		CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION& output)
	{
		size_t bytes = sizeof(request);
		for (const auto& field : fields)
		{
			if (field.text.size() > USHRT_MAX / sizeof(wchar_t)) return E_INVALIDARG;
			bytes += field.text.size() * sizeof(wchar_t);
		}
		auto buffer = static_cast<BYTE*>(CoTaskMemAlloc(bytes));
		if (!buffer) return E_OUTOFMEMORY;
		size_t offset = sizeof(request);
		for (auto& field : fields)
		{
			auto& destination = field.destination;
			if (field.text.empty()) continue;
			destination.Length = destination.MaximumLength = static_cast<USHORT>(field.text.size() * sizeof(wchar_t));
			destination.Buffer = reinterpret_cast<PWSTR>(offset);
			std::memcpy(buffer + offset, field.text.data(), destination.Length);
			offset += destination.Length;
		}
		std::memcpy(buffer, &request, sizeof(request));
		output.rgbSerialization = buffer;
		output.cbSerialization = static_cast<ULONG>(bytes);
		return S_OK;
	}

	struct PackedString64
	{
		USHORT Length, MaximumLength;
		ULONG padding;
		ULONGLONG Buffer;
	};

	struct PackedString32
	{
		USHORT Length;
		USHORT MaximumLength;
		ULONG Buffer;
	};

	template<typename Field>
	struct PackedInteractive
	{
		KERB_LOGON_SUBMIT_TYPE MessageType;
		Field LogonDomainName, UserName, Password;
	};
	static_assert(sizeof(PackedInteractive<PackedString32>) == 28);
	static_assert(sizeof(PackedInteractive<PackedString64>) == sizeof(KERB_INTERACTIVE_LOGON));

	template<typename Logon>
	HRESULT DecodeIdentity(const BYTE* bytes, DWORD size, std::wstring& identity)
	{
		if (size < sizeof(Logon) || size > 256 * 1024) return E_INVALIDARG;
		Logon logon{};
		std::memcpy(&logon, bytes, sizeof(logon));
		if (logon.MessageType != KerbInteractiveLogon && logon.MessageType != KerbWorkstationUnlockLogon &&
			logon.MessageType != 0) return E_INVALIDARG;
		const size_t header = sizeof(Logon) + (logon.MessageType == KerbWorkstationUnlockLogon ? sizeof(LUID) : 0);
		size_t occupied = header;
		auto read = [&](const auto& field, std::wstring* text)
		{
			const size_t offset = field.Buffer;
			if ((field.Length | field.MaximumLength | offset) & 1) return false;
			if (field.Length > field.MaximumLength || offset > size || field.MaximumLength > size - offset) return false;
			if (offset < occupied && (offset || field.MaximumLength)) return false;
			if (field.MaximumLength) occupied = offset + field.MaximumLength;
			if (!text || !field.Length) return true;
			if (field.Length > 256 * sizeof(wchar_t)) return false;
			text->resize(field.Length / sizeof(wchar_t));
			std::memcpy(text->data(), bytes + offset, field.Length);
			return text->find(L'\0') == std::wstring::npos;
		};
		std::wstring domain, username;
		if (!read(logon.LogonDomainName, &domain) || !read(logon.UserName, &username) ||
			!read(logon.Password, nullptr) || username.empty() || domain.find(L'\\') != std::wstring::npos ||
			(!domain.empty() && username.find(L'\\') != std::wstring::npos)) return E_INVALIDARG;
		identity = domain.empty() ? username : domain + L"\\" + username;
		return S_OK;
	}

	bool IsLocalAdmin(const std::wstring& username)
	{
		BYTE adminSid[SECURITY_MAX_SID_SIZE]{};
		DWORD size = sizeof(adminSid);
		if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adminSid, &size)) return false;
		wchar_t name[256]{}, domain[256]{};
		DWORD names = ARRAYSIZE(name), domains = ARRAYSIZE(domain);
		SID_NAME_USE use{};
		if (!LookupAccountSidW(nullptr, adminSid, name, &names, domain, &domains, &use)) return false;
		LPBYTE buffer = nullptr;
		DWORD count = 0, total = 0;
		const auto status = NetUserGetLocalGroups(nullptr, username.c_str(), 0, LG_INCLUDE_INDIRECT, &buffer,
			MAX_PREFERRED_LENGTH, &count, &total);
		std::unique_ptr<BYTE, decltype(&NetApiBufferFree)> groups(buffer, NetApiBufferFree);
		if (status != NERR_Success) return false;
		for (DWORD index = 0; index < count; ++index)
			if (!_wcsicmp(reinterpret_cast<LOCALGROUP_USERS_INFO_0*>(buffer)[index].lgrui0_name, name)) return true;
		return false;
	}
}

localfido::SignInPolicy localfido::SignInPolicy::Read() noexcept
{
	SignInPolicy policy;
	policy.protectRdp = RegistryReader::PolicyEnabled(L"ProtectRdp", policy.protectRdp);
	policy.protectCredUI = RegistryReader::PolicyEnabled(L"ProtectCredUI", policy.protectCredUI);
	policy.useFido = !RegistryReader::EnforcementDisabled();
	return policy;
}

bool localfido::RemoteSession() noexcept
{
	if (GetSystemMetrics(SM_REMOTESESSION)) return true;
	LPWSTR value = nullptr;
	DWORD size = 0;
	if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSClientProtocolType,
		&value, &size)) return false;
	const bool remote = value && size >= sizeof(USHORT) && *reinterpret_cast<USHORT*>(value) != 0;
	WTSFreeMemory(value);
	return remote;
}

bool localfido::UacCredUiHost() noexcept
{
	if (const HDESK desktop = GetThreadDesktop(GetCurrentThreadId()))
	{
		wchar_t name[64]{};
		DWORD bytes = 0;
		if (GetUserObjectInformationW(desktop, UOI_NAME, name,
			static_cast<DWORD>(sizeof(name) - sizeof(wchar_t)), &bytes) &&
			!_wcsicmp(name, L"Winlogon"))
			return true;
	}
	wchar_t systemDirectory[MAX_PATH]{};
	const UINT systemLength = GetSystemDirectoryW(systemDirectory, ARRAYSIZE(systemDirectory));
	if (!systemLength || systemLength >= ARRAYSIZE(systemDirectory)) return false;
	wchar_t expected[MAX_PATH + 32]{};
	const int written = swprintf_s(expected, L"%ls%lsconsent.exe", systemDirectory,
		systemDirectory[systemLength - 1] == L'\\' ? L"" : L"\\");
	if (written <= 0) return false;
	wchar_t executable[1024]{};
	const DWORD length = GetModuleFileNameW(nullptr, executable, ARRAYSIZE(executable));
	return length > 0 && length < ARRAYSIZE(executable) && !_wcsicmp(executable, expected);
}

bool localfido::CurrentLocalSid(std::wstring& sid)
{
	std::wstring username, computer;
	if (!GetCurrentProcessUser(username, sid)) return false;
	if (!IsLocalSystemSid(sid)) return ResolveLocalSid(sid, username, computer);
	auto query = [](WTS_INFO_CLASS field)
	{
		PWSTR result = nullptr;
		DWORD bytes = 0;
		if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, field, &result, &bytes))
			return std::wstring{};
		std::unique_ptr<wchar_t, decltype(&WTSFreeMemory)> buffer(result, WTSFreeMemory);
		return result && bytes >= sizeof(wchar_t) ? std::wstring(result) : std::wstring{};
	};
	const auto account = query(WTSUserName);
	const auto domain = query(WTSDomainName);
	return !account.empty() && !domain.empty() && ResolveLocalAccount(domain + L"\\" + account, username, computer, sid);
}

bool localfido::PermittedCredUiUser(DWORD flags, const std::wstring& username, const std::wstring& sid)
{
	if ((flags & CREDUIWIN_ENUMERATE_ADMINS) && !IsLocalAdmin(username)) return false;
	if (!(flags & CREDUIWIN_ENUMERATE_CURRENT_USER)) return true;
	std::wstring currentSid;
	return CurrentLocalSid(currentSid) && currentSid == sid;
}

HRESULT localfido::NegotiatePackage(ULONG& package) noexcept
{
	HANDLE connection = nullptr;
	NTSTATUS status = LsaConnectUntrusted(&connection);
	if (status < 0) return HRESULT_FROM_NT(status);
	char name[] = "Negotiate";
	LSA_STRING negotiate{ sizeof(name) - 1, sizeof(name), name };
	status = LsaLookupAuthenticationPackage(connection, &negotiate, &package);
	LsaDeregisterLogonProcess(connection);
	return status < 0 ? HRESULT_FROM_NT(status) : S_OK;
}

HRESULT localfido::ReadIdentity(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION& input, bool wow,
	std::wstring& identity)
{
	identity.clear();
	if (!input.rgbSerialization) return E_INVALIDARG;
	return wow ? DecodeIdentity<PackedInteractive<PackedString32>>(input.rgbSerialization, input.cbSerialization, identity) :
		DecodeIdentity<PackedInteractive<PackedString64>>(input.rgbSerialization, input.cbSerialization, identity);
}

HRESULT localfido::PackInteractive(const std::wstring& computer, const std::wstring& username, PCWSTR password,
	bool unlock, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION& output)
{
	KERB_INTERACTIVE_UNLOCK_LOGON request;
	ZeroMemory(&request, sizeof(request));
	auto& logon = request.Logon;
	logon.MessageType = unlock ? KerbWorkstationUnlockLogon : KerbInteractiveLogon;
	return Pack(request, { {logon.LogonDomainName, computer}, {logon.UserName, username},
		{logon.Password, password} }, output);
}

HRESULT localfido::PackChange(const std::wstring& computer, const std::wstring& username,
	const std::wstring& password, const std::wstring& replacement, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION& output)
{
	KERB_CHANGEPASSWORD_REQUEST request;
	ZeroMemory(&request, sizeof(request));
	request.MessageType = KerbChangePasswordMessage;
	return Pack(request, { {request.DomainName, computer}, {request.AccountName, username},
		{request.OldPassword, password}, {request.NewPassword, replacement} }, output);
}

HRESULT localfido::RedirectRemoteIdentity(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION& input,
	const GUID& provider, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION& output)
{
	if (&input == &output) return E_INVALIDARG;
	output = {};
	ULONG negotiate = 0;
	const HRESULT status = NegotiatePackage(negotiate);
	if (FAILED(status)) return status;
	if (input.ulAuthenticationPackage != negotiate) return E_NOTIMPL;
	std::wstring identity, username, computer, sid;
	if (FAILED(ReadIdentity(input, false, identity)) || !ResolveLocalAccount(identity, username, computer, sid))
		return E_INVALIDARG;
	const HRESULT packed = PackInteractive(computer, username, L"", false, output);
	if (FAILED(packed)) return packed;
	output.ulAuthenticationPackage = negotiate;
	output.clsidCredentialProvider = provider;
	return S_OK;
}
