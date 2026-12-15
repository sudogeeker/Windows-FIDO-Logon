#include "BrokerClient.h"
#include "BrokerPipeIo.h"

#include "Convert.h"

#include <Windows.h>
#include <winsvc.h>
#include <nlohmann/json.hpp>
#include <stdexcept>
#include <utility>
#include <vector>

using json = nlohmann::json;

namespace
{
	void ClearJsonSecret(json& value, const char* name) noexcept
	{
		if (!value.contains(name) || !value[name].is_string()) return;
		auto& secret = value[name].get_ref<std::string&>();
		if (!secret.empty()) SecureZeroMemory(secret.data(), secret.size());
		secret.clear();
	}

	bool IsRunningSystemBroker(DWORD processId)
	{
		SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
		if (!manager) return false;
		SC_HANDLE service = OpenServiceW(manager, localfido::kServiceName, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
		CloseServiceHandle(manager);
		if (!service) return false;
		SERVICE_STATUS_PROCESS status{};
		DWORD needed = 0;
		alignas(QUERY_SERVICE_CONFIGW) BYTE buffer[8192]{};
		auto config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer);
		const bool trusted = QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
			reinterpret_cast<BYTE*>(&status), sizeof(status), &needed) &&
			status.dwCurrentState == SERVICE_RUNNING && status.dwProcessId == processId &&
			status.dwServiceType == SERVICE_WIN32_OWN_PROCESS &&
			QueryServiceConfigW(service, config, sizeof(buffer), &needed) && config->lpServiceStartName &&
			_wcsicmp(config->lpServiceStartName, L"LocalSystem") == 0;
		CloseServiceHandle(service);
		return trusted;
	}

	bool IsTrustedPipeServer(HANDLE pipe)
	{
		using GetServerProcessId = BOOL(WINAPI*)(HANDLE, PULONG);
		const auto function = reinterpret_cast<GetServerProcessId>(
			GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetNamedPipeServerProcessId"));
		ULONG processId = 0;
		if (!function || !function(pipe, &processId) || !processId || !IsRunningSystemBroker(processId)) return false;
		HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
		if (!process) return GetLastError() == ERROR_ACCESS_DENIED;
		HANDLE token = nullptr;
		const BOOL opened = OpenProcessToken(process, TOKEN_QUERY, &token);
		const DWORD tokenError = opened ? ERROR_SUCCESS : GetLastError();
		CloseHandle(process);
		if (!opened) return tokenError == ERROR_ACCESS_DENIED;
		DWORD size = 0;
		GetTokenInformation(token, TokenUser, nullptr, 0, &size);
		std::vector<BYTE> buffer(size);
		const BOOL queried = size != 0 && GetTokenInformation(token, TokenUser, buffer.data(), size, &size);
		const bool trusted = queried && IsWellKnownSid(
			reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid, WinLocalSystemSid);
		CloseHandle(token);
		return trusted;
	}

	json AssertionToJson(const FIDOSignResponse& response)
	{
		json assertions = json::array();
		for (const auto& item : response.assertions)
		{
			assertions.push_back({
				{"credentialId", item.credentialid},
				{"authenticatorData", item.authenticatordata},
				{"signature", item.signaturedata},
				{"userHandle", item.userHandle}
			});
		}
		return { {"clientData", response.clientdata}, {"assertions", assertions} };
	}

	localfido::CredentialRecord CredentialFromJson(const json& item)
	{
		localfido::CredentialRecord record;
		record.credentialId = item.at("credentialId").get<std::string>();
		record.cosePublicKey = item.value("cosePublicKey", "");
		record.algorithm = item.value("algorithm", localfido::kEs256Algorithm);
		record.aaguid = item.value("aaguid", "");
		record.label = item.value("label", "Security key");
		record.createdAt = item.value("createdAt", "");
		record.signCount = item.value("signCount", 0u);
		return record;
	}

	ULONGLONG ReadDeadline(const json& value, ULONGLONG started)
	{
		if (value.contains("expiresAtMs") && !value.at("expiresAtMs").is_number_unsigned())
			throw std::runtime_error("invalid Broker deadline");
		const auto expiresAt = value.value("expiresAtMs", started + localfido::kSessionLifetimeMs);
		const auto deadline = localfido::DeviceDeadline(expiresAt, GetTickCount64());
		if (!deadline) throw std::runtime_error("expired Broker challenge");
		return deadline;
	}

	bool ParseAuthenticationChallenge(const json& value, localfido::AuthenticationChallenge& result, ULONGLONG started)
	{
		result = {};
		result.enforced = value.at("enforced").get<bool>();
		if (!result.enforced) return true;
		result.sessionId = value.at("sessionId").get<std::string>();
		result.rpId = value.at("rpId").get<std::string>();
		result.origin = value.at("origin").get<std::string>();
		result.request.rpId = result.rpId;
		result.request.challenge = value.at("challenge").get<std::string>();
		result.request.userVerification = "required";
		result.request.type = "webauthn";
		result.request.deadlineMs = ReadDeadline(value, started);
		const auto& ids = value.at("credentialIds");
		if (!ids.is_array() || ids.empty() || ids.size() > localfido::kMaximumCredentialsPerAccount)
			throw std::runtime_error("invalid list of credentials");
		for (const auto& id : ids)
		{
			AllowCredential credential;
			credential.id = id.get<std::string>();
			credential.transports = { "usb" };
			result.request.allowCredentials.push_back(std::move(credential));
		}
		return true;
	}

	bool ParseRegistrationChallenge(const json& value, localfido::RegistrationChallenge& result, ULONGLONG started)
	{
		result = {};
		result.deadlineMs = ReadDeadline(value, started);
		result.sessionId = value.at("sessionId").get<std::string>();
		result.rpId = value.at("rpId").get<std::string>();
		result.origin = value.at("origin").get<std::string>();
		result.challenge = value.at("challenge").get<std::string>();
		result.userId = value.at("userId").get<std::string>();
		result.excludeCredentials = value.value("excludeCredentials", std::vector<std::string>{});
		return true;
	}
}

bool localfido::BrokerClient::Call(const json& request, json& response, std::wstring& error)
{
	error.clear();
	if (!WaitNamedPipeW(kBrokerPipeName, 3000))
	{
		error = L"Windows FIDO Logon Broker is unavailable.";
		return false;
	}
	HANDLE pipe = CreateFileW(kBrokerPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
		FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
	if (pipe == INVALID_HANDLE_VALUE)
	{
		error = L"Unable to connect to Windows FIDO Logon Broker.";
		return false;
	}
	if (!IsTrustedPipeServer(pipe))
	{
		CloseHandle(pipe);
		error = L"The local Broker pipe is not owned by LocalSystem.";
		return false;
	}
	DWORD mode = PIPE_READMODE_MESSAGE;
	if (!SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr))
	{
		CloseHandle(pipe);
		error = L"Unable to configure the local Broker pipe.";
		return false;
	}
	json envelope = request;
	envelope["version"] = kBrokerProtocolVersion;
	std::string serialized;
	try
	{
		serialized = envelope.dump();
	}
	catch (...)
	{
		ClearJsonSecret(envelope, "password");
		CloseHandle(pipe);
		error = L"Unable to serialize Broker request.";
		return false;
	}
	ClearJsonSecret(envelope, "password");
	if (serialized.size() > kMaxBrokerMessageBytes)
	{
		SecureZeroMemory(serialized.data(), serialized.size());
		CloseHandle(pipe);
		error = L"Broker request is too large.";
		return false;
	}
	DWORD written = 0;
	if (!TransferBrokerMessage(pipe, serialized.data(), static_cast<DWORD>(serialized.size()), written, true) || written != serialized.size())
	{
		SecureZeroMemory(serialized.data(), serialized.size());
		CloseHandle(pipe);
		error = L"Unable to write Broker request.";
		return false;
	}
	SecureZeroMemory(serialized.data(), serialized.size());
	std::vector<char> buffer(kMaxBrokerMessageBytes);
	DWORD read = 0;
	if (!TransferBrokerMessage(pipe, buffer.data(), static_cast<DWORD>(buffer.size()), read, false))
	{
		const bool timedOut = GetLastError() == ERROR_SEM_TIMEOUT;
		CloseHandle(pipe);
		error = timedOut ? L"The Broker did not respond within 15 seconds. Refresh account status before retrying." : L"Unable to read Broker response.";
		return false;
	}
	char acknowledgement = 1;
	DWORD acknowledgementSize = 0;
	(void)TransferBrokerMessage(pipe, &acknowledgement, 1, acknowledgementSize, true, 1000);
	CloseHandle(pipe);
	try
	{
		response = json::parse(buffer.begin(), buffer.begin() + read);
		if (!response.value("ok", false))
		{
			error = Convert::ToWString(response.value("error", "Broker rejected the request."));
			return false;
		}
		return true;
	}
	catch (...)
	{
		error = L"Broker returned invalid data.";
		return false;
	}
}

bool localfido::BrokerClient::GetStatus(const std::wstring& sid, AccountStatus& status, std::wstring& error)
{
	status = {};
	json response;
	if (!Call({ {"op", "status"}, {"sid", Convert::ToString(sid)} }, response, error)) return false;
	try
	{
		AccountStatus parsed;
		parsed.found = response.at("found").get<bool>();
		parsed.enforced = response.at("enforced").get<bool>();
		if (parsed.found)
		{
			parsed.username = Convert::ToWString(response.at("username").get<std::string>());
			const auto& credentials = response.at("credentials");
			if (!credentials.is_array() || credentials.size() > kMaximumCredentialsPerAccount)
				throw std::runtime_error("invalid credential list");
			for (const auto& item : credentials) parsed.credentials.push_back(CredentialFromJson(item));
		}
		if (parsed.enforced && parsed.credentials.empty()) throw std::runtime_error("invalid policy");
		status = std::move(parsed);
		return true;
	}
	catch (const std::exception&)
	{
		error = L"The Broker returned an invalid account status.";
		return false;
	}
}

bool localfido::BrokerClient::BeginAuthentication(const std::wstring& sid, AuthenticationChallenge& challenge, std::wstring& error)
{
	json response;
	const auto started = GetTickCount64();
	if (!Call({ {"op", "begin_auth"}, {"sid", Convert::ToString(sid)} }, response, error)) return false;
	try { return ParseAuthenticationChallenge(response, challenge, started); }
	catch (...) { error = L"Broker returned an invalid authentication challenge."; return false; }
}

bool localfido::BrokerClient::BeginTest(const std::wstring& sid, AuthenticationChallenge& challenge, std::wstring& error,
	const std::string& credentialId)
{
	json response;
	const auto started = GetTickCount64();
	if (!Call({ {"op", "begin_test"}, {"sid", Convert::ToString(sid)}, {"credentialId", credentialId} }, response, error)) return false;
	try
	{
		if (!ParseAuthenticationChallenge(response, challenge, started) || !challenge.enforced ||
			(!credentialId.empty() && (challenge.request.allowCredentials.size() != 1 ||
			challenge.request.allowCredentials.front().id != credentialId)))
			throw std::runtime_error("invalid selected credential");
		return true;
	}
	catch (...) { error = L"Broker returned an invalid test challenge."; return false; }
}

bool localfido::BrokerClient::FinishAuthentication(const std::string& sessionId, const FIDOSignResponse& assertion, std::wstring& error)
{
	json response;
	return Call({ {"op", "finish_auth"}, {"sessionId", sessionId}, {"assertion", AssertionToJson(assertion)} }, response, error);
}

void localfido::BrokerClient::CancelSession(const std::string& sessionId)
{
	json response;
	std::wstring error;
	Call({ {"op", "cancel_session"}, {"sessionId", sessionId} }, response, error);
}

bool localfido::BrokerClient::PrepareApproval(ManagementApproval& approval, const std::wstring& password, std::wstring& error)
{
	approval.id.clear();
	json request = { {"sid", Convert::ToString(approval.sid)}, {"username", Convert::ToString(approval.username)},
		{"requestApproval", true} };
	if (approval.action == "test")
	{
		request["op"] = "begin_test";
		request["credentialId"] = approval.credentialId;
	}
	else if (approval.action == "register")
	{
		request["op"] = "begin_registration";
		request["label"] = approval.label;
	}
	else if (approval.action == "enable" || approval.action == "disable")
	{
		request["op"] = "prepare_policy";
		request["enabled"] = approval.action == "enable";
		request["allowFilterConflict"] = approval.allowFilterConflict;
	}
	else { error = L"Unsupported approval request."; return false; }
	if (approval.action != "test") request["password"] = Convert::ToString(password);
	json response;
	const bool ok = Call(request, response, error);
	ClearJsonSecret(request, "password");
	if (!ok) return false;
	if (!response.contains("approvalId") || !response.at("approvalId").is_string() ||
		Convert::Base64URLDecode(response.at("approvalId").get<std::string>()).size() != 24)
	{
		error = L"The Broker did not return a valid approval request.";
		return false;
	}
	approval.id = response.at("approvalId").get<std::string>();
	return true;
}

bool localfido::BrokerClient::DescribeApproval(const std::string& id, ManagementApproval& approval, std::wstring& error)
{
	json response;
	if (!Call({ {"op", "describe_approval"}, {"approvalId", id} }, response, error)) return false;
	try
	{
		approval.id = id;
		approval.action = response.at("action").get<std::string>();
		approval.sid = Convert::ToWString(response.at("sid").get<std::string>());
		approval.username = Convert::ToWString(response.at("username").get<std::string>());
		approval.label = response.at("label").get<std::string>();
		approval.credentialId = response.at("credentialId").get<std::string>();
		approval.credentialCount = response.at("credentialCount").get<size_t>();
		approval.allowFilterConflict = response.at("allowFilterConflict").get<bool>();
		return true;
	}
	catch (...) { error = L"The Broker returned invalid approval details."; return false; }
}

bool localfido::BrokerClient::Approve(const ManagementApproval& approval, std::wstring& error,
	RegistrationChallenge* registration, AuthenticationChallenge* test)
{
	json response;
	const auto started = GetTickCount64();
	if (!Call({ {"op", "approve"}, {"approvalId", approval.id}, {"action", approval.action},
		{"credentialCount", approval.credentialCount}, {"allowFilterConflict", approval.allowFilterConflict} },
		response, error)) return false;
	try
	{
		if (registration) return ParseRegistrationChallenge(response.at("registration"), *registration, started);
		if (test && (!ParseAuthenticationChallenge(response, *test, started) || !test->enforced ||
			test->request.allowCredentials.size() != 1 || test->request.allowCredentials.front().id != approval.credentialId))
			throw std::runtime_error("invalid selected credential");
		return true;
	}
	catch (...) { error = L"The Broker returned an invalid approved challenge."; return false; }
}

bool localfido::BrokerClient::BeginRegistration(
	const std::wstring& sid,
	const std::wstring& username,
	const std::wstring& password,
	const std::string& label,
	RegistrationChallenge& registration,
	std::wstring& error)
{
	json response;
	json request = {
		{"op", "begin_registration"},
		{"sid", Convert::ToString(sid)},
		{"username", Convert::ToString(username)},
		{"password", Convert::ToString(password)},
		{"label", label}
	};
	const auto started = GetTickCount64();
	const bool ok = Call(request, response, error);
	ClearJsonSecret(request, "password");
	if (!ok) return false;
	try
	{
		return ParseRegistrationChallenge(response.at("registration"), registration, started);
	}
	catch (...) { error = L"Broker returned an invalid registration challenge."; return false; }
}

bool localfido::BrokerClient::CommitRegistration(
	const std::string& sessionId,
	const std::string& label,
	const std::string& attestationObject,
	const std::string& clientDataJson,
	std::wstring& error)
{
	json response;
	if (!Call({
		{"op", "commit_registration"}, {"sessionId", sessionId}, {"label", label},
		{"attestationObject", attestationObject}, {"clientDataJson", clientDataJson}
	}, response, error)) return false;
	return true;
}

bool localfido::BrokerClient::BeginRemoval(
	const std::wstring& sid,
	const std::wstring& username,
	const std::wstring& password,
	const std::string& credentialId,
	AuthenticationChallenge& authorization,
	std::wstring& error)
{
	json response;
	json request = {
		{"op", "begin_remove"}, {"sid", Convert::ToString(sid)}, {"username", Convert::ToString(username)},
		{"password", Convert::ToString(password)}, {"credentialId", credentialId}
	};
	const auto started = GetTickCount64();
	const bool ok = Call(request, response, error);
	ClearJsonSecret(request, "password");
	if (!ok) return false;
	try { return ParseAuthenticationChallenge(response.at("authorization"), authorization, started) && authorization.enforced; }
	catch (...) { error = L"Broker returned an invalid removal authorization challenge."; return false; }
}

bool localfido::BrokerClient::FinishRemoval(const std::string& sessionId, const FIDOSignResponse& authorization, std::wstring& error)
{
	json response;
	return Call({ {"op", "finish_remove"}, {"sessionId", sessionId}, {"assertion", AssertionToJson(authorization)} }, response, error);
}

bool localfido::BrokerClient::RemoveCredentialWithPassword(
	const std::wstring& sid,
	const std::wstring& username,
	const std::wstring& password,
	const std::string& credentialId,
	std::wstring& error)
{
	json response;
	json request = {
		{"op", "remove_with_password"}, {"sid", Convert::ToString(sid)}, {"username", Convert::ToString(username)},
		{"password", Convert::ToString(password)}, {"credentialId", credentialId}
	};
	const bool ok = Call(request, response, error);
	ClearJsonSecret(request, "password");
	return ok;
}

bool localfido::BrokerClient::SetEnforcement(
	const std::wstring& sid,
	const std::wstring& username,
	const std::wstring& password,
	bool enabled,
	std::wstring& error,
	bool allowFilterConflict)
{
	json response;
	json request = {
		{"op", "set_enforcement"}, {"sid", Convert::ToString(sid)}, {"username", Convert::ToString(username)},
		{"password", Convert::ToString(password)}, {"enabled", enabled}, {"allowFilterConflict", allowFilterConflict}
	};
	const bool ok = Call(request, response, error);
	ClearJsonSecret(request, "password");
	return ok;
}
