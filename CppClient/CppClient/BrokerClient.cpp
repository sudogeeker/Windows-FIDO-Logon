#include "BrokerClient.h"
#include "BrokerPipeIo.h"

#include "Convert.h"
#include "RegistryReader.h"
#include "Secret.h"

#include <Windows.h>
#include <winsvc.h>
#include <algorithm>
#include <memory>
#include <nlohmann/json.hpp>
#include <stdexcept>
#include <utility>
#include <vector>

using json = nlohmann::json;

namespace
{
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
		ULONG processId = 0;
		if (!GetNamedPipeServerProcessId(pipe, &processId) || !processId || !IsRunningSystemBroker(processId)) return false;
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

	ULONGLONG ReadDeadline(const json& value)
	{
		const auto& expiresAt = value.at("expiresAtMs");
		if (!expiresAt.is_number_unsigned()) throw std::runtime_error("invalid Broker deadline");
		const auto deadline = localfido::DeviceDeadline(expiresAt.get<ULONGLONG>(), GetTickCount64());
		if (!deadline) throw std::runtime_error("expired Broker challenge");
		return deadline;
	}

	void ParseAuthenticationChallenge(const json& value, localfido::AuthenticationChallenge& result)
	{
		result = {};
		result.enforced = value.at("enforced").get<bool>();
		if (!result.enforced) return;
		result.sessionId = value.at("sessionId").get<std::string>();
		result.origin = value.at("origin").get<std::string>();
		result.request.rpId = value.at("rpId").get<std::string>();
		result.request.challenge = value.at("challenge").get<std::string>();
		result.request.deadlineMs = ReadDeadline(value);
		const auto& ids = value.at("credentialIds");
		if (!ids.is_array() || ids.empty() || ids.size() > localfido::kMaximumCredentialsPerAccount)
			throw std::runtime_error("invalid list of credentials");
		for (const auto& id : ids)
		{
			result.request.allowCredentials.push_back(id.get<std::string>());
		}
	}

	void ParseRegistrationChallenge(const json& value, localfido::RegistrationChallenge& result)
	{
		result = {};
		result.deadlineMs = ReadDeadline(value);
		result.sessionId = value.at("sessionId").get<std::string>();
		result.rpId = value.at("rpId").get<std::string>();
		result.origin = value.at("origin").get<std::string>();
		result.challenge = value.at("challenge").get<std::string>();
		result.userId = value.at("userId").get<std::string>();
		result.excludeCredentials = value.value("excludeCredentials", std::vector<std::string>{});
	}
}

bool localfido::BrokerClient::Call(json request, json& response, std::wstring& error, DWORD timeout)
{
	PasswordGuard wipe(request);
	error.clear();
	const auto deadline = GetTickCount64() + (std::min)(timeout, 3000ul);
	HANDLE pipe = INVALID_HANDLE_VALUE;
	while (pipe == INVALID_HANDLE_VALUE)
	{
		pipe = CreateFileW(kBrokerPipeName, kPipeClientAccess, 0, nullptr, OPEN_EXISTING,
			FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
		if (pipe != INVALID_HANDLE_VALUE) break;
		const DWORD reason = GetLastError();
		const auto now = GetTickCount64();
		if (reason != ERROR_PIPE_BUSY || now >= deadline || !WaitNamedPipeW(kBrokerPipeName, static_cast<DWORD>(deadline - now)))
		{
			error = L"Windows FIDO Logon Broker is unavailable.";
			return false;
		}
	}
	std::unique_ptr<void, decltype(&CloseHandle)> ownedPipe(pipe, CloseHandle);
	if (!IsTrustedPipeServer(pipe))
	{
		error = L"The local Broker pipe is not owned by LocalSystem.";
		return false;
	}
	DWORD mode = PIPE_READMODE_MESSAGE;
	if (!SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr))
	{
		error = L"Unable to configure the local Broker pipe.";
		return false;
	}
	std::string serialized;
	SecretGuard serializedGuard(serialized);
	try
	{
		request["version"] = kBrokerProtocolVersion;
		serialized = request.dump();
	}
	catch (...)
	{
		error = L"Unable to serialize Broker request.";
		return false;
	}
	if (serialized.size() > kMaxBrokerMessageBytes)
	{
		error = L"Broker request is too large.";
		return false;
	}
	DWORD written = 0;
	if (!TransferBrokerMessage(pipe, serialized.data(), static_cast<DWORD>(serialized.size()), written, true, timeout) || written != serialized.size())
	{
		error = L"Unable to write Broker request.";
		return false;
	}
	ClearSecret(serialized);
	std::vector<char> buffer(kMaxBrokerMessageBytes);
	DWORD read = 0;
	if (!TransferBrokerMessage(pipe, buffer.data(), static_cast<DWORD>(buffer.size()), read, false, timeout))
	{
		const bool timedOut = GetLastError() == ERROR_SEM_TIMEOUT;
		error = timedOut ? L"The Broker did not respond within 15 seconds. Refresh account status before retrying." : L"Unable to read Broker response.";
		return false;
	}
	char acknowledgement = 1;
	DWORD acknowledgementSize = 0;
	(void)TransferBrokerMessage(pipe, &acknowledgement, 1, acknowledgementSize, true, (std::min)(timeout, 1000ul));
	ownedPipe.reset();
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
		parsed.requireBackupKey = response.value("requireBackupKey", false);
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
	if (!Call({ {"op", "begin_auth"}, {"sid", Convert::ToString(sid)} }, response, error)) return false;
	try { ParseAuthenticationChallenge(response, challenge); return true; }
	catch (...) { error = L"Broker returned an invalid authentication challenge."; return false; }
}

bool localfido::BrokerClient::BeginTest(const std::wstring& sid, AuthenticationChallenge& challenge, std::wstring& error,
	const std::string& credentialId)
{
	if (credentialId.empty()) { error = L"Select a registered key to test."; return false; }
	json response;
	if (!Call({ {"op", "begin_test"}, {"sid", Convert::ToString(sid)}, {"credentialId", credentialId} }, response, error)) return false;
	try
	{
		ParseAuthenticationChallenge(response, challenge);
		if (!challenge.enforced ||
			challenge.request.allowCredentials.size() != 1 || challenge.request.allowCredentials.front() != credentialId)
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

void localfido::BrokerClient::CancelSession(const std::string& sessionId) noexcept
{
	if (sessionId.empty()) return;
	try
	{
		json response;
		std::wstring error;
		Call({ {"op", "cancel_session"}, {"sessionId", sessionId} }, response, error, 150);
	}
	catch (...) {}
}

bool localfido::BrokerClient::Manage(json request, const std::wstring& password, json& response, std::wstring& error)
{
	if (RegistryReader::PolicyEnabled(L"RequireKeyForManagement"))
	{
		json proof;
		if (!Call({ {"op", "begin_management"}, {"change", request} }, proof, error)) return false;
		AuthenticationChallenge challenge;
		try
		{
			ParseAuthenticationChallenge(proof, challenge);
			if (challenge.enforced)
			{
				FIDOSignResponse assertion;
				if (!verifyManagement || !verifyManagement(challenge, assertion, error))
				{
					CancelSession(challenge.sessionId);
					if (error.empty()) error = L"Verify an existing security key to make this change.";
					return false;
				}
				request["proofId"] = challenge.sessionId;
				request["proof"] = AssertionToJson(assertion);
			}
		}
		catch (...)
		{
			CancelSession(challenge.sessionId);
			error = L"Could not confirm this change. Try again.";
			return false;
		}
	}
	request["password"] = Convert::ToString(password);
	return Call(std::move(request), response, error);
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
	json response;
	const bool ok = approval.action == "test" ? Call(std::move(request), response, error) :
		Manage(std::move(request), password, response, error);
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
	if (!Call({ {"op", "approve"}, {"approvalId", approval.id}, {"action", approval.action},
		{"credentialCount", approval.credentialCount}, {"allowFilterConflict", approval.allowFilterConflict} },
		response, error)) return false;
	try
	{
		if (registration) ParseRegistrationChallenge(response.at("registration"), *registration);
		if (test)
		{
			ParseAuthenticationChallenge(response, *test);
			if (!test->enforced || test->request.allowCredentials.size() != 1 ||
				test->request.allowCredentials.front() != approval.credentialId)
				throw std::runtime_error("invalid selected credential");
		}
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
		{"label", label}
	};
	if (!Manage(std::move(request), password, response, error)) return false;
	try
	{
		ParseRegistrationChallenge(response.at("registration"), registration);
		return true;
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
	return Call({
		{"op", "commit_registration"}, {"sessionId", sessionId}, {"label", label},
		{"attestationObject", attestationObject}, {"clientDataJson", clientDataJson}
	}, response, error);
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
		{"credentialId", credentialId}
	};
	return Manage(std::move(request), password, response, error);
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
		{"enabled", enabled}, {"allowFilterConflict", allowFilterConflict}
	};
	return Manage(std::move(request), password, response, error);
}
