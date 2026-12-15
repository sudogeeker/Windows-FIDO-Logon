#include "BrokerService.h"

#include "BrokerPipeIo.h"
#include "Convert.h"
#include "CredentialProviderFilters.h"
#include "FidoVerifier.h"
#include "LocalAccount.h"
#include "LocalFidoTypes.h"
#include "RegistryReader.h"
#include "Secret.h"

#include <Windows.h>
#include <Sddl.h>
#include <bcrypt.h>
#include <algorithm>
#include <cstdio>
#include <array>
#include <atomic>
#include <memory>
#include <nlohmann/json.hpp>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

#pragma comment(lib, "Bcrypt.lib")

using json = nlohmann::json;

namespace
{
	constexpr size_t kMaximumSessions = 256;
	constexpr size_t kMaximumSessionsPerCaller = 32;
	constexpr DWORD kPipeIoTimeoutMs = 5000;
	constexpr size_t kPipeInstances = 4;

	struct AuditOperation
	{
		std::string_view operation;
		DWORD id;
		PCWSTR description;
	};

	constexpr AuditOperation kAuditOperations[] = {
		{ "finish_auth", 110, L"Security key verification" },
		{ "begin_registration", 120, L"Enrollment authorization" },
		{ "commit_registration", 121, L"Security key registration" },
		{ "remove_with_password", 122, L"Security key removal" },
		{ "set_enforcement", 130, L"MFA policy change" },
		{ "prepare_policy", 131, L"MFA policy change request" },
		{ "approve", 132, L"Elevated approval" }
	};

	struct ClearPipeRequest
	{
		void operator()(char* buffer) const noexcept
		{
			SecureZeroMemory(buffer, localfido::kMaxBrokerMessageBytes);
			delete[] buffer;
		}
	};

	std::string RandomId(size_t bytes)
	{
		std::vector<unsigned char> data(bytes);
		if (BCryptGenRandom(nullptr, data.data(), static_cast<ULONG>(data.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return {};
		return Convert::Base64URLEncode(data);
	}

	std::string UtcNow()
	{
		SYSTEMTIME time{};
		GetSystemTime(&time);
		char value[32]{};
		sprintf_s(value, "%04u-%02u-%02uT%02u:%02u:%02uZ", time.wYear, time.wMonth, time.wDay, time.wHour, time.wMinute, time.wSecond);
		return value;
	}

	bool IsManagement(const std::string& operation)
	{
		return operation == "begin_registration" || operation == "remove_with_password" ||
			operation == "set_enforcement" || operation == "prepare_policy";
	}

	std::wstring VerifyOwner(json& request, const std::wstring& callerSid)
	{
		const auto username = Convert::ToWString(request.at("username").get<std::string>());
		std::wstring resolvedName, computer, resolvedSid;
		if (request.at("sid") != Convert::ToString(callerSid) ||
			!localfido::ResolveLocalAccount(username, resolvedName, computer, resolvedSid) || resolvedSid != callerSid)
			throw std::runtime_error("management is limited to the current local account");
		auto& encoded = request.at("password").get_ref<std::string&>();
		auto password = Convert::ToWString(encoded);
		SecretGuard guard(password);
		ClearSecret(encoded);
		if (password.empty() || password.size() > 256 || password.find(L'\0') != std::wstring::npos)
			throw std::runtime_error("invalid Windows password");
		DWORD error = ERROR_SUCCESS;
		if (!localfido::ValidateLocalPassword(resolvedName, callerSid, password, &error))
			throw std::runtime_error("Windows password validation failed (Windows error " + std::to_string(error) + ").");
		return resolvedName;
	}

	std::string ManagementChange(const json& request)
	{
		json change = json::object();
		for (const char* key : { "op", "sid", "username", "label", "credentialId", "enabled", "allowFilterConflict", "requestApproval" })
		{
			if (!request.contains(key)) continue;
			const auto& value = request.at(key);
			if (!value.is_boolean() && !value.is_string()) throw std::runtime_error("invalid management request");
			change[key] = value;
		}
		const auto encoded = change.dump();
		if (encoded.size() > 4096) throw std::runtime_error("invalid management request size");
		return encoded;
	}

	std::string CheckedLabel(const json& request, const char* name, const std::string& fallback)
	{
		std::string label = request.value(name, fallback);
		if (label.empty()) label = fallback;
		if (label.size() > localfido::kMaximumLabelBytes || std::any_of(label.begin(), label.end(), [](unsigned char value) { return value < 0x20 || value == 0x7f; }))
			throw std::runtime_error("invalid security-key label");
		return label;
	}

	json CredentialPublicJson(const localfido::CredentialRecord& record)
	{
		return {
			{"credentialId", record.credentialId}, {"algorithm", record.algorithm}, {"aaguid", record.aaguid},
			{"label", record.label}, {"createdAt", record.createdAt}, {"signCount", record.signCount}
		};
	}

	FIDOSignResponse AssertionFromJson(const json& value)
	{
		FIDOSignResponse response;
		response.clientdata = value.at("clientData").get<std::string>();
		const auto& assertions = value.at("assertions");
		if (!assertions.is_array() || assertions.size() != 1) throw std::runtime_error("exactly one assertion is required");
		const auto& item = assertions.front();
		response.assertions.push_back({ item.at("credentialId").get<std::string>(),
			item.at("authenticatorData").get<std::string>(), item.at("signature").get<std::string>(),
			item.value("userHandle", "") });
		return response;
	}

	bool TokenSid(HANDLE token, std::wstring& sid)
	{
		DWORD size = 0;
		GetTokenInformation(token, TokenUser, nullptr, 0, &size);
		if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) return false;
		std::vector<BYTE> buffer(size);
		if (!GetTokenInformation(token, TokenUser, buffer.data(), size, &size)) return false;
		LPWSTR value = nullptr;
		if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid, &value)) return false;
		sid.assign(value);
		LocalFree(value);
		return true;
	}

	bool TokenIsElevatedAdmin(HANDLE token)
	{
		TOKEN_ELEVATION elevation{};
		DWORD size = 0;
		if (!GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size) || !elevation.TokenIsElevated) return false;
		BYTE adminSidBuffer[SECURITY_MAX_SID_SIZE]{};
		DWORD adminSidSize = sizeof(adminSidBuffer);
		if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adminSidBuffer, &adminSidSize)) return false;
		BOOL member = FALSE;
		return CheckTokenMembership(token, adminSidBuffer, &member) && member;
	}

	bool IsSameSid(const std::wstring& left, const std::wstring& right)
	{
		return left.size() == right.size() && _wcsicmp(left.c_str(), right.c_str()) == 0;
	}


	bool AwaitOverlapped(HANDLE pipe, OVERLAPPED& operation, HANDLE stopEvent, DWORD timeout, DWORD& transferred)
	{
		const HANDLE waits[] = { stopEvent, operation.hEvent };
		const DWORD waitResult = WaitForMultipleObjects(ARRAYSIZE(waits), waits, FALSE, timeout);
		if (waitResult == WAIT_OBJECT_0 + 1)
			return GetOverlappedResult(pipe, &operation, &transferred, FALSE) == TRUE;

		CancelIoEx(pipe, &operation);
		WaitForSingleObject(operation.hEvent, INFINITE);
		DWORD ignored = 0;
		GetOverlappedResult(pipe, &operation, &ignored, FALSE);
		SetLastError(waitResult == WAIT_TIMEOUT ? ERROR_SEM_TIMEOUT : ERROR_OPERATION_ABORTED);
		return false;
	}

	bool ConnectWithStop(HANDLE pipe, HANDLE stopEvent)
	{
		OVERLAPPED operation{};
		operation.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
		if (!operation.hEvent) return false;
		bool connected = false;
		if (ConnectNamedPipe(pipe, &operation)) connected = true;
		else
		{
			const DWORD connectError = GetLastError();
			if (connectError == ERROR_PIPE_CONNECTED) connected = true;
			else if (connectError == ERROR_IO_PENDING)
			{
				DWORD ignored = 0;
				connected = AwaitOverlapped(pipe, operation, stopEvent, INFINITE, ignored);
			}
		}
		CloseHandle(operation.hEvent);
		return connected;
	}

}

DWORD BrokerService::Run(HANDLE stopEvent, const std::function<void()>& ready, const wchar_t* pipeName)
{
	DWORD startupError = ERROR_SUCCESS;
	if (!stopEvent || !pipeName) return ERROR_INVALID_PARAMETER;
	if (!_store.RefreshLocalAccounts(&startupError)) return startupError ? startupError : ERROR_INVALID_DATA;
	PSECURITY_DESCRIPTOR descriptor = nullptr;
	if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
		L"D:P(A;;GA;;;SY)(A;;GA;;;OW)(A;;0x12018b;;;AU)", SDDL_REVISION_1, &descriptor, nullptr)) return GetLastError();
	SECURITY_ATTRIBUTES attributes{ sizeof(attributes), descriptor, FALSE };
	std::array<HANDLE, kPipeInstances> pipes{};
	for (size_t index = 0; index < pipes.size(); ++index)
	{
		pipes[index] = CreateNamedPipeW(pipeName, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
			(index == 0 ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
			PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
			static_cast<DWORD>(pipes.size()), localfido::kMaxBrokerMessageBytes, localfido::kMaxBrokerMessageBytes, 1000, &attributes);
		if (pipes[index] == INVALID_HANDLE_VALUE)
		{
			startupError = GetLastError();
			break;
		}
	}
	LocalFree(descriptor);
	std::array<std::thread, kPipeInstances> workers;
	std::atomic<DWORD> result{ startupError };
	if (startupError == ERROR_SUCCESS)
	{
		try
		{
			for (size_t index = 0; index < pipes.size(); ++index)
				workers[index] = std::thread([&, pipe = pipes[index]] {
					try { Serve(pipe, stopEvent); }
					catch (...) { result = ERROR_GEN_FAILURE; SetEvent(stopEvent); }
				});
			if (ready && WaitForSingleObject(stopEvent, 0) == WAIT_TIMEOUT) ready();
		}
		catch (...)
		{
			result = ERROR_NOT_ENOUGH_MEMORY;
			SetEvent(stopEvent);
		}
	}
	for (auto& worker : workers) if (worker.joinable()) worker.join();
	for (HANDLE pipe : pipes) if (pipe && pipe != INVALID_HANDLE_VALUE) CloseHandle(pipe);
	_sessions.clear();
	return result.load();
}

void BrokerService::Serve(HANDLE pipe, HANDLE stopEvent)
{
	std::unique_ptr<char[], ClearPipeRequest> buffer(new char[localfido::kMaxBrokerMessageBytes]);
	while (WaitForSingleObject(stopEvent, 0) == WAIT_TIMEOUT)
	{
		if (ConnectWithStop(pipe, stopEvent))
		{
			DWORD read = 0;
			if (localfido::TransferBrokerMessage(pipe, buffer.get(), localfido::kMaxBrokerMessageBytes, read,
				false, kPipeIoTimeoutMs, stopEvent) && read > 0)
			{
				std::string response;
				ProcessRequest(pipe, { buffer.get(), read }, response);
				SecureZeroMemory(buffer.get(), read);
				if (response.size() > localfido::kMaxBrokerMessageBytes)
					response = R"({"ok":false,"error":"Broker response is too large"})";
				DWORD written = 0;
				if (localfido::TransferBrokerMessage(pipe, response.data(), static_cast<DWORD>(response.size()), written,
					true, kPipeIoTimeoutMs, stopEvent) && written == response.size())
				{
					// The acknowledgement proves the client consumed the response before
					// DisconnectNamedPipe discards any unread pipe data.
					char acknowledgement = 0;
					DWORD acknowledgementSize = 0;
					(void)localfido::TransferBrokerMessage(pipe, &acknowledgement, 1, acknowledgementSize, false, 1000, stopEvent);
				}
			}
			else SecureZeroMemory(buffer.get(), localfido::kMaxBrokerMessageBytes);
		}
		DisconnectNamedPipe(pipe);
	}
}

bool BrokerService::GetCaller(HANDLE pipe, Caller& caller, std::string& error)
{
	if (!ImpersonateNamedPipeClient(pipe)) { error = "unable to identify pipe caller"; return false; }
	HANDLE token = nullptr;
	const bool opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token) == TRUE;
	if (!RevertToSelf()) std::terminate();
	if (!opened)
	{
		error = "unable to open pipe caller token";
		return false;
	}
	std::unique_ptr<void, decltype(&CloseHandle)> ownedToken(token, CloseHandle);
	DWORD returned = 0;
	const bool found = TokenSid(token, caller.sid) &&
		GetTokenInformation(token, TokenSessionId, &caller.desktopSession, sizeof(caller.desktopSession), &returned);
	caller.isSystem = found && localfido::IsLocalSystemSid(caller.sid);
	caller.isElevatedAdmin = caller.isSystem || TokenIsElevatedAdmin(token);
	if (!found) error = "unable to resolve pipe caller SID";
	return found;
}

bool BrokerService::ProcessRequest(HANDLE pipe, std::string_view input, std::string& output)
{
	json response = { {"ok", false} };
	json request;
	PasswordGuard wipe(request);
	Caller caller;
	const AuditOperation* audit = nullptr;
	try
	{
		if (input.empty() || input.size() > localfido::kMaxBrokerMessageBytes) throw std::runtime_error("invalid request size");
		request = json::parse(input.begin(), input.end(), [](int depth, json::parse_event_t, json&) {
			if (depth > 8) throw std::runtime_error("request nesting limit exceeded");
			return true;
		}, false);
		if (!request.is_object()) throw std::runtime_error("invalid request JSON");
		if (!request.contains("version") || !request.at("version").is_number_unsigned() ||
			request.at("version") != localfido::kBrokerProtocolVersion) throw std::runtime_error("unsupported Broker protocol version");
		std::string error;
		if (!GetCaller(pipe, caller, error)) throw std::runtime_error(error);
		const auto operation = request.at("op").get<std::string>();
		for (const auto& entry : kAuditOperations)
			if (operation == entry.operation) { audit = &entry; break; }
		if (operation == "set_enforcement" && !caller.isElevatedAdmin)
			throw std::runtime_error("administrator elevation is required");
		if (IsManagement(operation)) caller.verifiedName = VerifyOwner(request, caller.sid);
		std::lock_guard<std::mutex> lock(_stateMutex);
		Handle(caller, request, response);
	}
	catch (const json::exception&)
	{
		response = { {"ok", false}, {"error", "invalid Broker request fields"} };
	}
	catch (const std::exception& exception)
	{
		response = { {"ok", false}, {"error", exception.what()} };
	}
	const bool success = response.value("ok", false);
	if (_audit && audit) _audit(audit->id, audit->description, success, caller.sid.c_str(), caller.desktopSession);
	output = response.dump();
	return success;
}

std::string BrokerService::PutSession(Session& session)
{
	if (session.challenge.empty() || session.rpId.empty() || session.origin.empty())
		throw std::runtime_error("unable to create cryptographic session");
	const auto now = GetTickCount64();
	session.expiresAtMs = now + localfido::kSessionLifetimeMs;
	for (auto it = _sessions.begin(); it != _sessions.end();)
	{
		if (it->second.expiresAtMs <= now) it = _sessions.erase(it); else ++it;
	}
	if (_sessions.size() >= kMaximumSessions ||
		std::count_if(_sessions.begin(), _sessions.end(), [&](const auto& value)
			{ return IsSameSid(value.second.callerSid, session.callerSid); }) >= kMaximumSessionsPerCaller)
		throw std::runtime_error("too many active Broker sessions");
	for (unsigned int attempt = 0; attempt < 4; ++attempt)
	{
		const std::string id = RandomId(24);
		if (!id.empty() && _sessions.emplace(id, session).second) return id;
	}
	throw std::runtime_error("unable to allocate unique Broker session");
}

bool BrokerService::TakeSession(const std::string& id, const Caller& caller, SessionKind expected, Session& session, std::string& error)
{
	if (id.size() != 32) { error = "invalid session identifier"; return false; }
	const auto it = _sessions.find(id);
	if (it == _sessions.end()) { error = "unknown or already-used session"; return false; }
	if (it->second.kind == SessionKind::Approval) { error = "wrong session type"; return false; }
	if (!IsSameSid(caller.sid, it->second.callerSid) || caller.desktopSession != it->second.desktopSession)
		{ error = "session belongs to another user or desktop"; return false; }
	if (!it->second.approvalAction.empty() && !caller.isElevatedAdmin)
		{ error = "administrator approval required"; return false; }
	session = it->second;
	_sessions.erase(it); // consume before validation to prevent replay
	if (session.expiresAtMs <= GetTickCount64()) { error = "session expired"; return false; }
	if (session.kind != expected) { error = "wrong session type"; return false; }
	return true;
}

json BrokerService::CreateAuthChallenge(const Session& session, const localfido::AccountRecord& account)
{
	json ids = json::array();
	for (const auto& credential : account.credentials)
		if (session.selectedCredential.empty() || session.selectedCredential == credential.credentialId)
			ids.push_back(credential.credentialId);
	if (ids.empty()) throw std::runtime_error("selected credential is no longer registered");
	return {
		{"enforced", true}, {"rpId", session.rpId}, {"origin", session.origin},
		{"challenge", session.challenge}, {"credentialIds", std::move(ids)}
	};
}

json BrokerService::CreateRegistrationChallenge(const Session& session, const localfido::AccountRecord* account)
{
	json excludes = json::array();
	if (account) for (const auto& credential : account->credentials) excludes.push_back(credential.credentialId);
	const std::string userId = RandomId(32);
	if (userId.empty()) throw std::runtime_error("unable to generate registration user handle");
	return {
		{"rpId", session.rpId}, {"origin", session.origin}, {"challenge", session.challenge},
		{"userId", userId}, {"excludeCredentials", std::move(excludes)}
	};
}

json BrokerService::IssueChallenge(Session& session, const localfido::AccountRecord* account)
{
	if (session.kind == SessionKind::Registration)
	{
		if (account && account->credentials.size() >= localfido::kMaximumCredentialsPerAccount)
			throw std::runtime_error("maximum registered security-key count reached");
		auto registration = CreateRegistrationChallenge(session, account);
		registration["sessionId"] = PutSession(session);
		registration["expiresAtMs"] = session.expiresAtMs;
		return { {"ok", true}, {"registration", std::move(registration)} };
	}
	if (!account || account->credentials.empty()) throw std::runtime_error("account has no registered credentials");
	auto challenge = CreateAuthChallenge(session, *account);
	challenge["sessionId"] = PutSession(session);
	challenge["expiresAtMs"] = session.expiresAtMs;
	challenge["ok"] = true;
	return challenge;
}

json BrokerService::PrepareApproval(Session& session, const Caller& caller, const std::string& action)
{
	if (!IsSameSid(caller.sid, session.targetSid)) throw std::runtime_error("access denied");
	std::wstring computer;
	if (!localfido::ResolveLocalSid(caller.sid, session.username, computer))
		throw std::runtime_error("unable to resolve the current local account");
	session.kind = SessionKind::Approval;
	session.approvalAction = action;
	session.desktopSession = caller.desktopSession;
	return { {"ok", true}, {"approvalId", PutSession(session)} };
}

json BrokerService::HandleApproval(const Caller& caller, const json& request, localfido::Vault& vault, bool consume)
{
	if (!caller.isElevatedAdmin) throw std::runtime_error("administrator elevation is required");
	const auto id = request.at("approvalId").get<std::string>();
	Session session;
	{
		const auto pending = _sessions.find(id);
		if (pending == _sessions.end() || pending->second.kind != SessionKind::Approval ||
			pending->second.desktopSession != caller.desktopSession || pending->second.expiresAtMs <= GetTickCount64())
			throw std::runtime_error("unknown or expired approval");
		session = pending->second;
		if (consume) _sessions.erase(pending);
	}
	std::wstring username, computer;
	if (session.rpId != vault.rpId || session.revision != vault.revision ||
		!localfido::ResolveLocalSid(session.targetSid, username, computer) ||
		username != session.username) throw std::runtime_error("account changed during approval");
	const auto account = vault.FindAccount(session.targetSid);
	const size_t count = account ? account->credentials.size() : 0;
	if (count && session.approvalAction != "test" && session.managementChange.empty() &&
		RegistryReader::PolicyEnabled(L"RequireKeyForManagement")) throw std::runtime_error("management policy changed");
	if (!consume)
	{
		return { {"ok", true}, {"action", session.approvalAction}, {"sid", Convert::ToString(session.targetSid)},
			{"username", Convert::ToString(username)}, {"label", session.label}, {"credentialId", session.selectedCredential},
			{"credentialCount", count}, {"allowFilterConflict", session.allowFilterConflict} };
	}
	if (request.at("action") != session.approvalAction || !request.at("credentialCount").is_number_unsigned() ||
		request.at("credentialCount") != count)
		throw std::runtime_error("approval details have changed");
	if (session.approvalAction == "enable" || session.approvalAction == "disable")
	{
		const bool enabled = session.approvalAction == "enable";
		if (!account || account->enforced == enabled) throw std::runtime_error("policy changed during approval");
		ApplyPolicy(vault, session.targetSid, enabled, session.allowFilterConflict && request.value("allowFilterConflict", false));
		return { {"ok", true} };
	}
	if (session.approvalAction == "register") session.kind = SessionKind::Registration;
	else if (session.approvalAction == "test" && !session.selectedCredential.empty()) session.kind = SessionKind::Authentication;
	else throw std::runtime_error("unsupported approval");
	session.callerSid = caller.sid;
	session.challenge = RandomId(32);
	return IssueChallenge(session, account);
}

void BrokerService::ApplyPolicy(localfido::Vault& vault, const std::wstring& sid, bool enabled, bool allowFilterConflict)
{
	if (enabled)
	{
		const auto account = vault.FindAccount(sid);
		if (RegistryReader::PolicyEnabled(L"RequireBackupKey") && (!account || account->credentials.size() < 2))
			throw std::runtime_error("policy requires two registered security keys");
		if (const auto conflict = localfido::FindConflictingFilter(); conflict && !allowFilterConflict)
			throw std::runtime_error("another global Credential Provider Filter is registered: " + Convert::ToString(conflict->clsid));
	}
	if (!_store.SetEnforced(vault, sid, enabled))
		throw std::runtime_error("unable to change enforcement policy (at least one registered key is required before enabling)");
}

bool BrokerService::VerifySessionAssertion(localfido::Vault& vault, const Session& session, const json& assertionValue,
	bool& counterChanged, std::string& error)
{
	auto account = vault.FindAccount(session.targetSid);
	if (!account || account->credentials.empty()) { error = "account has no registered credentials"; return false; }
	const FIDOSignResponse assertion = AssertionFromJson(assertionValue);
	if (session.rpId != vault.rpId || (!session.selectedCredential.empty() &&
		session.selectedCredential != assertion.assertions.front().credentialid))
	{
		error = "credential does not match the requested test";
		return false;
	}
	const auto record = std::find_if(account->credentials.begin(), account->credentials.end(), [&](const localfido::CredentialRecord& item)
		{ return item.credentialId == assertion.assertions.front().credentialid; });
	if (record == account->credentials.end()) { error = "credential is not registered for this SID"; return false; }
	uint32_t counter = 0;
	if (!localfido::FidoVerifier::VerifyAssertion(*record, session.challenge, session.rpId, session.origin, assertion, counter, error)) return false;
	counterChanged = record->signCount != counter;
	record->signCount = counter;
	return true;
}

bool BrokerService::Handle(const Caller& caller, json& request, json& response)
{
	const std::string operation = request.value("op", "");
	if (operation == "cancel_session")
	{
		const auto id = request.at("sessionId").get<std::string>();
		const auto pending = _sessions.find(id);
		if (pending != _sessions.end() && IsSameSid(caller.sid, pending->second.callerSid) &&
			caller.desktopSession == pending->second.desktopSession)
			_sessions.erase(pending);
		response = { {"ok", true} };
		return true;
	}
	localfido::Vault vault;
	DWORD storeError = ERROR_SUCCESS;
	if (operation == "status")
	{
		if (!_store.RefreshLocalAccounts(&storeError, &vault)) throw std::runtime_error("unable to refresh local account state");
	}
	else if (!_store.Load(vault, &storeError)) throw std::runtime_error("unable to read local account state");
	if (operation == "describe_approval" || operation == "approve")
	{
		response = HandleApproval(caller, request, vault, operation == "approve");
		return true;
	}
	if (operation == "status")
	{
		const std::wstring sid = Convert::ToWString(request.at("sid").get<std::string>());
		if (!caller.isSystem && !caller.isElevatedAdmin && !IsSameSid(caller.sid, sid)) throw std::runtime_error("access denied");
		const auto account = vault.FindAccount(sid);
		response = { {"ok", true}, {"found", account != nullptr}, {"enforced", account && account->enforced} };
		response["requireBackupKey"] = RegistryReader::PolicyEnabled(L"RequireBackupKey");
		if (account)
		{
			response["username"] = Convert::ToString(account->username);
			response["credentials"] = json::array();
			for (const auto& credential : account->credentials) response["credentials"].push_back(CredentialPublicJson(credential));
		}
		return true;
	}

	auto newSession = [&](SessionKind kind, const std::wstring& sid)
	{
		Session session;
		session.kind = kind;
		session.callerSid = caller.sid;
		session.desktopSession = caller.desktopSession;
		session.targetSid = sid;
		session.username = caller.verifiedName;
		session.challenge = RandomId(32);
		session.rpId = vault.rpId;
		session.origin = "https://" + vault.rpId;
		session.revision = vault.revision;
		return session;
	};

	if (operation == "begin_auth" || operation == "begin_test")
	{
		const std::wstring sid = Convert::ToWString(request.at("sid").get<std::string>());
		if (sid.empty() || sid.size() > 184 || sid.find(L'\0') != std::wstring::npos ||
			(!caller.isSystem && !IsSameSid(caller.sid, sid))) throw std::runtime_error("access denied");
		const auto account = vault.FindAccount(sid);
		if (operation == "begin_auth" && (!account || !account->enforced))
		{
			if (!RegistryReader::AllowsPasswordOnly(sid))
				throw std::runtime_error("MFA policy state is inconsistent; authentication is blocked");
			response = { {"ok", true}, {"enforced", false} };
			return true;
		}
		auto session = newSession(SessionKind::Authentication, sid);
		if (operation == "begin_test")
		{
			session.selectedCredential = request.at("credentialId").get<std::string>();
			if (session.selectedCredential.empty() || !account || std::none_of(account->credentials.begin(), account->credentials.end(),
				[&](const auto& item) { return item.credentialId == session.selectedCredential; }))
				throw std::runtime_error("select a registered credential to test");
			if (request.value("requestApproval", false))
			{
				response = PrepareApproval(session, caller, "test");
				return true;
			}
		}
		response = IssueChallenge(session, account);
		return true;
	}

	if (operation == "finish_auth")
	{
		Session session;
		std::string error;
		if (!TakeSession(request.at("sessionId").get<std::string>(), caller, SessionKind::Authentication, session, error)) throw std::runtime_error(error);
		bool counterChanged = false;
		if (!VerifySessionAssertion(vault, session, request.at("assertion"), counterChanged, error)) throw std::runtime_error(error);
		if (counterChanged && !_store.Save(vault)) throw std::runtime_error("unable to update credential counter");
		response = { {"ok", true} };
		return true;
	}

	const auto owner = vault.FindAccount(caller.sid);
	const bool requireProof = owner && !owner->credentials.empty() && RegistryReader::PolicyEnabled(L"RequireKeyForManagement");
	if (operation == "begin_management")
	{
		const auto& change = request.at("change");
		if (!IsManagement(change.at("op").get<std::string>()) || change.at("sid") != Convert::ToString(caller.sid))
			throw std::runtime_error("invalid management target");
		if (!requireProof)
		{
			response = { {"ok", true}, {"enforced", false} };
			return true;
		}
		auto session = newSession(SessionKind::Management, caller.sid);
		session.managementChange = ManagementChange(change);
		response = IssueChallenge(session, owner);
		return true;
	}
	std::string verifiedChange;
	if (IsManagement(operation) && requireProof)
	{
		Session proof;
		std::string error;
		if (!TakeSession(request.value("proofId", ""), caller, SessionKind::Management, proof, error) ||
			proof.revision != vault.revision || proof.managementChange != ManagementChange(request))
			throw std::runtime_error("this change requires verification with an existing key");
		bool updated = false;
		if (!VerifySessionAssertion(vault, proof, request.at("proof"), updated, error)) throw std::runtime_error(error);
		if (updated && !_store.Save(vault)) throw std::runtime_error("unable to update credential counter");
		verifiedChange = std::move(proof.managementChange);
	}

	if (operation == "begin_registration")
	{
		if (owner && owner->credentials.size() >= localfido::kMaximumCredentialsPerAccount)
			throw std::runtime_error("maximum registered security-key count reached");
		auto session = newSession(SessionKind::Registration, caller.sid);
		session.managementChange = std::move(verifiedChange);
		session.label = CheckedLabel(request, "label", "Security key");
		response = request.value("requestApproval", false) ?
			PrepareApproval(session, caller, "register") : IssueChallenge(session, owner);
		return true;
	}

	if (operation == "commit_registration")
	{
		Session session;
		std::string error;
		if (!TakeSession(request.at("sessionId").get<std::string>(), caller, SessionKind::Registration, session, error)) throw std::runtime_error(error);
		std::wstring currentName, computer;
		auto account = vault.FindAccount(session.targetSid);
		if (session.rpId != vault.rpId || session.revision != vault.revision ||
			!localfido::ResolveLocalSid(session.targetSid, currentName, computer) ||
			_wcsicmp(currentName.c_str(), session.username.c_str()) ||
			(account && !account->credentials.empty() && session.managementChange.empty() &&
				RegistryReader::PolicyEnabled(L"RequireKeyForManagement")))
			throw std::runtime_error("account or policy changed during registration");
		localfido::RegistrationResult registration;
		if (!localfido::FidoVerifier::VerifyRegistration(
			session.challenge, session.rpId, session.origin,
			request.at("attestationObject").get<std::string>(), request.at("clientDataJson").get<std::string>(), registration, error))
			throw std::runtime_error(error);
		for (const auto& existing : vault.accounts)
			for (const auto& credential : existing.credentials)
				if (credential.credentialId == registration.credentialId) throw std::runtime_error("credential is already registered");
		localfido::CredentialRecord record;
		record.credentialId = registration.credentialId;
		record.cosePublicKey = registration.cosePublicKey;
		record.algorithm = registration.algorithm;
		record.aaguid = registration.aaguid;
		record.label = session.label;
		record.createdAt = UtcNow();
		record.signCount = registration.signCount;
		if (!account)
		{
			account = &vault.accounts.emplace_back();
			account->sid = session.targetSid;
		}
		account->username = session.username;
		if (account->credentials.size() >= localfido::kMaximumCredentialsPerAccount) throw std::runtime_error("maximum registered security-key count reached");
		account->credentials.push_back(std::move(record));
		if (!_store.Save(vault, &storeError))
			throw std::runtime_error(storeError == ERROR_FILE_TOO_LARGE ? "credential vault capacity exceeded" : "unable to save registered credential");
		response = { {"ok", true}, {"credentialCount", account->credentials.size()} };
		return true;
	}

	if (operation == "remove_with_password")
	{
		if (owner && owner->enforced && owner->credentials.size() <= 2 && RegistryReader::PolicyEnabled(L"RequireBackupKey"))
			throw std::runtime_error("policy requires two registered security keys while MFA is enabled");
		const std::string credentialId = request.at("credentialId").get<std::string>();
		if (!_store.RemoveCredential(vault, caller.sid, credentialId, &storeError))
			throw std::runtime_error(storeError == ERROR_ACCESS_DENIED ?
				"enforced accounts must retain at least one credential" : "unable to remove credential");
		response = { {"ok", true} };
		return true;
	}

	if (operation == "set_enforcement" || operation == "prepare_policy")
	{
		const bool enabled = request.at("enabled").get<bool>();
		const bool allowFilterConflict = request.value("allowFilterConflict", false);
		if (operation == "prepare_policy")
		{
			if (!owner || owner->enforced == enabled || (enabled && owner->credentials.empty()))
				throw std::runtime_error("unable to request this policy change");
			if (enabled && owner->credentials.size() < 2 && RegistryReader::PolicyEnabled(L"RequireBackupKey"))
				throw std::runtime_error("policy requires two registered security keys");
			auto session = newSession(SessionKind::Approval, caller.sid);
			session.managementChange = std::move(verifiedChange);
			session.allowFilterConflict = allowFilterConflict;
			response = PrepareApproval(session, caller, enabled ? "enable" : "disable");
			return true;
		}
		ApplyPolicy(vault, caller.sid, enabled, allowFilterConflict);
		response = { {"ok", true} };
		return true;
	}

	throw std::runtime_error("unsupported Broker operation");
}
