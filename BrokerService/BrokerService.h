#pragma once

#include "LocalCredentialStore.h"

#include <Windows.h>
#include <functional>
#include <map>
#include <mutex>
#include <nlohmann/json_fwd.hpp>
#include <string>
#include <string_view>

class BrokerService
{
public:
	using Audit = void (*)(DWORD eventId, PCWSTR action, bool success, PCWSTR callerSid, DWORD desktopSession) noexcept;
	BrokerService() = default;
	explicit BrokerService(Audit audit) : _audit(audit) {}
	explicit BrokerService(const std::wstring& vaultPath) : _store(vaultPath) {}
	DWORD Run(HANDLE stopEvent, const std::function<void()>& ready = {}, const wchar_t* pipeName = localfido::kBrokerPipeName);
	bool ProcessRequest(HANDLE pipe, std::string_view request, std::string& response);

private:
	enum class SessionKind { Authentication, Registration, Management, Approval };
	struct Session
	{
		SessionKind kind = SessionKind::Authentication;
		std::wstring callerSid;
		std::wstring targetSid;
		std::wstring username;
		std::string challenge;
		std::string rpId;
		std::string origin;
		std::string label;
		std::string selectedCredential;
		std::string managementChange;
		std::string approvalAction;
		bool allowFilterConflict = false;
		DWORD desktopSession = 0;
		uint64_t revision = 0;
		ULONGLONG expiresAtMs = 0;
	};

	struct Caller
	{
		std::wstring sid;
		std::wstring verifiedName;
		bool isSystem = false;
		bool isElevatedAdmin = false;
		DWORD desktopSession = 0;
	};

	void Serve(HANDLE pipe, HANDLE stop);
	bool GetCaller(HANDLE pipe, Caller& caller, std::string& error);
	bool Handle(const Caller& caller, nlohmann::json& request, nlohmann::json& response);
	nlohmann::json PrepareApproval(Session& session, const Caller& caller, const std::string& action);
	nlohmann::json HandleApproval(const Caller& caller, const nlohmann::json& request, localfido::Vault& vault, bool consume);
	nlohmann::json IssueChallenge(Session& session, const localfido::AccountRecord* account);
	void ApplyPolicy(localfido::Vault& vault, const std::wstring& sid, bool enabled, bool allowFilterConflict);
	bool VerifySessionAssertion(localfido::Vault& vault, const Session& session, const nlohmann::json& assertion, bool& counterChanged, std::string& error);
	nlohmann::json CreateAuthChallenge(const Session& session, const localfido::AccountRecord& account);
	nlohmann::json CreateRegistrationChallenge(const Session& session, const localfido::AccountRecord* account);
	std::string PutSession(Session& session);
	bool TakeSession(const std::string& id, const Caller& caller, SessionKind expected, Session& session, std::string& error);

	localfido::LocalCredentialStore _store;
	Audit _audit = nullptr;
	std::mutex _stateMutex;
	std::map<std::string, Session> _sessions;
};
