#include "BrokerService.h"
#include "BrokerPipeIo.h"
#include "FidoTestData.h"
#include "IsolatedRegistry.h"
#include "LocalAccount.h"
#include "LocalFidoTypes.h"
#include "RegistryReader.h"
#include "../CredentialProviderFilter/FilterPolicy.h"

#include <algorithm>
#include <dpapi.h>
#include <nlohmann/json.hpp>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>

namespace
{
	using json = nlohmann::json;
	std::filesystem::path testDirectory;
	constexpr char testPassword[] = "isolated-broker-test";

	void CheckFilterPolicy()
	{
		const GUID ours{ 1 }, other{ 2 };
		const localfido::SignInPolicy defaults;
		Require(defaults.Mode(CPUS_LOGON, 0, true) == localfido::SignInMode::Fido &&
			defaults.Mode(CPUS_UNLOCK_WORKSTATION, 0, true) == localfido::SignInMode::Fido &&
			defaults.Mode(CPUS_CREDUI, CREDUIWIN_SECURE_PROMPT, false) == localfido::SignInMode::Fido &&
			defaults.Mode(CPUS_CREDUI, CREDUIWIN_ENUMERATE_ADMINS, false) == localfido::SignInMode::Fido &&
			defaults.Mode(CPUS_CREDUI, 0, false, true) == localfido::SignInMode::Fido &&
			defaults.Mode(CPUS_CREDUI, 0, false, false) == localfido::SignInMode::Unhandled &&
			defaults.Mode(CPUS_CREDUI, CREDUIWIN_ENUMERATE_CURRENT_USER, false, false) == localfido::SignInMode::Unhandled &&
			defaults.Mode(CPUS_CREDUI, CREDUIWIN_AUTHPACKAGE_ONLY | CREDUIWIN_ENUMERATE_CURRENT_USER, false, false) == localfido::SignInMode::Unhandled &&
			defaults.Mode(CPUS_CREDUI, CREDUIWIN_GENERIC | CREDUIWIN_ENUMERATE_ADMINS | CREDUIWIN_SECURE_PROMPT, false, true) == localfido::SignInMode::Unhandled,
			"default policy did not cover interactive remote sessions and UAC credential prompts only");
		for (const auto scenario : { CPUS_LOGON, CPUS_UNLOCK_WORKSTATION, CPUS_CREDUI, CPUS_CHANGE_PASSWORD, CPUS_PLAP })
		for (const bool remote : { false, true })
		for (const bool rdp : { false, true })
		for (const bool credUi : { false, true })
		for (const bool uacHost : { false, true })
		for (const DWORD flags : { 0ul, static_cast<DWORD>(CREDUIWIN_GENERIC),
			static_cast<DWORD>(CREDUIWIN_GENERIC | CREDUIWIN_CHECKBOX | CREDUIWIN_PACK_32_WOW),
			static_cast<DWORD>(CREDUIWIN_GENERIC | CREDUIWIN_ENUMERATE_ADMINS | CREDUIWIN_SECURE_PROMPT),
			static_cast<DWORD>(CREDUIWIN_IN_CRED_ONLY | CREDUIWIN_PACK_32_WOW),
			static_cast<DWORD>(CREDUIWIN_AUTHPACKAGE_ONLY | CREDUIWIN_ENUMERATE_CURRENT_USER),
			static_cast<DWORD>(CREDUIWIN_ENUMERATE_ADMINS),
			static_cast<DWORD>(CREDUIWIN_SECURE_PROMPT),
			static_cast<DWORD>(CREDUIWIN_SECURE_PROMPT | CREDUIWIN_ENUMERATE_ADMINS) })
		for (const bool active : { false, true })
		for (int mask = 0; mask < 4; ++mask)
		for (int position = 0; position < 2; ++position)
		{
			const GUID providers[] = { position == 0 ? ours : other, position == 1 ? ours : other };
			BOOL allowed[] = { (mask & 1) != 0, (mask & 2) != 0 };
			const bool uacCredUi = uacHost || (flags & localfido::kProtectedCredUiFlags) != 0;
			const bool handled = ((!remote || rdp) && (scenario == CPUS_LOGON || scenario == CPUS_UNLOCK_WORKSTATION)) ||
				(credUi && scenario == CPUS_CREDUI && !(flags & CREDUIWIN_GENERIC) && uacCredUi);
			const localfido::SignInPolicy policy{ rdp, credUi, active };
			const auto mode = policy.Mode(scenario, flags, remote, uacHost);
			Require((mode != localfido::SignInMode::Unhandled) == handled &&
				localfido::FilterProviders(mode, ours, providers, allowed, 2) == S_OK, "unexpected filtering scope");
			for (int index = 0; index < 2; ++index)
			{
				const bool originallyAllowed = (mask & (1 << index)) != 0;
				const bool expected = originallyAllowed && (!handled || ((index == position) == active));
				Require((allowed[index] != FALSE) == expected, "Filter changed a previous denial or selected the wrong provider");
			}
		}
	}

	void WriteVault(const std::filesystem::path& path, const json& vault)
	{
		auto data = vault.dump();
		DATA_BLOB input{ static_cast<DWORD>(data.size()), reinterpret_cast<BYTE*>(data.data()) }, encrypted{};
		Require(CryptProtectData(&input, nullptr, nullptr, nullptr, nullptr,
			CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &encrypted) == TRUE, "could not protect test vault");
		std::ofstream file(path, std::ios::binary);
		file.write(reinterpret_cast<const char*>(encrypted.pbData), encrypted.cbData);
		LocalFree(encrypted.pbData);
		file.close();
		Require(file.good(), "could not write test vault");
	}

	struct TestBroker
	{
		BrokerService service;
		std::wstring pipeName;
		HANDLE ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
		HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
		DWORD result = ERROR_IO_PENDING;
		std::thread worker;

		TestBroker(const std::filesystem::path& path, const std::wstring& id) :
			service(path.wstring()), pipeName(L"\\\\.\\pipe\\" + id)
		{
			Require(ready && stop, "test event creation failed");
			worker = std::thread([this] {
				result = service.Run(stop, [this] { SetEvent(ready); }, pipeName.c_str());
			});
		}
		~TestBroker()
		{
			if (worker.joinable()) Stop();
			CloseHandle(ready);
			CloseHandle(stop);
		}
		void Stop()
		{
			SetEvent(stop);
			worker.join();
		}
		HANDLE Connect()
		{
			Require(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "Broker did not signal readiness");
			Require(WaitNamedPipeW(pipeName.c_str(), 3000), "ready Broker pipe is unavailable");
			const auto pipe = CreateFileW(pipeName.c_str(), localfido::kPipeClientAccess, 0, nullptr, OPEN_EXISTING,
				FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
			Require(pipe != INVALID_HANDLE_VALUE, "could not open test pipe");
			return pipe;
		}
		json Call(json request)
		{
			request["version"] = localfido::kBrokerProtocolVersion;
			auto data = request.dump();
			const auto pipe = Connect();
			struct ClosePipe { HANDLE pipe; ~ClosePipe() { CloseHandle(pipe); } } close{ pipe };
			DWORD mode = PIPE_READMODE_MESSAGE;
			Require(SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr), "could not set pipe message mode");
			DWORD count = 0;
			Require(localfido::TransferBrokerMessage(pipe, data.data(), static_cast<DWORD>(data.size()), count, true) &&
				count == data.size(), "could not send Broker request");
			std::vector<char> buffer(localfido::kMaxBrokerMessageBytes);
			Require(localfido::TransferBrokerMessage(pipe, buffer.data(), static_cast<DWORD>(buffer.size()), count, false),
				"could not receive Broker response");
			char acknowledgement = 1;
			DWORD sent = 0;
			Require(localfido::TransferBrokerMessage(pipe, &acknowledgement, 1, sent, true) && sent == 1, "Broker ack failed");
			return json::parse(buffer.begin(), buffer.begin() + count);
		}
	};

	json FinishRequest(Fixture& fixture, const json& challenge, uint32_t counter = 0)
	{
		fixture.assertionChallenge = challenge.at("challenge").get<std::string>();
		const auto response = fixture.Assertion(0x05, counter);
		const auto& signedData = response.assertions.front();
		json assertion = { {"credentialId", signedData.credentialid}, {"authenticatorData", signedData.authenticatordata},
			{"signature", signedData.signaturedata} };
		return { {"op", "finish_auth"}, {"sessionId", challenge.at("sessionId")},
			{"assertion", { {"clientData", response.clientdata}, {"assertions", json::array({ assertion })} }} };
	}

	void CheckManagement(TestBroker& broker, Fixture& fixture, const json& owner, const IsolatedRegistry& registry)
	{
		auto setPolicy = [&](PCWSTR name, DWORD enabled)
		{
			registry.Set(POLICY_REGISTRY_PATH, name, REG_DWORD, &enabled, sizeof(enabled));
		};
		auto change = owner;
		change["op"] = "begin_registration";
		change["label"] = "Another key";
		change.erase("password");
		auto submit = change;
		submit["password"] = testPassword;
		auto start = [&] {
			auto challenge = broker.Call({ {"op", "begin_management"}, {"change", change} });
			Require(challenge.at("enforced") && challenge.at("credentialIds").size() == 1, "management proof not scoped");
			submit["proofId"] = challenge.at("sessionId");
			submit["proof"] = FinishRequest(fixture, challenge).at("assertion");
		};
		setPolicy(L"RequireKeyForManagement", 1);
		Require(!broker.Call(submit).at("ok"), "management accepted a password alone");
		start();
		auto substitute = submit;
		substitute["label"] = "Different key";
		Require(!broker.Call(substitute).at("ok") && !broker.Call(submit).at("ok"), "changed or replayed intent accepted");
		start();
		substitute = submit;
		substitute["op"] = "prepare_policy";
		substitute["enabled"] = true;
		Require(!broker.Call(substitute).at("ok"), "registration proof used for a policy change");
		start();
		substitute = submit;
		substitute["proof"]["assertions"][0]["signature"] = "AA";
		Require(!broker.Call(substitute).at("ok") && !broker.Call(submit).at("ok"), "invalid proof remained reusable");
		start();
		const auto valid = broker.Call(submit);
		Require(valid.at("ok") && !broker.Call(submit).at("ok"), "valid management proof failed or was reusable");
		broker.Call({ {"op", "cancel_session"}, {"sessionId", valid.at("registration").at("sessionId")} });
		setPolicy(L"RequireKeyForManagement", 0);
		setPolicy(L"RequireBackupKey", 1);
		auto enable = owner;
		enable["op"] = "prepare_policy";
		enable["enabled"] = true;
		Require(!broker.Call(enable).at("ok"), "single key accepted under backup policy");
		setPolicy(L"RequireBackupKey", 0);
	}

	void CheckLifecycle(const std::filesystem::path& primary, const std::wstring& id, const IsolatedRegistry& registry)
	{
		std::wstring username, sid, computer;
		Require(localfido::GetCurrentProcessUser(username, sid) && localfido::ResolveLocalSid(sid, username, computer),
			"cannot resolve test identity");
		const auto target = Convert::ToString(sid);
		const json status = { {"op", "status"}, {"sid", target} };
		const json owner = { {"sid", target}, {"username", Convert::ToString(username)}, {"password", testPassword} };
		localfido::LocalCredentialStore store(primary.wstring());
		Fixture fixture;
		const auto credentialId = Convert::Base64URLEncode(fixture.credentialId);
		auto authenticate = [&](TestBroker& broker, uint32_t counter)
		{
			const auto challenge = broker.Call({ {"op", "begin_auth"}, {"sid", target} });
			return broker.Call(FinishRequest(fixture, challenge, counter)).at("ok").get<bool>();
		};
		auto policy = [&](TestBroker& broker, bool enabled)
		{
			auto request = owner;
			request["op"] = "prepare_policy";
			request["enabled"] = enabled;
			const auto pending = broker.Call(request);
			Require(pending.at("ok").get<bool>(), "password-authorized policy request failed");
			const auto approval = pending.at("approvalId");
			const bool elevated = localfido::IsCurrentProcessElevated();
			if (!enabled)
			{
				Require(authenticate(broker, 2), "UAC assertion failed during disable approval");
				const auto details = broker.Call({ {"op", "describe_approval"}, {"approvalId", approval} });
				if (elevated)
					Require(details.at("ok") && details.at("sid") == target && details.at("action") == "disable" &&
						details.at("credentialCount") == 1, "UAC counter update invalidated disable approval");
				else Require(!details.at("ok"), "UAC assertion granted administrator access");
				Require(broker.Call(status).at("enforced") && authenticate(broker, 3),
					"pending approval changed enforcement or blocked further authentication");
			}
			const json approve = { {"op", "approve"}, {"approvalId", approval},
				{"action", enabled ? "enable" : "disable"}, {"credentialCount", 1} };
			const auto result = broker.Call(approve);
			if (elevated)
				Require(result.at("ok").get<bool>() && !broker.Call(approve).at("ok"), "policy approval or replay protection failed");
			else
			{
				Require(!result.at("ok"), "non-administrator approved policy");
				broker.Call({ {"op", "cancel_session"}, {"sessionId", approval} });
				localfido::Vault snapshot;
				Require(store.Load(snapshot) && store.SetEnforced(snapshot, sid, enabled), "isolated policy update failed");
			}
			Require(RegistryReader::FilterEnabled() == enabled && broker.Call(status).at("enforced") == enabled,
				"policy did not persist");
		};
		{
			TestBroker broker(primary, id);
			const auto stalled = broker.Connect();
			auto progress = std::async(std::launch::async, [&] { return broker.Call(status); });
			const bool independent = progress.wait_for(std::chrono::seconds(3)) == std::future_status::ready;
			CloseHandle(stalled);
			Require(independent && progress.get().at("ok"), "one silent client blocked Broker traffic");
			auto request = owner;
			request["op"] = "begin_registration";
			request["label"] = "Backup";
			auto rejected = request;
			rejected["password"] = "incorrect";
			Require(!broker.Call(rejected).at("ok"), "registration accepted an incorrect password");
			for (const auto& field : { "sid", "username", "password" })
			{
				rejected = request;
				rejected[field] = request.at(field).get<std::string>() + std::string("\0tail", 5);
				Require(!broker.Call(rejected).at("ok"), "embedded NUL accepted in management identity");
				rejected[field] = json::array();
				Require(!broker.Call(rejected).at("ok"), "management accepted untyped fields");
			}
			const auto started = broker.Call(request);
			if (!started.at("ok").get<bool>()) throw std::runtime_error("registration failed: " + started.value("error", ""));
			const auto& registration = started.at("registration");
			fixture.rpId = registration.at("rpId").get<std::string>();
			fixture.origin = registration.at("origin").get<std::string>();
			fixture.registrationChallenge = registration.at("challenge").get<std::string>();
			const auto client = ClientData("webauthn.create", fixture.registrationChallenge, fixture.origin);
			const json commit = { {"op", "commit_registration"}, {"sessionId", registration.at("sessionId")},
				{"attestationObject", fixture.AttestationObject(0x45, Attestation::Self)},
				{"clientDataJson", Convert::Base64URLEncode(std::vector<unsigned char>(client.begin(), client.end()))} };
			Require(broker.Call(commit).at("ok").get<bool>() && !broker.Call(commit).at("ok"), "registration commit or replay check failed");
			const auto enrolled = broker.Call(status);
			Require(enrolled.at("found") && !enrolled.at("enforced") && enrolled.at("credentials").at(0).at("credentialId") == credentialId,
				"enrolled credential not found");
			CheckManagement(broker, fixture, owner, registry);
			const auto stale = broker.Call({ {"op", "begin_test"}, {"sid", target},
				{"credentialId", credentialId}, {"requestApproval", true} }).at("approvalId");
			policy(broker, true);
			Require(authenticate(broker, 1), "counter update failed");
			Require(!broker.Call({ {"op", "approve"}, {"approvalId", stale}, {"action", "test"}, {"credentialCount", 1} }).at("ok"),
				"counter update revived an approval invalidated by a policy change");
			Require(store.ValidateMaintenance() != ERROR_SUCCESS, "maintenance allowed with active policy");
		}
		{
			TestBroker broker(primary, id);
			const auto restored = broker.Call(status);
			Require(restored.at("enforced") && restored.at("credentials").at(0).at("signCount") == 1,
				"restart lost enforcement or counter");
			Require(!authenticate(broker, 1), "reused counter accepted after restart");
			auto removal = owner;
			removal["op"] = "remove_with_password";
			removal["credentialId"] = credentialId;
			Require(!broker.Call(removal).at("ok"), "Broker removed the last protected key");
			policy(broker, false);
			Require(broker.Call(status).at("credentials").at(0).at("signCount") == 3, "disable approval lost the latest counter");
			Require(broker.Call(removal).at("ok").get<bool>() && broker.Call(status).at("credentials").empty(),
				"password-authorized removal failed");
			Require(store.ValidateMaintenance() == ERROR_SUCCESS, "maintenance blocked after disabling enforcement");
		}
		TestBroker restarted(primary, id);
		Require(restarted.Call(status).at("credentials").empty(), "removed key returned after restart");
	}

	void CheckVaultCapacity(const std::filesystem::path& path, const json& fullAccountVault)
	{
		auto data = fullAccountVault;
		data["revision"] = 0;
		auto account = data.at("accounts").front();
		data["accounts"].clear();
		account["enforced"] = false;
		const std::string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef";
		for (size_t index = 0; index < alphabet.size(); ++index)
		{
			account["sid"] = "S-1-5-21-1-2-3-" + std::to_string(1000 + index);
			for (auto& record : account["credentials"])
			{
				record["credentialId"].get_ref<std::string&>().at(12) = alphabet[index];
				record["createdAt"] = "";
			}
			data["accounts"].push_back(account);
		}
		WriteVault(path, data);
		localfido::LocalCredentialStore store(path.wstring()), backup(path.wstring() + L".bak");
		localfido::Vault snapshot, original;
		Require(store.Load(snapshot) && store.Save(snapshot) && snapshot.revision == 1 &&
			backup.Load(original) && original.revision == 0, "valid large vault did not survive an update");
		const auto initialSize = data.dump().size();
		Require(initialSize < localfido::kMaximumVaultBytes, "invalid capacity fixture");
		auto padding = localfido::kMaximumVaultBytes - initialSize;
		for (auto& item : snapshot.accounts)
		{
			for (auto& record : item.credentials)
			{
				const auto escaped = (std::min)(padding / 6, localfido::kMaximumTimestampBytes);
				record.createdAt.assign(escaped, '\x01');
				padding -= escaped * 6;
				const auto plain = (std::min)(padding, localfido::kMaximumTimestampBytes - escaped);
				record.createdAt.append(plain, 'x');
				padding -= plain;
			}
		}
		Require(!padding, "capacity fixture did not reach the plaintext boundary");
		DWORD error = ERROR_SUCCESS;
		Require(!store.Save(snapshot, &error) && error == ERROR_FILE_TOO_LARGE, "oversized DPAPI output accepted");
		snapshot.accounts.back().credentials.back().createdAt = "x";
		Require(!store.Save(snapshot, &error) && error == ERROR_FILE_TOO_LARGE, "oversized plaintext accepted");
		Require(store.Load(snapshot) && snapshot.revision == 1 && backup.Load(original) && original.revision == 0,
			"rejected update replaced the primary or backup");
	}

	void CheckBroker(const std::filesystem::path& primary, const std::wstring& id, const json& emptyVault)
	{
		std::wstring username, sid, computer;
		Require(localfido::GetCurrentProcessUser(username, sid) && localfido::ResolveLocalSid(sid, username, computer),
			"Broker integration test requires a local Windows account");
		const auto target = Convert::ToString(sid);
		const json status = { {"op", "status"}, {"sid", target} };
		const json begin = { {"op", "begin_auth"}, {"sid", target} };
		Fixture fixture;
		fixture.rpId = emptyVault.at("rpId").get<std::string>();
		fixture.origin = "https://" + fixture.rpId;
		fixture.credentialId.resize(localfido::kMaximumCredentialIdBytes);
		auto vault = emptyVault;
		json credentials = json::array();
		const auto publicKey = Convert::Base64URLEncode(CoseKey(fixture.key));
		for (size_t index = 0; index < localfido::kMaximumCredentialsPerAccount; ++index)
		{
			fixture.credentialId.front() = static_cast<unsigned char>(index);
			credentials.push_back({ {"credentialId", Convert::Base64URLEncode(fixture.credentialId)}, {"cosePublicKey", publicKey},
				{"algorithm", -7}, {"aaguid", Convert::Base64URLEncode(std::vector<unsigned char>(16, 1))},
				{"label", std::string(localfido::kMaximumLabelBytes, '"')},
				{"createdAt", std::string(localfido::kMaximumTimestampBytes, '\x01')}, {"signCount", 0} });
		}
		vault["accounts"].push_back({ {"sid", target}, {"username", Convert::ToString(username)},
			{"enforced", true}, {"credentials", credentials} });
		const auto selectedId = credentials.back().at("credentialId");
		const json test = { {"op", "begin_test"}, {"sid", target}, {"credentialId", selectedId} };
		localfido::LocalCredentialStore store(primary.wstring());
		{
			TestBroker broker(primary, id);
			const auto missing = broker.Call(status);
			Require(missing.at("ok") && !missing.at("found") && !missing.at("enforced"), "absent account misreported");
			TestBroker collision(primary, id);
			collision.Stop();
			Require(collision.result != ERROR_SUCCESS && WaitForSingleObject(collision.ready, 0) == WAIT_TIMEOUT,
				"startup reported ready when the pipe was already in use");
			Require(!broker.Call(begin).at("enforced"), "empty account challenged");
			Require(!broker.Call({ {"op", "begin_auth"}, {"sid", "S-1-5-18"} }).at("ok"), "cross-SID authentication accepted");
			Require(!broker.Call({ {"op", "prepare_policy"}, {"sid", "S-1-5-18"}, {"username", "other"},
				{"password", ""}, {"enabled", false} }).at("ok"), "cross-SID policy request accepted");
			auto invalidVault = vault;
			invalidVault["accounts"][0].erase("enforced");
			WriteVault(primary, invalidVault);
			Require(!broker.Call(status).at("ok"), "missing enforcement flag reported as disabled");
			invalidVault = vault;
			auto extra = credentials.front();
			extra["credentialId"] = "AQ";
			invalidVault["accounts"][0]["credentials"].push_back(extra);
			WriteVault(primary, invalidVault);
			Require(!broker.Call(status).at("ok"), "over-capacity account accepted");
			WriteVault(primary, vault);
			Require(store.ValidateMaintenance() != ERROR_SUCCESS, "maintenance accepted an enforcing vault with disabled registry");
			localfido::Vault snapshot;
			Require(store.Load(snapshot), "maximum-size account failed to load");
			snapshot.accounts.front().credentials.resize(1);
			DWORD removalError = ERROR_SUCCESS;
			Require(!store.RemoveCredential(snapshot, sid, credentials.front().at("credentialId").get<std::string>(), &removalError) &&
				removalError == ERROR_ACCESS_DENIED && snapshot.accounts.front().credentials.size() == 1, "last protected key removed");
			const auto full = broker.Call(status);
			Require(full.at("ok") && full.at("enforced") && full.at("credentials").size() == credentials.size() &&
				full.dump().size() > 65536 && full.dump().size() <= localfido::kMaxBrokerMessageBytes,
				"maximum-size status did not fit the protocol");
			Require(RegistryReader::FilterEnabled() == true, "Broker did not publish enforced policy");
			const auto started = GetTickCount64();
			const auto challenge = broker.Call(begin);
			Require(challenge.at("credentialIds").size() == credentials.size() && challenge.at("expiresAtMs") > started &&
				challenge.at("expiresAtMs") <= GetTickCount64() + localfido::kSessionLifetimeMs, "invalid challenge lifetime or size");
			const auto finish = FinishRequest(fixture, challenge);
			const auto verified = broker.Call(finish);
			if (!verified.at("ok").get<bool>()) throw std::runtime_error("valid Broker assertion rejected: " + verified.value("error", ""));
			Require(!broker.Call(finish).at("ok"), "Broker accepted replayed assertion");
			auto selected = broker.Call(test);
			Require(selected.at("credentialIds") == json::array({ selectedId }), "test included unselected keys");
			auto wrong = FinishRequest(fixture, selected);
			wrong["assertion"]["assertions"][0]["credentialId"] = credentials.front().at("credentialId");
			Require(!broker.Call(wrong).at("ok"), "test accepted a different registered key");
			Require(!broker.Call(FinishRequest(fixture, selected)).at("ok"), "failed test did not consume the session");
			selected = broker.Call(test);
			Require(broker.Call(FinishRequest(fixture, selected)).at("ok").get<bool>(), "selected key rejected");
			auto invalid = test;
			invalid.erase("credentialId");
			Require(!broker.Call(invalid).at("ok"), "test without an explicit key accepted");
			invalid["credentialId"] = "";
			Require(!broker.Call(invalid).at("ok"), "empty key silently selected all credentials");
			invalid["credentialId"] = "unknown";
			Require(!broker.Call(invalid).at("ok"), "missing key silently fell back to any key");
			selected = broker.Call(test);
			broker.Call({ {"op", "cancel_session"}, {"sessionId", selected.at("sessionId")} });
			Require(!broker.Call(FinishRequest(fixture, selected)).at("ok"), "cancelled session still usable");
			auto racing = FinishRequest(fixture, broker.Call(test));
			auto first = std::async(std::launch::async, [&] { return broker.Call(racing).at("ok").get<bool>(); });
			const bool second = broker.Call(racing).at("ok").get<bool>();
			Require(first.get() != second, "concurrent submissions did not consume exactly one session");
			std::vector<json> sessions;
			for (int index = 0; index < 32; ++index) sessions.push_back(broker.Call(test).at("sessionId"));
			Require(!broker.Call(test).at("ok"), "caller session quota not enforced");
			for (const auto& session : sessions)
				Require(broker.Call({ {"op", "cancel_session"}, {"sessionId", session} }).at("ok").get<bool>(), "cancel failed");
			auto request = test;
			request["requestApproval"] = true;
			const auto approval = broker.Call(request).at("approvalId");
			auto details = broker.Call({ {"op", "describe_approval"}, {"approvalId", approval} });
			if (localfido::IsCurrentProcessElevated())
			{
				Require(details.at("ok") && details.at("sid") == target && details.at("action") == "test" &&
					details.at("credentialId") == selectedId, "approval lost the original user or operation");
				details["op"] = "approve";
				details["approvalId"] = approval;
				const auto approved = broker.Call(details);
				Require(broker.Call(FinishRequest(fixture, approved)).at("ok").get<bool>(), "approved test failed");
				Require(!broker.Call(details).at("ok"), "approval could be used twice");
				details["approvalId"] = broker.Call(request).at("approvalId");
				details["action"] = "disable";
				Require(!broker.Call(details).at("ok"), "approval accepted a different operation");
				details["action"] = "test";
				Require(!broker.Call(details).at("ok"), "rejected approval remained reusable");
			}
			else Require(!details.at("ok"), "non-administrator read approval details");
			const auto abandoned = broker.Call(request).at("approvalId");
			broker.Call({ {"op", "cancel_session"}, {"sessionId", abandoned} });
			Require(!broker.Call({ {"op", "describe_approval"}, {"approvalId", abandoned} }).at("ok"), "cancelled approval remained usable");
			std::ofstream(primary, std::ios::binary) << "damaged";
			Require(!broker.Call(status).at("ok") && !broker.Call(begin).at("ok"), "read failure reported as disabled");
			WriteVault(primary, vault);
			Require(broker.Call(status).at("enforced").get<bool>(), "Broker did not recover after primary restored");
			const auto idle = broker.Connect();
			const auto stopping = GetTickCount64();
			broker.Stop();
			CloseHandle(idle);
			Require(GetTickCount64() - stopping < 3000, "shutdown waited for idle clients");
			Require(broker.result == ERROR_SUCCESS, "Broker stop failed");
		}
		{
			TestBroker restarted(primary, id);
			Require(restarted.Call(status).at("credentials").size() == credentials.size(), "Broker restart lost keys");
		}
		CheckVaultCapacity(primary.parent_path() / L"capacity.dat", vault);
		WriteVault(primary, emptyVault);
	}

	void RequireRejected(BrokerService& service, const std::string& input, const char* expected)
	{
		std::string output;
		Require(!service.ProcessRequest(INVALID_HANDLE_VALUE, input, output), "malformed Broker request was accepted");
		Require(output.size() <= localfido::kMaxBrokerMessageBytes, "Broker error response exceeded protocol limit");
		const auto response = nlohmann::json::parse(output);
		Require(!response.value("ok", true), "Broker rejection omitted ok=false");
		Require(response.value("error", "").find(expected) != std::string::npos, "Broker rejection reason mismatch");
	}

	void CheckPolicyAndVault()
	{
		const std::wstring id = L"WflPolicyTest-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
		const auto directory = std::filesystem::temp_directory_path() / id;
		Require(std::filesystem::create_directory(directory), "could not create test directory");
		testDirectory = directory;
		struct Cleanup
		{
			const std::filesystem::path& directory;
			~Cleanup()
			{
				std::error_code ignored;
				std::filesystem::remove_all(directory, ignored);
			}
		} cleanup{ directory };
		const auto primary = directory / L"credentials.dat";
		const auto backup = directory / L"credentials.dat.bak";
		const std::string machineId(32, '1');
		const json emptyVault = {
			{ "schemaVersion", localfido::kSchemaVersion }, { "machineId", machineId },
			{ "rpId", "wfl-" + machineId + ".login.local" }, { "accounts", nlohmann::json::array() }
		};
		WriteVault(primary, emptyVault);
		localfido::LocalCredentialStore store(primary.wstring());
		localfido::Vault loaded;
		Require(store.Load(loaded) && loaded.machineId == machineId, "valid primary rejected");
		Require(loaded.revision == 0, "legacy vault revision missing");
		IsolatedRegistry registry;
		constexpr auto provider = L"SOFTWARE\\Microsoft\\Cryptography\\Defaults\\Provider\\Microsoft Enhanced Cryptographic Provider v1.0";
		for (const auto name : { L"Image Path", L"Type", L"Signature", L"SigInFile" })
			registry.CopyMachineValue(provider, name);
		registry.CopyMachineValue(L"SOFTWARE\\Microsoft\\Cryptography\\Defaults\\Provider Types\\Type 001", L"Name");
		registry.Redirect();
		auto updated = emptyVault;
		updated["revision"] = 1;
		WriteVault(primary, updated);
		DWORD saveError = ERROR_SUCCESS;
		Require(!store.Save(loaded, &saveError) && saveError == ERROR_REVISION_MISMATCH, "stale snapshot replaced a newer vault");
		updated["revision"] = -1;
		WriteVault(primary, updated);
		Require(!store.Load(loaded), "invalid vault revision accepted");
		WriteVault(primary, emptyVault);
		Require(!RegistryReader::FilterEnabled().has_value(), "missing policy key classified as disabled");
		Require(localfido::SignInPolicy::Read().useFido, "missing policy enabled native fallback");
		registry.CreateKey(CONFIG_REGISTRY_PATH);
		Require(!RegistryReader::FilterEnabled().has_value(), "missing policy value classified as disabled");
		Require(store.ValidateMaintenance() != ERROR_SUCCESS, "missing policy allowed maintenance");
		auto setPolicy = [&](DWORD type, DWORD value, DWORD size = sizeof(DWORD))
		{
			registry.Set(CONFIG_REGISTRY_PATH, L"enable_filter", type, &value, size);
		};
		setPolicy(REG_SZ, L'0');
		Require(!RegistryReader::FilterEnabled().has_value(), "string accepted as enforcement policy");
		setPolicy(REG_DWORD, 0, 1);
		Require(!RegistryReader::FilterEnabled().has_value(), "truncated DWORD accepted");
		setPolicy(REG_DWORD, 2);
		Require(!RegistryReader::FilterEnabled().has_value(), "invalid policy value accepted");
		Require(store.ValidateMaintenance() != ERROR_SUCCESS, "invalid policy allowed maintenance");
		setPolicy(REG_DWORD, 0);
		Require(RegistryReader::FilterEnabled() == false, "explicitly disabled policy rejected");
		Require(localfido::SignInPolicy::Read().useFido, "missing SID list enabled native fallback");
		Require(store.ValidateMaintenance() != ERROR_SUCCESS, "maintenance accepted an unknown SID policy");
		Require(!RegistryReader::AllowsPasswordOnly(L"S-1-5-18"), "missing SID policy allowed password only");
		auto setSids = [&](const wchar_t* value, DWORD bytes)
		{
			registry.Set(CONFIG_REGISTRY_PATH, ENFORCED_SIDS_REGISTRY_VALUE, REG_MULTI_SZ, value, bytes);
		};
		setSids(L"S-1-5-18\0", sizeof(L"S-1-5-18\0"));
		Require(localfido::SignInPolicy::Read().useFido, "contradictory policy enabled native fallback");
		Require(store.ValidateMaintenance() != ERROR_SUCCESS, "maintenance accepted contradictory policy");
		Require(!RegistryReader::AllowsPasswordOnly(L"S-1-5-19"), "contradictory policy allowed password only");
		setPolicy(REG_DWORD, 1);
		Require(!RegistryReader::AllowsPasswordOnly(L"S-1-5-18") && RegistryReader::AllowsPasswordOnly(L"S-1-5-19"),
			"enforced SID check did not distinguish local users");
		setSids(L"bad\0", sizeof(L"bad\0"));
		Require(!RegistryReader::AllowsPasswordOnly(L"S-1-5-19"), "malformed SID allowed password only");
		setSids(L"S-1-5-18\0\0S-1-5-19\0", sizeof(L"S-1-5-18\0\0S-1-5-19\0"));
		Require(!RegistryReader::AllowsPasswordOnly(L"S-1-5-19"), "ignored hidden SID after extra terminator");
		setPolicy(REG_DWORD, 0);
		setSids(L"", sizeof(L""));
		Require(localfido::SignInPolicy::Read().useFido, "truncated SID list enabled native fallback");
		Require(store.ValidateMaintenance() != ERROR_SUCCESS, "maintenance accepted a truncated SID policy");
		setSids(L"\0", sizeof(L"\0"));
		Require(!localfido::SignInPolicy::Read().useFido, "empty MFA policy suppressed native providers");
		Require(RegistryReader::AllowsPasswordOnly(L"S-1-5-18"), "valid disabled policy rejected");
		Require(store.ValidateMaintenance() == ERROR_SUCCESS, "disabled policy blocked maintenance");
		std::filesystem::rename(primary, backup);
		Require(store.ValidateMaintenance() != ERROR_SUCCESS, "maintenance accepted a missing primary");
		std::filesystem::rename(backup, primary);
		CheckLifecycle(primary, id, registry);
		std::filesystem::remove(backup);
		WriteVault(primary, emptyVault);
		CheckBroker(primary, id, emptyVault);
		setPolicy(REG_DWORD, 1);
		Require(RegistryReader::FilterEnabled() == true, "enabled policy rejected");
		Require(store.ValidateMaintenance() != ERROR_SUCCESS, "enabled policy allowed maintenance");

		std::filesystem::rename(primary, backup);
		Require(!store.Load(loaded), "older backup accepted in place of the primary");
		TestBroker failed(primary, id);
		failed.Stop();
		Require(failed.result == ERROR_FILE_NOT_FOUND && WaitForSingleObject(failed.ready, 0) == WAIT_TIMEOUT,
			"startup reported ready without a primary");
		Require(!store.RefreshLocalAccounts() && !std::filesystem::exists(primary), "missing primary revived an older policy");
		std::ofstream(primary, std::ios::binary) << "damaged";
		Require(!store.RefreshLocalAccounts() && !store.Save(loaded), "corrupt primary accepted with valid backup");
		std::filesystem::remove(primary);
		std::filesystem::remove(backup);
		Require(!store.RefreshLocalAccounts() && !std::filesystem::exists(primary), "runtime created an empty vault");
		Require(RegistryReader::FilterEnabled() == true, "vault failure changed the Filter policy");
	}
}

bool localfido::ValidateLocalPassword(const std::wstring& username, const std::wstring& sid,
	const std::wstring& password, DWORD* error)
{
	std::wstring current, currentSid;
	const bool accepted = GetCurrentProcessUser(current, currentSid) && currentSid == sid &&
		_wcsicmp(current.c_str(), username.c_str()) == 0 && password == Convert::ToWString(testPassword);
	if (error) *error = accepted ? ERROR_SUCCESS : ERROR_LOGON_FAILURE;
	return accepted;
}

bool localfido::LocalCredentialStore::SecureDirectory(const std::wstring& directory, DWORD* error)
{
	const bool isolated = !testDirectory.empty() && testDirectory == directory;
	if (error) *error = isolated ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
	return isolated;
}

HANDLE localfido::LocalCredentialStore::CreateVaultFile(const std::wstring& path, DWORD* error)
{
	if (!SecureDirectory(std::filesystem::path(path).parent_path().wstring(), error)) return INVALID_HANDLE_VALUE;
	const auto file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
	if (error) *error = file == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
	return file;
}

int main()
{
	try
	{
		CheckFilterPolicy();
		CheckPolicyAndVault();
		BrokerService service;
		RequireRejected(service, "", "invalid request size");
		RequireRejected(service, "{", "invalid request JSON");
		RequireRejected(service, std::string(64, '[') + std::string(64, ']'), "nesting limit");
		RequireRejected(service, R"({"version":999,"op":"status"})", "unsupported Broker protocol version");
		RequireRejected(service, R"({"version":1.5,"op":"status"})", "unsupported Broker protocol version");
		RequireRejected(service, R"({"version":1,"op":"status"})", "identify pipe caller");
		RequireRejected(service, std::string(localfido::kMaxBrokerMessageBytes + 1, 'x'), "invalid request size");
		std::cout << "BrokerProtocolTests passed\n";
		return 0;
	}
	catch (const std::exception& exception)
	{
		std::cerr << "BrokerProtocolTests failed: " << exception.what() << "\n";
		return 1;
	}
}
