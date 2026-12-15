#include "BrokerService.h"
#include "BrokerPipeIo.h"
#include "FidoTestData.h"
#include "LocalAccount.h"
#include "LocalFidoTypes.h"
#include "RegistryReader.h"
#include "../CredentialProviderFilter/FilterPolicy.h"

#include <algorithm>
#include <dpapi.h>
#include <nlohmann/json.hpp>
#include <filesystem>
#include <fstream>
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
		for (const auto scenario : { CPUS_LOGON, CPUS_UNLOCK_WORKSTATION, CPUS_CREDUI, CPUS_CHANGE_PASSWORD, CPUS_PLAP })
		for (const bool remote : { false, true })
		for (const auto policy : { std::optional<bool>{}, std::optional<bool>{ false }, std::optional<bool>{ true } })
		for (int mask = 0; mask < 4; ++mask)
		for (int position = 0; position < 2; ++position)
		{
			const GUID providers[] = { position == 0 ? ours : other, position == 1 ? ours : other };
			BOOL allowed[] = { (mask & 1) != 0, (mask & 2) != 0 };
			const bool local = !remote && (scenario == CPUS_LOGON || scenario == CPUS_UNLOCK_WORKSTATION);
			bool read = false;
			Require(localfido::FilterProviders(scenario, remote, ours, providers, allowed, 2, [&] {
				read = true;
				return policy;
			}) == S_OK && read == local, "unexpected filtering scope");
			for (int index = 0; index < 2; ++index)
			{
				const bool originallyAllowed = (mask & (1 << index)) != 0;
				const bool expected = originallyAllowed && (!local || ((index == position) == (policy != false)));
				Require(allowed[index] == expected, "Filter changed a previous denial or selected the wrong provider");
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
		json Call(json request)
		{
			request["version"] = localfido::kBrokerProtocolVersion;
			auto data = request.dump();
			Require(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "Broker did not signal readiness");
			Require(WaitNamedPipeW(pipeName.c_str(), 3000), "ready Broker pipe is unavailable");
			const auto pipe = CreateFileW(pipeName.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
				FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
			Require(pipe != INVALID_HANDLE_VALUE, "could not open test pipe");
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

	void CheckLifecycle(const std::filesystem::path& primary, const std::wstring& id)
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
		auto policy = [&](TestBroker& broker, bool enabled)
		{
			auto request = owner;
			request["op"] = "prepare_policy";
			request["enabled"] = enabled;
			const auto pending = broker.Call(request);
			Require(pending.at("ok").get<bool>(), "password-authorized policy request failed");
			const auto approval = pending.at("approvalId");
			const json approve = { {"op", "approve"}, {"approvalId", approval},
				{"action", enabled ? "enable" : "disable"}, {"credentialCount", 1} };
			const auto result = broker.Call(approve);
			if (localfido::IsCurrentProcessElevated())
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
			auto request = owner;
			request["op"] = "begin_registration";
			request["label"] = "Backup";
			auto rejected = request;
			rejected["password"] = "incorrect";
			Require(!broker.Call(rejected).at("ok"), "registration accepted an incorrect password");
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
			policy(broker, true);
			const auto challenge = broker.Call({ {"op", "begin_auth"}, {"sid", target} });
			Require(broker.Call(FinishRequest(fixture, challenge, 1)).at("ok").get<bool>(), "counter update failed");
			Require(store.ValidateMaintenance() != ERROR_SUCCESS, "maintenance allowed with active policy");
		}
		{
			TestBroker broker(primary, id);
			const auto restored = broker.Call(status);
			Require(restored.at("enforced") && restored.at("credentials").at(0).at("signCount") == 1,
				"restart lost enforcement or counter");
			const auto challenge = broker.Call({ {"op", "begin_auth"}, {"sid", target} });
			Require(!broker.Call(FinishRequest(fixture, challenge, 1)).at("ok"), "reused counter accepted after restart");
			auto removal = owner;
			removal["op"] = "remove_with_password";
			removal["credentialId"] = credentialId;
			Require(!broker.Call(removal).at("ok"), "Broker removed the last protected key");
			policy(broker, false);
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
			invalid["credentialId"] = "unknown";
			Require(!broker.Call(invalid).at("ok"), "missing key silently fell back to any key");
			selected = broker.Call(test);
			broker.Call({ {"op", "cancel_session"}, {"sessionId", selected.at("sessionId")} });
			Require(!broker.Call(FinishRequest(fixture, selected)).at("ok"), "cancelled session still usable");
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
			broker.Stop();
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
		const std::wstring keyPath = L"Software\\" + id;
		const auto directory = std::filesystem::temp_directory_path() / id;
		Require(std::filesystem::create_directory(directory), "could not create test directory");
		testDirectory = directory;
		HKEY root = nullptr, policy = nullptr;
		struct Cleanup
		{
			const std::filesystem::path& directory;
			const std::wstring& keyPath;
			HKEY& root;
			HKEY& policy;
			~Cleanup()
			{
				if (policy) RegCloseKey(policy);
				if (root)
				{
					RegOverridePredefKey(HKEY_LOCAL_MACHINE, nullptr);
					RegCloseKey(root);
					RegDeleteTreeW(HKEY_CURRENT_USER, keyPath.c_str());
				}
				std::error_code ignored;
				std::filesystem::remove_all(directory, ignored);
			}
		} cleanup{ directory, keyPath, root, policy };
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
		auto updated = emptyVault;
		updated["revision"] = 1;
		WriteVault(primary, updated);
		DWORD saveError = ERROR_SUCCESS;
		Require(!store.Save(loaded, &saveError) && saveError == ERROR_REVISION_MISMATCH, "stale snapshot replaced a newer vault");
		updated["revision"] = -1;
		WriteVault(primary, updated);
		Require(!store.Load(loaded), "invalid vault revision accepted");
		WriteVault(primary, emptyVault);
		Require(RegCreateKeyExW(HKEY_CURRENT_USER, keyPath.c_str(), 0, nullptr, REG_OPTION_VOLATILE,
			KEY_ALL_ACCESS, nullptr, &root, nullptr) == ERROR_SUCCESS, "could not create isolated registry");
		for (const auto metadata : {
			L"SOFTWARE\\Microsoft\\Cryptography\\Defaults\\Provider\\Microsoft Enhanced Cryptographic Provider v1.0",
			L"SOFTWARE\\Microsoft\\Cryptography\\Defaults\\Provider Types\\Type 001",
			L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName" })
		{
			HKEY isolated = nullptr;
			Require(RegCreateKeyExW(root, metadata, 0, nullptr, REG_OPTION_VOLATILE, KEY_ALL_ACCESS,
				nullptr, &isolated, nullptr) == ERROR_SUCCESS, "could not prepare isolated platform metadata");
			const auto copied = RegCopyTreeW(HKEY_LOCAL_MACHINE, metadata, isolated);
			RegCloseKey(isolated);
			Require(copied == ERROR_SUCCESS || copied == ERROR_FILE_NOT_FOUND, "unable to preserve platform metadata");
		}
		Require(RegOverridePredefKey(HKEY_LOCAL_MACHINE, root) == ERROR_SUCCESS, "could not redirect HKLM");
		Require(!RegistryReader::FilterEnabled().has_value(), "missing policy key classified as disabled");
		Require(RegCreateKeyExW(root, CONFIG_REGISTRY_PATH, 0, nullptr, REG_OPTION_VOLATILE,
			KEY_ALL_ACCESS, nullptr, &policy, nullptr) == ERROR_SUCCESS, "could not create test policy");
		Require(!RegistryReader::FilterEnabled().has_value(), "missing policy value classified as disabled");
		Require(store.ValidateMaintenance() != ERROR_SUCCESS, "missing policy allowed maintenance");
		auto setPolicy = [&](DWORD type, DWORD value, DWORD size = sizeof(DWORD))
		{
			Require(RegSetValueExW(policy, L"enable_filter", 0, type, reinterpret_cast<const BYTE*>(&value), size)
				== ERROR_SUCCESS, "could not set test policy");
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
		Require(store.ValidateMaintenance() != ERROR_SUCCESS, "maintenance accepted an unknown SID policy");
		auto setSids = [&](const wchar_t* value, DWORD bytes)
		{
			Require(RegSetValueExW(policy, ENFORCED_SIDS_REGISTRY_VALUE, 0, REG_MULTI_SZ,
				reinterpret_cast<const BYTE*>(value), bytes) == ERROR_SUCCESS, "could not set test SID policy");
		};
		setSids(L"S-1-5-18\0", sizeof(L"S-1-5-18\0"));
		Require(store.ValidateMaintenance() != ERROR_SUCCESS, "maintenance accepted contradictory policy");
		setSids(L"", sizeof(L""));
		Require(store.ValidateMaintenance() != ERROR_SUCCESS, "maintenance accepted a truncated SID policy");
		setSids(L"\0", sizeof(L"\0"));
		Require(store.ValidateMaintenance() == ERROR_SUCCESS, "disabled policy blocked maintenance");
		std::filesystem::rename(primary, backup);
		Require(store.ValidateMaintenance() != ERROR_SUCCESS, "maintenance accepted a missing primary");
		std::filesystem::rename(backup, primary);
		CheckLifecycle(primary, id);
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
