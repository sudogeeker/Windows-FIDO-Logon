#include "BrokerService.h"
#include "LocalFidoTypes.h"
#include "RegistryReader.h"

#include <dpapi.h>
#include <nlohmann/json.hpp>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

namespace
{
	void Require(bool value, const char* message)
	{
		if (!value) throw std::runtime_error(message);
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
		std::string emptyVault = nlohmann::json{
			{ "schemaVersion", localfido::kSchemaVersion }, { "machineId", machineId },
			{ "rpId", "wfl-" + machineId + ".login.local" }, { "accounts", nlohmann::json::array() }
		}.dump();
		DATA_BLOB input{ static_cast<DWORD>(emptyVault.size()), reinterpret_cast<BYTE*>(emptyVault.data()) }, encrypted{};
		Require(CryptProtectData(&input, nullptr, nullptr, nullptr, nullptr,
			CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &encrypted) == TRUE, "could not protect test vault");
		std::ofstream file(primary, std::ios::binary);
		file.write(reinterpret_cast<const char*>(encrypted.pbData), encrypted.cbData);
		LocalFree(encrypted.pbData);
		file.close();
		Require(file.good(), "could not write test vault");
		localfido::LocalCredentialStore store(primary.wstring());
		localfido::Vault loaded;
		Require(store.Load(loaded) && loaded.machineId == machineId, "valid primary rejected");
		std::filesystem::rename(primary, backup);
		Require(!store.Load(loaded), "older backup accepted in place of the primary");
		Require(RegCreateKeyExW(HKEY_CURRENT_USER, keyPath.c_str(), 0, nullptr, REG_OPTION_VOLATILE,
			KEY_ALL_ACCESS, nullptr, &root, nullptr) == ERROR_SUCCESS, "could not create isolated registry");
		Require(RegOverridePredefKey(HKEY_LOCAL_MACHINE, root) == ERROR_SUCCESS, "could not redirect HKLM");
		Require(!RegistryReader::FilterEnabled().has_value(), "missing policy key classified as disabled");
		Require(RegCreateKeyExW(root, CONFIG_REGISTRY_PATH, 0, nullptr, REG_OPTION_VOLATILE,
			KEY_ALL_ACCESS, nullptr, &policy, nullptr) == ERROR_SUCCESS, "could not create test policy");
		Require(!RegistryReader::FilterEnabled().has_value(), "missing policy value classified as disabled");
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
		setPolicy(REG_DWORD, 0);
		Require(RegistryReader::FilterEnabled() == false, "explicitly disabled policy rejected");
		setPolicy(REG_DWORD, 1);
		Require(RegistryReader::FilterEnabled() == true, "enabled policy rejected");

		Require(!store.RefreshLocalAccounts() && !std::filesystem::exists(primary), "missing primary revived an older policy");
		std::ofstream(primary, std::ios::binary) << "damaged";
		Require(!store.RefreshLocalAccounts() && !store.Save(loaded), "corrupt primary accepted with valid backup");
		std::filesystem::remove(primary);
		std::filesystem::remove(backup);
		Require(!store.RefreshLocalAccounts() && !std::filesystem::exists(primary), "runtime created an empty vault");
		Require(RegistryReader::FilterEnabled() == true, "vault failure changed the Filter policy");
	}
}

int main()
{
	try
	{
		CheckPolicyAndVault();
		BrokerService service;
		RequireRejected(service, "", "invalid request size");
		RequireRejected(service, "{", "invalid request JSON");
		RequireRejected(service, R"({"version":999,"op":"status"})", "unsupported Broker protocol version");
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
