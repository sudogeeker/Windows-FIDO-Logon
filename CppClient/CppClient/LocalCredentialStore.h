#pragma once

#include "LocalFidoTypes.h"

#include <mutex>
#include <string>
#include <vector>

namespace localfido
{
	class LocalCredentialStore
	{
	public:
		explicit LocalCredentialStore(std::wstring path = DefaultStorePath());

		bool Load(Vault& vault, DWORD* error = nullptr);
		bool Save(Vault& vault, DWORD* error = nullptr);
		DWORD InitializeForInstall();
		DWORD ValidateMaintenance();

		bool RemoveCredential(Vault& vault, const std::wstring& sid, const std::string& credentialId, DWORD* error = nullptr);
		bool SetEnforced(Vault& vault, const std::wstring& sid, bool enforced, DWORD* error = nullptr);
		bool RefreshLocalAccounts(DWORD* error = nullptr, Vault* snapshot = nullptr);

		static bool IsSidEnforced(const std::wstring& sid);
		static std::vector<std::wstring> ReadEnforcedSids();
		static std::wstring DefaultStorePath();

	private:
		bool SynchronizeEnforcedRegistry(const Vault& vault, DWORD* error);
		bool ReadVault(Vault& vault, DWORD* error);
		bool ReadProtectedFile(const std::wstring& path, std::string& plaintext, DWORD* error);
		bool WriteProtectedFile(const std::wstring& path, const std::string& plaintext, DWORD* error);
		bool EnsureStoreDirectory(DWORD* error);
		static bool SecureDirectory(const std::wstring& directory, DWORD* error);
		static HANDLE CreateVaultFile(const std::wstring& path, DWORD* error);

		std::wstring _path;
		std::mutex _mutex;
	};
}
