// Native user-array and credential lifecycle tests. No authentication or policy writes.
#include <ntstatus.h>
#define WIN32_NO_STATUS
#include "core/CProvider.h"
#include "CredentialProviderFilters.h"
#include "Localization.h"
#include "guid.h"
#include "RegistryReader.h"
#include "SignIn.h"
#include "WindowsAssertion.h"

#include <ntsecapi.h>
#include <filesystem>
#include <functional>
#include <optional>
#include <stdexcept>
#include <type_traits>
#include <wrl/client.h>

extern HRESULT CSample_CreateInstance(REFIID, void**);

namespace
{
	using Microsoft::WRL::ComPtr;
	struct Ceremony
	{
		bool begin = true, finish = true, enforced = true;
		HRESULT sign = S_OK;
		int started = 0, asserted = 0, verified = 0, cancelled = 0;
		std::wstring sid;
		std::function<void()> duringPrompt;
	} ceremony;

	HRESULT SetScenario(ICredentialProvider* provider, CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, DWORD flags = 0);

	void Check(bool ok, const char* message)
	{
		if (!ok) throw std::runtime_error(message);
	}

	struct User : ICredentialProviderUser
	{
		ULONG references = 1;
		std::wstring sid;
		GUID provider = Identity_LocalUserProvider;
		HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** value) override
		{
			if (!value) return E_INVALIDARG;
			*value = nullptr;
			if (iid != IID_IUnknown && iid != __uuidof(ICredentialProviderUser)) return E_NOINTERFACE;
			*value = static_cast<ICredentialProviderUser*>(this);
			AddRef();
			return S_OK;
		}
		ULONG STDMETHODCALLTYPE AddRef() override { return ++references; }
		ULONG STDMETHODCALLTYPE Release() override { return --references; }
		HRESULT STDMETHODCALLTYPE GetSid(PWSTR* value) override { return SHStrDupW(sid.c_str(), value); }
		HRESULT STDMETHODCALLTYPE GetProviderID(GUID* value) override { *value = provider; return S_OK; }
		HRESULT STDMETHODCALLTYPE GetStringValue(REFPROPERTYKEY, PWSTR*) override { return E_NOTIMPL; }
		HRESULT STDMETHODCALLTYPE GetValue(REFPROPERTYKEY, PROPVARIANT*) override { return E_NOTIMPL; }
	};

	struct UserArray : ICredentialProviderUserArray
	{
		ULONG references = 1;
		std::vector<User*> users;
		CREDENTIAL_PROVIDER_ACCOUNT_OPTIONS options = CPAO_NONE;
		HRESULT countStatus = S_OK;
		HRESULT optionsStatus = S_OK;
		DWORD failAt = MAXDWORD;
		HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** value) override
		{
			if (!value) return E_INVALIDARG;
			*value = nullptr;
			if (iid != IID_IUnknown && iid != __uuidof(ICredentialProviderUserArray)) return E_NOINTERFACE;
			*value = static_cast<ICredentialProviderUserArray*>(this);
			AddRef();
			return S_OK;
		}
		ULONG STDMETHODCALLTYPE AddRef() override { return ++references; }
		ULONG STDMETHODCALLTYPE Release() override { return --references; }
		HRESULT STDMETHODCALLTYPE SetProviderFilter(REFGUID) override { return E_NOTIMPL; }
		HRESULT STDMETHODCALLTYPE GetAccountOptions(CREDENTIAL_PROVIDER_ACCOUNT_OPTIONS* value) override
		{ *value = options; return optionsStatus; }
		HRESULT STDMETHODCALLTYPE GetCount(DWORD* value) override
		{ *value = static_cast<DWORD>(users.size()); return countStatus; }
		HRESULT STDMETHODCALLTYPE GetAt(DWORD index, ICredentialProviderUser** value) override
		{
			*value = nullptr;
			if (index == failAt) return E_FAIL;
			if (index >= users.size()) return E_INVALIDARG;
			*value = users[index];
			(*value)->AddRef();
			return S_OK;
		}
	};

	std::wstring Text(ICredentialProviderCredential* credential, DWORD field)
	{
		PWSTR value = nullptr;
		Check(SUCCEEDED(credential->GetStringValue(field, &value)), "read field failed");
		std::wstring result(value);
		CoTaskMemFree(value);
		return result;
	}

	void CheckState(ICredentialProviderCredential* credential, DWORD field,
		CREDENTIAL_PROVIDER_FIELD_STATE state, CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE interactive)
	{
		CREDENTIAL_PROVIDER_FIELD_STATE actualState;
		CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE actualInteractive;
		Check(SUCCEEDED(credential->GetFieldState(field, &actualState, &actualInteractive)), "read state failed");
		Check(state == actualState && interactive == actualInteractive, "unexpected native field state/focus");
	}

	void CheckSid(ICredentialProviderCredential* credential, PCWSTR expected)
	{
		ComPtr<ICredentialProviderCredential2> v2;
		Check(SUCCEEDED(credential->QueryInterface(IID_PPV_ARGS(&v2))), "missing V2 credential interface");
		PWSTR sid = nullptr;
		const HRESULT status = v2->GetUserSid(&sid);
		const bool matches = expected ? (status == S_OK && sid && wcscmp(sid, expected) == 0) :
			(status == S_FALSE && !sid);
		CoTaskMemFree(sid);
		Check(matches, "incorrect native user SID");
		Check(v2->GetUserSid(nullptr) == E_INVALIDARG, "null SID output accepted");
		ComPtr<IConnectableCredentialProviderCredential> connectable;
		Check(SUCCEEDED(v2.As(&connectable)), "V2 lost connectable interface");
		ComPtr<IUnknown> first, second;
		Check(SUCCEEDED(v2.As(&first)) && SUCCEEDED(connectable.As(&second)) && first == second,
			"credential interfaces have different COM identities");
	}

	void CheckCount(ICredentialProvider* provider, DWORD expected)
	{
		DWORD count = MAXDWORD, selected = 0;
		BOOL automatic = TRUE;
		Check(SUCCEEDED(provider->GetCredentialCount(&count, &selected, &automatic)), "enumeration failed");
		Check(count == expected && selected == CREDENTIAL_PROVIDER_NO_DEFAULT && !automatic,
			"wrong count or provider forced a default user");
	}

	void CheckNoSerialization(ICredentialProviderCredential* credential, HRESULT expected = S_OK)
	{
		CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE response;
		CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION serialization{};
		PWSTR text = nullptr;
		CREDENTIAL_PROVIDER_STATUS_ICON icon;
		Check(credential->GetSerialization(&response, &serialization, &text, &icon) == expected,
			"unexpected serialization status");
		Check(response == CPGSR_NO_CREDENTIAL_NOT_FINISHED && !serialization.rgbSerialization && !text,
			"unauthenticated/stale credential serialized");
	}

	void TestIndependentCredentials()
	{
		auto settings = std::make_shared<Configuration>();
		settings->provider.scenario = CPUS_LOGON;
		CCredential alice(settings), bob(settings), other(settings);
		Check(SUCCEEDED(alice.Initialize(L"alice", L"S-1-5-21-1-2-3-1001")), "initialize alice failed");
		Check(SUCCEEDED(bob.Initialize(L"bob", L"S-1-5-21-1-2-3-1002")), "initialize bob failed");
		Check(SUCCEEDED(other.Initialize()), "initialize other failed");
		auto a = static_cast<IConnectableCredentialProviderCredential*>(&alice);
		auto b = static_cast<IConnectableCredentialProviderCredential*>(&bob);
		auto o = static_cast<IConnectableCredentialProviderCredential*>(&other);
		CheckSid(a, L"S-1-5-21-1-2-3-1001");
		CheckSid(b, L"S-1-5-21-1-2-3-1002");
		CheckSid(o, nullptr);
		CheckState(a, FID_USERNAME, CPFS_HIDDEN, CPFIS_NONE);
		CheckState(a, FID_PASSWORD, CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_FOCUSED);
		CheckState(o, FID_USERNAME, CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_FOCUSED);
		CheckState(a, FID_LARGE_TEXT, CPFS_HIDDEN, CPFIS_NONE);
		Check(Text(a, FID_SMALL_TEXT).empty(), "bound-user tile shows an initial prompt");
		Check(Text(o, FID_SMALL_TEXT).empty(), "other-user tile shows an initial prompt");
		Check(alice.SetStringValue(FID_USERNAME, L"bob") == E_ACCESSDENIED, "bound identity was editable");
		for (const auto field : { FID_PASSWORD, FID_FIDO_PIN, FID_NEW_PASS_1, FID_NEW_PASS_2 })
		{
			Check(SUCCEEDED(alice.SetStringValue(field, L"alice-secret")), "set alice secret failed");
			Check(Text(b, field).empty(), "secret crossed user cards");
			Check(SUCCEEDED(bob.SetStringValue(field, L"bob-secret")), "set bob secret failed");
		}
		Check(SUCCEEDED(alice.SetDeselected()), "deselect failed");
		for (const auto field : { FID_PASSWORD, FID_FIDO_PIN, FID_NEW_PASS_1, FID_NEW_PASS_2 })
		{
			Check(Text(a, field).empty(), "deselection retained a secret");
			Check(Text(b, field) == L"bob-secret", "reset crossed user cards");
		}
		Check(alice.Connect(nullptr) == E_INVALIDARG, "internal password survived deselection");
		CheckNoSerialization(a);
		Check(SUCCEEDED(bob.Disconnect()), "disconnect failed");
		Check(bob.Connect(nullptr) == E_INVALIDARG, "disconnect retained internal password");
		PWSTR statusText = nullptr;
		CREDENTIAL_PROVIDER_STATUS_ICON icon;
		Check(SUCCEEDED(alice.ReportResult(STATUS_PASSWORD_EXPIRED, STATUS_SUCCESS, &statusText, &icon)),
			"password expiry callback failed");
		CoTaskMemFree(statusText);
		CheckState(a, FID_NEW_PASS_1, CPFS_HIDDEN, CPFIS_NONE);
		CheckState(b, FID_PASSWORD, CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_FOCUSED);
		DWORD adjacent = 0;
		Check(SUCCEEDED(alice.GetSubmitButtonValue(FID_SUBMIT_BUTTON, &adjacent)) && adjacent == FID_PASSWORD,
			"unverified expiry exposed password change");
		Check(alice.Connect(nullptr) == E_INVALIDARG, "unverified expiry granted change authorization");
		alice.SetDeselected();
		CheckState(a, FID_PASSWORD, CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_FOCUSED);
		other.SetStringValue(FID_USERNAME, L"alice");
		other.SetStringValue(FID_PASSWORD, L"secret");
		other.SetStringValue(FID_FIDO_PIN, L"1234");
		other.SetStringValue(FID_USERNAME, L"bob");
		Check(Text(o, FID_PASSWORD).empty() && Text(o, FID_FIDO_PIN).empty(), "username edit retained secrets");
		Check(other.Connect(nullptr) == E_INVALIDARG, "username edit retained internal password");
		CheckNoSerialization(o);
		other.SetStringValue(FID_USERNAME, L"DOMAIN\\user");
		other.SetStringValue(FID_PASSWORD, L"not-a-password");
		Check(FAILED(other.Connect(nullptr)) && Text(o, FID_SMALL_TEXT) == UiText(UiTextId::LocalAccountsOnly),
			"other-user entry accepted a domain account");
	}
}

void TestProviderEnumeration()
{
	TestIndependentCredentials();
	User local, connected, missing;
	std::wstring username, computer;
	Check(localfido::GetCurrentProcessUser(username, local.sid) &&
		localfido::ResolveLocalSid(local.sid, username, computer), "test requires a local Windows account");
	connected.sid = local.sid;
	connected.provider = GUID_NULL;
	missing.sid = L"S-1-5-21-1-2-3-4294967294";
	UserArray array, empty;
	array.users = { &local, &connected, &missing, &local };
	ComPtr<ICredentialProvider> provider;
	Check(SUCCEEDED(CSample_CreateInstance(IID_PPV_ARGS(&provider))), "create provider failed");
	ComPtr<ICredentialProviderSetUserArray> receiver;
	Check(SUCCEEDED(provider.As(&receiver)), "missing user-array interface");
	Check(SUCCEEDED(SetScenario(provider.Get(), CPUS_LOGON)), "local logon rejected");
	CheckCount(provider.Get(), localfido::RemoteSession() ? 1 : 0);
	Check(SUCCEEDED(receiver->SetUserArray(&array)) && array.references == 2, "user array was not retained");
	CheckCount(provider.Get(), 1);
	CheckCount(provider.Get(), 1);
	Check(local.references == 1 && connected.references == 1 && missing.references == 1, "user reference leaked");
	ComPtr<ICredentialProviderCredential> credential;
	Check(SUCCEEDED(provider->GetCredentialAt(0, &credential)), "missing user credential");
	CheckSid(credential.Get(), local.sid.c_str());
	ComPtr<ICredentialProviderCredential> invalid;
	Check(provider->GetCredentialAt(1, &invalid) == E_INVALIDARG && !invalid, "invalid index accepted");
	for (const auto field : { FID_LOGO, FID_PROVIDER_LABEL })
	{
		CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR* descriptor = nullptr;
		Check(SUCCEEDED(provider->GetFieldDescriptorAt(field, &descriptor)), "descriptor copy failed");
		Check(descriptor->guidFieldType == (field == FID_LOGO ? CPFG_CREDENTIAL_PROVIDER_LOGO : CPFG_CREDENTIAL_PROVIDER_LABEL),
			"native logo/label GUID lost during copying");
		CoTaskMemFree(descriptor->pszLabel);
		CoTaskMemFree(descriptor);
	}
	Check(Text(credential.Get(), FID_PROVIDER_LABEL) == UiText(UiTextId::ProviderLabel), "provider label missing");
	credential->SetStringValue(FID_PASSWORD, L"discard-me");
	Check(SUCCEEDED(receiver->SetUserArray(&empty)) && array.references == 1, "old array reference leaked");
	CheckCount(provider.Get(), 0);
	Check(Text(credential.Get(), FID_PASSWORD).empty(), "retired card retained password");
	Check(credential->SetStringValue(FID_PASSWORD, L"new") == E_UNEXPECTED, "retired card accepted input");
	CheckNoSerialization(credential.Get(), E_UNEXPECTED);
	ComPtr<IConnectableCredentialProviderCredential> old;
	credential.As(&old);
	Check(old->Connect(nullptr) == E_UNEXPECTED, "retired card could authenticate");
	for (auto options : { CPAO_NONE, CPAO_EMPTY_CONNECTED, CPAO_EMPTY_LOCAL,
		static_cast<CREDENTIAL_PROVIDER_ACCOUNT_OPTIONS>(CPAO_EMPTY_LOCAL | CPAO_EMPTY_CONNECTED) })
	{
		empty.options = options;
		receiver->SetUserArray(&empty);
		CheckCount(provider.Get(), (options & CPAO_EMPTY_LOCAL) ? 1 : 0);
		if (options & CPAO_EMPTY_LOCAL)
		{
			ComPtr<ICredentialProviderCredential> other;
			Check(SUCCEEDED(provider->GetCredentialAt(0, &other)), "other-user missing");
			CheckSid(other.Get(), nullptr);
			CheckState(other.Get(), FID_USERNAME, CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_FOCUSED);
		}
	}
	array.options = CPAO_EMPTY_LOCAL;
	receiver->SetUserArray(&array);
	CheckCount(provider.Get(), 2);
	array.failAt = 1;
	receiver->SetUserArray(&array);
	DWORD count = 55, selected = 0;
	BOOL automatic = TRUE;
	Check(FAILED(provider->GetCredentialCount(&count, &selected, &automatic)) && count == 0,
		"failed enumeration exposed a partial list");
	array.failAt = MAXDWORD;
	CheckCount(provider.Get(), 2);
	array.optionsStatus = E_FAIL;
	receiver->SetUserArray(&array);
	Check(FAILED(provider->GetCredentialCount(&count, &selected, &automatic)) && count == 0,
		"failed policy read exposed credentials");
	array.optionsStatus = S_OK;
	array.countStatus = E_FAIL;
	receiver->SetUserArray(&array);
	Check(FAILED(provider->GetCredentialCount(&count, &selected, &automatic)) && count == 0,
		"failed user count exposed credentials");
	array.countStatus = S_OK;
	Check(SUCCEEDED(SetScenario(provider.Get(), CPUS_UNLOCK_WORKSTATION)), "unlock rejected");
	CheckCount(provider.Get(), 2);
	Check(provider->SetUsageScenario(CPUS_CREDUI, CREDUIWIN_GENERIC) == E_NOTIMPL, "generic prompt accepted");
	Check(FAILED(provider->GetCredentialCount(&count, &selected, &automatic)) && count == 0,
		"unsupported scenario exposed credentials");
	receiver->SetUserArray(nullptr);
	Check(array.references == 1 && empty.references == 1, "array COM reference leaked");

	// Resolve a real account name against the wrong bound SID, stopping before Broker I/O.
	auto settings = std::make_shared<Configuration>();
	CCredential mismatch(settings);
	Check(SUCCEEDED(mismatch.Initialize(username.c_str(), missing.sid.c_str())), "mismatch init failed");
	mismatch.SetStringValue(FID_PASSWORD, L"not-a-password");
	Check(mismatch.Connect(nullptr) == E_ACCESSDENIED, "bound SID mismatch accepted");
	CheckNoSerialization(static_cast<IConnectableCredentialProviderCredential*>(&mismatch));
}

bool localfido::BrokerClient::BeginAuthentication(const std::wstring& sid, AuthenticationChallenge& challenge, std::wstring&)
{
	++ceremony.started;
	ceremony.sid = sid;
	challenge.enforced = ceremony.enforced;
	challenge.sessionId = "test-session";
	challenge.request.deadlineMs = GetTickCount64() + 30000;
	return ceremony.begin;
}

bool localfido::BrokerClient::FinishAuthentication(const std::string& sessionId, const FIDOSignResponse&, std::wstring&)
{
	++ceremony.verified;
	return sessionId == "test-session" && ceremony.finish;
}

void localfido::BrokerClient::CancelSession(const std::string& sessionId) noexcept
{
	if (sessionId == "test-session") ++ceremony.cancelled;
}

HRESULT localfido::WindowsAssertion(HWND, const AuthenticationChallenge&, FIDOSignResponse&, const std::function<bool()>&)
{
	++ceremony.asserted;
	if (ceremony.duringPrompt) ceremony.duringPrompt();
	return ceremony.sign;
}

namespace
{
	struct TestPolicy
	{
		std::optional<DWORD> rdp, credUi;
		std::optional<DWORD> filter = 1;
		DWORD type = REG_DWORD, bytes = sizeof(DWORD);
		std::wstring enforcedSid = L"S-1-5-18";
	};

	template<typename Test>
	HRESULT WithPolicy(const TestPolicy& policy, Test test)
	{
		const auto path = L"Software\\WindowsFidoUi-" + std::to_wstring(GetCurrentProcessId());
		HKEY root = nullptr;
		Check(RegCreateKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, nullptr, REG_OPTION_VOLATILE,
			KEY_ALL_ACCESS, nullptr, &root, nullptr) == ERROR_SUCCESS, "create test policy hive");
		struct Restore
		{
			HKEY root;
			const std::wstring& path;
			~Restore()
			{
				RegOverridePredefKey(HKEY_LOCAL_MACHINE, nullptr);
				RegCloseKey(root);
				RegDeleteTreeW(HKEY_CURRENT_USER, path.c_str());
			}
		} restore{ root, path };
		auto write = [&](PCWSTR subkey, PCWSTR name, DWORD type, const void* data, DWORD bytes)
		{
			HKEY key = nullptr;
			Check(RegCreateKeyExW(root, subkey, 0, nullptr, REG_OPTION_VOLATILE,
				KEY_SET_VALUE, nullptr, &key, nullptr) == ERROR_SUCCESS, "create test policy");
			const auto status = RegSetValueExW(key, name, 0, type, static_cast<const BYTE*>(data), bytes);
			RegCloseKey(key);
			Check(status == ERROR_SUCCESS, "write test policy");
		};
		if (policy.rdp) write(POLICY_REGISTRY_PATH, L"ProtectRdp", policy.type, &*policy.rdp, policy.bytes);
		if (policy.credUi) write(POLICY_REGISTRY_PATH, L"ProtectCredUI", policy.type, &*policy.credUi, policy.bytes);
		if (policy.filter) write(CONFIG_REGISTRY_PATH, L"enable_filter", REG_DWORD, &*policy.filter, sizeof(DWORD));
		std::wstring sids = policy.filter == 0 ? L"" : policy.enforcedSid;
		sids.push_back(L'\0');
		write(CONFIG_REGISTRY_PATH, ENFORCED_SIDS_REGISTRY_VALUE, REG_MULTI_SZ, sids.c_str(),
			static_cast<DWORD>((sids.size() + 1) * sizeof(wchar_t)));
		constexpr auto computer = L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName";
		HKEY metadata = nullptr;
		Check(RegCreateKeyExW(root, computer, 0, nullptr, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, nullptr, &metadata, nullptr)
			== ERROR_SUCCESS, "prepare computer name");
		const auto copied = RegCopyTreeW(HKEY_LOCAL_MACHINE, computer, metadata);
		RegCloseKey(metadata);
		Check(copied == ERROR_SUCCESS || copied == ERROR_FILE_NOT_FOUND, "copy computer name");
		Check(RegOverridePredefKey(HKEY_LOCAL_MACHINE, root) == ERROR_SUCCESS, "redirect CredUI policy");
		return test();
	}

	HRESULT SetScenario(ICredentialProvider* provider, CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, DWORD flags)
	{
		return WithPolicy({}, [&] { return provider->SetUsageScenario(scenario, flags); });
	}

	struct Packed
	{
		CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION value{};
		~Packed()
		{
			if (value.rgbSerialization) SecureZeroMemory(value.rgbSerialization, value.cbSerialization);
			CoTaskMemFree(value.rgbSerialization);
		}
	};

	struct Component
	{
		using CreateFactory = HRESULT (STDAPICALLTYPE*)(REFCLSID, REFIID, void**);
		using CanUnload = HRESULT (STDAPICALLTYPE*)();
		std::unique_ptr<std::remove_pointer_t<HMODULE>, decltype(&FreeLibrary)> module{ nullptr, FreeLibrary };
		CanUnload canUnload = nullptr;
		ComPtr<IClassFactory> factory;

		Component(PCWSTR file, const GUID& id)
		{
			wchar_t executable[32768]{};
			const auto length = GetModuleFileNameW(nullptr, executable, ARRAYSIZE(executable));
			Check(length && length < ARRAYSIZE(executable), "test executable path");
			const auto path = std::filesystem::path(executable).parent_path() / file;
			module.reset(LoadLibraryExW(path.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32));
			Check(module != nullptr, "build both provider DLLs before running the UI suite");
			const auto create = reinterpret_cast<CreateFactory>(GetProcAddress(module.get(), "DllGetClassObject"));
			canUnload = reinterpret_cast<CanUnload>(GetProcAddress(module.get(), "DllCanUnloadNow"));
			Check(create && canUnload && canUnload() == S_OK, "missing COM exports or unexpected reference");
			Check(create(GUID_NULL, IID_PPV_ARGS(&factory)) == CLASS_E_CLASSNOTAVAILABLE && !factory, "foreign CLSID accepted");
			Check(SUCCEEDED(create(id, IID_PPV_ARGS(&factory))) && factory && canUnload() == S_FALSE,
				"factory lifetime not reflected by DllCanUnloadNow");
		}
	};

	void TestProviderDlls(const std::wstring& username, const std::wstring& computer, ULONG package)
	{
		GUID filterId{};
		Check(SUCCEEDED(CLSIDFromString(localfido::kOurFilterClsid, &filterId)), "bad Filter GUID");
		Component filterModule(L"WindowsFidoLogonFilter.dll", filterId);
		Component providerModule(L"WindowsFidoLogonCredentialProvider.dll", CLSID_CSample);
		ComPtr<ICredentialProviderFilter> filter;
		ComPtr<ICredentialProvider> provider;
		Check(SUCCEEDED(filterModule.factory->CreateInstance(nullptr, IID_PPV_ARGS(&filter))) &&
			SUCCEEDED(providerModule.factory->CreateInstance(nullptr, IID_PPV_ARGS(&provider))), "DLL activation failed");
		filterModule.factory.Reset();
		providerModule.factory.Reset();
		Check(filterModule.canUnload() == S_FALSE && providerModule.canUnload() == S_FALSE, "live COM object not counted");
		Packed input;
		input.value.ulAuthenticationPackage = package;
		Check(SUCCEEDED(localfido::PackInteractive(computer, username, L"unused", false, input.value)), "create redirect fixture");
		struct Scenario
		{
			TestPolicy policy;
			bool rdp, credUi, active = true;
		};
		const Scenario cases[] = {
			{ {}, true, true },
			{ { 1, 1 }, true, true },
			{ { 0, {} }, false, true },
			{ { {}, 0 }, true, false },
			{ { 0, 0 }, false, false },
			{ { 2, MAXDWORD }, true, true },
			{ { L'0', L'0', 1, REG_SZ }, true, true },
			{ { 0, 0, 1, REG_BINARY }, true, true },
			{ { 0, 0, 1, REG_DWORD, 1 }, true, true },
			{ { {}, {}, std::nullopt }, true, true },
			{ { {}, {}, 2 }, true, true },
			{ { {}, {}, 0 }, true, true, false },
			{ { 1, 1, 0 }, true, true, false },
		};
		for (const auto& item : cases)
		{
			WithPolicy(item.policy, [&] {
				const auto policy = localfido::SignInPolicy::Read();
				Check(policy.protectRdp == item.rdp && policy.protectCredUI == item.credUi && policy.useFido == item.active,
					"incorrect machine policy defaults or override");
				Check(!RegistryReader::UseHostUsbForRdp() && !RegistryReader::PolicyEnabled(L"RequireBackupKey") &&
					!RegistryReader::PolicyEnabled(L"RequireKeyForManagement"), "unrelated policy default changed");
				GUID providers[] = { CLSID_CSample, GUID_NULL };
				BOOL allowed[] = { TRUE, TRUE };
				constexpr DWORD generic = CREDUIWIN_GENERIC | CREDUIWIN_CHECKBOX | CREDUIWIN_PACK_32_WOW;
				Check(SUCCEEDED(filter->Filter(CPUS_CREDUI, generic, providers, allowed, 2)) &&
					allowed[0] && allowed[1] && provider->SetUsageScenario(CPUS_CREDUI, generic) == E_NOTIMPL,
					"DLL intercepted generic CredUI");
				for (const auto scenario : { CPUS_LOGON, CPUS_UNLOCK_WORKSTATION, CPUS_CREDUI })
				{
					const DWORD flags = scenario == CPUS_CREDUI ? CREDUIWIN_IN_CRED_ONLY | CREDUIWIN_SECURE_PROMPT : 0;
					const bool applicable = scenario == CPUS_CREDUI ? item.credUi : !localfido::RemoteSession() || item.rdp;
					allowed[0] = allowed[1] = TRUE;
					Check(SUCCEEDED(filter->Filter(scenario, flags, providers, allowed, 2)) &&
						(allowed[0] != FALSE) == (!applicable || item.active) &&
						(allowed[1] != FALSE) == (!applicable || !item.active), "DLL filtered the wrong providers");
					Check(provider->SetUsageScenario(scenario, flags) == (applicable && item.active ? S_OK : E_NOTIMPL),
						"Provider disagrees with Filter policy");
				}
				Packed output;
				const auto status = filter->UpdateRemoteCredential(&input.value, &output.value);
				const bool redirect = item.active && item.rdp;
				Check(status == (redirect ? S_OK : E_NOTIMPL), "DLL remote credential policy mismatch");
				if (!redirect) Check(!output.value.rgbSerialization && !output.value.cbSerialization, "disabled remote policy returned data");
				else if (item.credUi)
				{
					Check(output.value.clsidCredentialProvider == CLSID_CSample && output.value.rgbSerialization &&
						SUCCEEDED(provider->SetSerialization(&output.value)), "DLL rejected the sanitized identity");
					CheckCount(provider.Get(), 1);
					ComPtr<ICredentialProviderCredential> tile;
					Check(SUCCEEDED(provider->GetCredentialAt(0, &tile)) && Text(tile.Get(), FID_PASSWORD).empty(),
						"DLL reused an incoming password");
				}
				return S_OK;
			});
		}
		filter.Reset();
		provider.Reset();
		Check(filterModule.canUnload() == S_OK && providerModule.canUnload() == S_OK, "DLL reference leak");
	}

	void CheckPackedIdentity(const std::wstring& username, const std::wstring& computer, ULONG package)
	{
		Packed source, redirected;
		auto& input = source.value;
		input.ulAuthenticationPackage = package;
		Check(SUCCEEDED(localfido::PackInteractive(computer, username, L"discarded-password", true, input)), "create logon input");
		const GUID provider{ 123 };
		Check(SUCCEEDED(localfido::RedirectRemoteIdentity(input, provider, redirected.value)), "remote routing failed");
		std::wstring identity;
		Check(redirected.value.clsidCredentialProvider == provider && redirected.value.ulAuthenticationPackage == package &&
			redirected.value.rgbSerialization != input.rgbSerialization &&
			SUCCEEDED(localfido::ReadIdentity(redirected.value, false, identity)) &&
			identity == computer + L"\\" + username, "remote identity or ownership changed");
		const auto& sanitized = reinterpret_cast<KERB_INTERACTIVE_LOGON*>(redirected.value.rgbSerialization)->Password;
		Check(!sanitized.Length && !sanitized.Buffer && redirected.value.cbSerialization ==
			sizeof(KERB_INTERACTIVE_UNLOCK_LOGON) + (computer.size() + username.size()) * sizeof(wchar_t),
			"remote input password was forwarded");
		const DWORD originalSize = input.cbSerialization;
		for (DWORD length = 0; length < originalSize; ++length)
		{
			input.cbSerialization = length;
			Check(FAILED(localfido::ReadIdentity(input, false, identity)) && identity.empty(), "truncated input accepted");
		}
		input.cbSerialization = originalSize;
		auto& logon = *reinterpret_cast<KERB_INTERACTIVE_LOGON*>(input.rgbSerialization);
		const auto original = logon;
		for (const auto field : { &logon.UserName, &logon.LogonDomainName, &logon.Password })
		{
			for (const ULONG_PTR offset : { ULONG_PTR{0}, ULONG_PTR{1}, ULONG_PTR{8}, ~ULONG_PTR{0} })
			{
				field->Buffer = reinterpret_cast<PWSTR>(offset);
				Check(FAILED(localfido::ReadIdentity(input, false, identity)), "invalid offset accepted");
				logon = original;
			}
			--field->Length;
			Check(FAILED(localfido::ReadIdentity(input, false, identity)), "odd string length accepted");
			logon = original;
			field->MaximumLength = 0;
			Check(FAILED(localfido::ReadIdentity(input, false, identity)), "length exceeds capacity");
			logon = original;
		}
		logon.Password.Buffer = logon.UserName.Buffer;
		Check(FAILED(localfido::ReadIdentity(input, false, identity)), "overlapping input accepted");
		logon = original;
		logon.MessageType = KerbSmartCardLogon;
		Check(FAILED(localfido::ReadIdentity(input, false, identity)), "unsupported message type accepted");
		logon = original;
		auto name = reinterpret_cast<wchar_t*>(input.rgbSerialization + reinterpret_cast<ULONG_PTR>(logon.UserName.Buffer));
		*name = L'\0';
		Check(FAILED(localfido::ReadIdentity(input, false, identity)), "embedded NUL accepted");
		struct WowInput
		{
			DWORD type;
			struct Field { USHORT length, capacity; DWORD offset; } domain, user, password;
			wchar_t text[3];
		} wow{ KerbInteractiveLogon, { 2, 2, 28 }, { 4, 4, 30 }, {}, { L'.', L'a', L'b' } };
		CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION packed{ package, GUID_NULL, sizeof(wow), reinterpret_cast<BYTE*>(&wow) };
		Check(SUCCEEDED(localfido::ReadIdentity(packed, true, identity)) && identity == L".\\ab", "WOW name rejected");
		wow.user.offset = MAXDWORD - 1;
		Check(FAILED(localfido::ReadIdentity(packed, true, identity)), "WOW offset overflow accepted");
	}

	bool Submit(ICredentialProviderCredential* tile, Packed& output)
	{
		CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE result{};
		CREDENTIAL_PROVIDER_STATUS_ICON icon{};
		PWSTR message = nullptr;
		const HRESULT status = tile->GetSerialization(&result, &output.value, &message, &icon);
		CoTaskMemFree(message);
		Check(SUCCEEDED(status), "GetSerialization failed");
		const bool finished = result == CPGSR_RETURN_CREDENTIAL_FINISHED;
		Check(finished == (output.value.rgbSerialization != nullptr && output.value.cbSerialization != 0),
			"serialization payload disagrees with callback status");
		return finished;
	}
}

void TestSignInScenarios(bool native)
{
	std::wstring username, computer, sid;
	Check(localfido::GetCurrentProcessUser(username, sid) && localfido::ResolveLocalSid(sid, username, computer), "test identity");
	ULONG package = 0;
	Check(SUCCEEDED(localfido::NegotiatePackage(package)), "Negotiate is unavailable");
	CheckPackedIdentity(username, computer, package);
	TestProviderDlls(username, computer, package);
	ComPtr<ICredentialProvider> provider;
	Check(SUCCEEDED(CSample_CreateInstance(IID_PPV_ARGS(&provider))), "create CredUI provider");
	Check(SetScenario(provider.Get(), CPUS_CREDUI) == S_OK, "CredUI not enabled by default");
	CheckCount(provider.Get(), 1);
	Check(SetScenario(provider.Get(), CPUS_CREDUI, CREDUIWIN_GENERIC) == E_NOTIMPL, "generic CredUI interception");
	Check(SUCCEEDED(SetScenario(provider.Get(), CPUS_CREDUI, CREDUIWIN_ENUMERATE_CURRENT_USER)), "current-user prompt rejected");
	CheckCount(provider.Get(), 1);
	ComPtr<ICredentialProviderCredential> current;
	Check(SUCCEEDED(provider->GetCredentialAt(0, &current)), "current-user prompt missing");
	CheckSid(current.Get(), sid.c_str());
	Check(current->SetStringValue(FID_USERNAME, L"other") == E_ACCESSDENIED, "current-user restriction lost");
	Check(SUCCEEDED(SetScenario(provider.Get(), CPUS_CREDUI, CREDUIWIN_AUTHPACKAGE_ONLY)), "CredUI package restriction rejected");
	CheckCount(provider.Get(), 0);
	CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION empty{};
	empty.ulAuthenticationPackage = package + 1;
	Check(FAILED(provider->SetSerialization(&empty)), "foreign auth package accepted");
	CheckCount(provider.Get(), 0);
	empty.ulAuthenticationPackage = package;
	Check(SUCCEEDED(provider->SetSerialization(&empty)), "Negotiate package rejected");
	CheckCount(provider.Get(), 1);
	Check(SUCCEEDED(SetScenario(provider.Get(), CPUS_CREDUI, CREDUIWIN_IN_CRED_ONLY)), "CredUI input restriction rejected");
	Check(FAILED(provider->SetSerialization(&empty)), "missing required identity accepted");
	CheckCount(provider.Get(), 0);
	Packed hint;
	hint.value.ulAuthenticationPackage = package;
	Check(SUCCEEDED(localfido::PackInteractive(computer, username, L"do-not-reuse", false, hint.value)) &&
		SUCCEEDED(provider->SetSerialization(&hint.value)), "local account hint rejected");
	CheckCount(provider.Get(), 1);
	ComPtr<ICredentialProviderCredential> tile;
	Check(SUCCEEDED(provider->GetCredentialAt(0, &tile)), "CredUI did not enumerate input");
	CheckSid(tile.Get(), sid.c_str());
	Check(Text(tile.Get(), FID_PASSWORD).empty() && Text(tile.Get(), FID_LARGE_TEXT) == username, "password reused or account hidden");
	auto settings = std::make_shared<Configuration>();
	settings->provider.scenario = CPUS_LOGON;
	settings->isRemoteSession = true;
	CCredential remote(settings);
	Check(SUCCEEDED(remote.Initialize(username.c_str(), sid.c_str())), "remote initialization failed");
	auto remoteTile = static_cast<IConnectableCredentialProviderCredential*>(&remote);
	struct Failure
	{
		bool begin;
		HRESULT sign;
		bool finish;
		UiTextId message;
	};
	const Failure failures[] = {
		{ false, S_OK, true, UiTextId::SignInVerificationUnavailable },
		{ true, E_NOTIMPL, true, UiTextId::WindowsPromptUnavailable },
		{ true, HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND), true, UiTextId::WindowsPromptUnavailable },
		{ true, E_ACCESSDENIED, true, UiTextId::WindowsKeyUnavailable },
		{ true, HRESULT_FROM_WIN32(ERROR_DEVICE_NOT_AVAILABLE), true, UiTextId::WindowsKeyUnavailable },
		{ true, HRESULT_FROM_WIN32(ERROR_CANCELLED), true, UiTextId::KeyVerificationCancelled },
		{ true, HRESULT_FROM_WIN32(ERROR_TIMEOUT), true, UiTextId::KeyVerificationExpired },
		{ true, S_OK, false, UiTextId::KeyVerificationIncomplete },
	};
	for (const auto& failure : failures)
	{
		ceremony = {};
		ceremony.begin = failure.begin;
		ceremony.sign = failure.sign;
		ceremony.finish = failure.finish;
		Check(SUCCEEDED(tile->SetStringValue(FID_PASSWORD, L"test-only")), "CredUI password entry failed");
		Packed output;
		Check(!Submit(tile.Get(), output) && ceremony.started == 1 && ceremony.sid == sid &&
			ceremony.asserted == failure.begin && ceremony.verified == !failure.finish &&
			ceremony.cancelled == failure.begin, "CredUI failed open or leaked a challenge");
		const auto remoteMessage = failure.message == UiTextId::WindowsKeyUnavailable || failure.message == UiTextId::WindowsPromptUnavailable ?
			UiTextId::RemoteKeyUnavailable : failure.message;
		const auto expected = localfido::RemoteSession() ? remoteMessage : failure.message;
		Check(Text(tile.Get(), FID_SMALL_TEXT) == UiText(expected) && Text(tile.Get(), FID_PASSWORD).empty(),
			"CredUI lost the failure reason or retained the password");
		remote.SetStringValue(FID_PASSWORD, L"test-only");
		Check(FAILED(remote.Connect(nullptr)) && ceremony.started == 2 && ceremony.cancelled == 2 * failure.begin,
			"remote verification failed open or leaked a challenge");
		CheckNoSerialization(remoteTile);
		Check(Text(remoteTile, FID_SMALL_TEXT) == UiText(remoteMessage) && Text(remoteTile, FID_PASSWORD).empty(),
			"remote failure message or password reset incorrect");
	}
	ceremony = {};
	ceremony.duringPrompt = [&] { remote.Disconnect(); };
	remote.SetStringValue(FID_PASSWORD, L"test-only");
	Check(remote.Connect(nullptr) == HRESULT_FROM_WIN32(ERROR_CANCELLED) && ceremony.cancelled == 1 &&
		!ceremony.verified, "a late Windows response authorized a disconnected credential");
	CheckNoSerialization(remoteTile);
	ceremony = {};
	ceremony.enforced = false;
	TestPolicy enforced;
	enforced.enforcedSid = sid;
	WithPolicy(enforced, [&] {
		tile->SetStringValue(FID_PASSWORD, L"test-only");
		Packed output;
		Check(!Submit(tile.Get(), output) && Text(tile.Get(), FID_SMALL_TEXT) == UiText(UiTextId::MfaPolicyUnavailable),
			"CredUI accepted a password-only decision for a protected SID");
		remote.SetStringValue(FID_PASSWORD, L"test-only");
		Check(FAILED(remote.Connect(nullptr)), "remote logon accepted a password-only decision for a protected SID");
		CheckNoSerialization(remoteTile);
		return S_OK;
	});
	WithPolicy({}, [&] {
		remote.SetStringValue(FID_PASSWORD, L"test-only");
		Check(SUCCEEDED(remote.Connect(nullptr)) && !ceremony.asserted, "unprotected local account rejected");
		return S_OK;
	});
	WithPolicy(enforced, [&] {
		CheckNoSerialization(remoteTile, E_ACCESSDENIED);
		Check(Text(remoteTile, FID_PASSWORD).empty(), "stale password authorization survived an MFA change");
		return S_OK;
	});
	Check(FAILED(provider->SetSerialization(&empty)), "bad input retained an old identity");
	CheckNoSerialization(tile.Get(), E_UNEXPECTED);
	CheckCount(provider.Get(), 0);
	remote.SetStringValue(FID_PASSWORD, L"test-only");
	ceremony = {};
	Check(SUCCEEDED(remote.Connect(nullptr)) && ceremony.asserted == 1 && ceremony.verified == 1,
		"remote sign-in skipped Windows or Broker verification");
	remote.SetStringValue(FID_PASSWORD, L"edited");
	CheckNoSerialization(static_cast<IConnectableCredentialProviderCredential*>(&remote));
	if (!native) return;
	Check(SUCCEEDED(remote.Connect(nullptr)), "remote reauthentication failed");
	Packed result;
	Check(Submit(static_cast<IConnectableCredentialProviderCredential*>(&remote), result), "verified remote user not packed");
	CheckNoSerialization(static_cast<IConnectableCredentialProviderCredential*>(&remote));
	PWSTR message = nullptr;
	CREDENTIAL_PROVIDER_STATUS_ICON icon{};
	Check(SUCCEEDED(remote.ReportResult(STATUS_PASSWORD_EXPIRED, STATUS_SUCCESS, &message, &icon)) &&
		icon == CPSI_WARNING, "verified expiry did not allow a password change");
	CoTaskMemFree(message);
	remote.SetStringValue(FID_NEW_PASS_1, L"updated");
	remote.SetStringValue(FID_NEW_PASS_2, L"updated");
	Packed changed;
	Check(Submit(static_cast<IConnectableCredentialProviderCredential*>(&remote), changed) &&
		reinterpret_cast<KERB_CHANGEPASSWORD_REQUEST*>(changed.value.rgbSerialization)->MessageType == KerbChangePasswordMessage,
		"verified password change not packed");
	for (DWORD flags : { 0ul, static_cast<DWORD>(CREDUIWIN_PACK_32_WOW) })
	{
		Check(SUCCEEDED(SetScenario(provider.Get(), CPUS_CREDUI, flags)), "CredUI usage rejected");
		CheckCount(provider.Get(), 1);
		tile.Reset();
		Check(SUCCEEDED(provider->GetCredentialAt(0, &tile)), "CredUI tile not found");
		tile->SetStringValue(FID_USERNAME, username.c_str());
		tile->SetStringValue(FID_PASSWORD, L"test-only");
		Packed packed;
		Check(Submit(tile.Get(), packed) && packed.value.ulAuthenticationPackage == package, "CredUI not packed");
		wchar_t user[257]{}, domain[257]{}, password[257]{};
		DWORD users = ARRAYSIZE(user), domains = ARRAYSIZE(domain), passwords = ARRAYSIZE(password);
		Check(CredUnPackAuthenticationBufferW(flags ? CRED_PACK_WOW_BUFFER : 0, packed.value.rgbSerialization,
			packed.value.cbSerialization, user, &users, domain, &domains, password, &passwords) &&
			std::wstring(password) == L"test-only" && (std::wstring(user) == username || std::wstring(user) == computer + L"\\" + username),
			"CredUI native/WOW round trip failed");
		SecureZeroMemory(password, sizeof(password));
		CheckNoSerialization(tile.Get());
	}
}
