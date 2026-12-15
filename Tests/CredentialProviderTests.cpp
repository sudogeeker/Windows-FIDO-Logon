// Native user-array and credential lifecycle tests. No authentication or policy writes.
#include <ntstatus.h>
#define WIN32_NO_STATUS
#include "core/CProvider.h"
#include "CredentialProviderFilters.h"
#include "IsolatedRegistry.h"
#include "Localization.h"
#include "guid.h"
#include "RegistryReader.h"
#include "SignIn.h"
#include "WindowsAssertion.h"

#include <ntsecapi.h>
#include <atomic>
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
	struct TouchGate
	{
		std::atomic<bool> waiting{ false }, released{ false }, cancelled{ false };
	};

	struct Ceremony
	{
		bool begin = true, finish = true, enforced = true;
		localfido::CredUiDesktop desktop = localfido::CredUiDesktop::Interactive;
		HRESULT sign = S_OK;
		int started = 0, asserted = 0, verified = 0, cancelled = 0;
		std::wstring sid;
		std::function<void()> duringPrompt;
		size_t devices = 1;
		bool hasPin = true;
		int usbStatus = FIDO_OK, scans = 0, selections = 0, signedUsb = 0;
		bool usbVerified = false;
		ULONGLONG lifetime = 30000;
		std::shared_ptr<TouchGate> gate;
	} ceremony;

	HRESULT SetScenario(ICredentialProvider* provider, CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, DWORD flags = 0);

	void Check(bool ok, const char* message)
	{
		if (!ok) throw std::runtime_error(message);
	}

	void PumpUntil(const std::function<bool()>& done)
	{
		const auto deadline = GetTickCount64() + 5000;
		while (!done())
		{
			Check(GetTickCount64() < deadline, "timed out waiting for the CredUI callback");
			MSG message{};
			while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE))
			{
				TranslateMessage(&message);
				DispatchMessageW(&message);
			}
			MsgWaitForMultipleObjects(0, nullptr, FALSE, 10, QS_ALLINPUT);
		}
	}

	struct ProviderEvents : ICredentialProviderEvents
	{
		ULONG references = 1;
		unsigned notifications = 0;
		DWORD thread = 0;
		UINT_PTR context = 0;
		HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** value) override
		{
			if (!value) return E_INVALIDARG;
			*value = nullptr;
			if (iid != IID_IUnknown && iid != __uuidof(ICredentialProviderEvents)) return E_NOINTERFACE;
			*value = static_cast<ICredentialProviderEvents*>(this);
			AddRef();
			return S_OK;
		}
		ULONG STDMETHODCALLTYPE AddRef() override { return ++references; }
		ULONG STDMETHODCALLTYPE Release() override { return --references; }
		HRESULT STDMETHODCALLTYPE CredentialsChanged(UINT_PTR value) override
		{
			++notifications;
			thread = GetCurrentThreadId();
			context = value;
			return S_OK;
		}
	};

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
	challenge.request.deadlineMs = GetTickCount64() + ceremony.lifetime;
	return ceremony.begin;
}

bool localfido::BrokerClient::FinishAuthentication(const std::string& sessionId, const FIDOSignResponse& response, std::wstring&)
{
	++ceremony.verified;
	ceremony.usbVerified = response.clientdata == "usb-test";
	return sessionId == "test-session" && ceremony.finish;
}

void localfido::BrokerClient::CancelSession(const std::string& sessionId) noexcept
{
	if (sessionId == "test-session") ++ceremony.cancelled;
}

localfido::CredUiDesktop localfido::CurrentCredUiDesktop() noexcept
{
	return ceremony.desktop;
}

HRESULT localfido::WindowsAssertion(HWND, const AuthenticationChallenge&, FIDOSignResponse&, const std::function<bool()>&)
{
	++ceremony.asserted;
	if (ceremony.duringPrompt) ceremony.duringPrompt();
	return ceremony.sign;
}

std::vector<FIDODevice> FIDODevice::GetDevices(const std::function<bool()>& keepGoing, uint64_t deadline)
{
	++ceremony.scans;
	if (!keepGoing() || deadline <= GetTickCount64()) return {};
	std::vector<FIDODevice> devices(ceremony.devices);
	for (auto& device : devices) device._hasPin = ceremony.hasPin;
	return devices;
}

int FIDODevice::SelectByTouch(const std::vector<FIDODevice>& devices, size_t& selected,
	const std::function<bool()>& keepGoing, uint64_t deadline)
{
	++ceremony.selections;
	if (!keepGoing() || deadline <= GetTickCount64() || devices.size() < 2) return FIDO_ERR_KEEPALIVE_CANCEL;
	selected = devices.size() - 1;
	return FIDO_OK;
}

int FIDODevice::Sign(const FIDOSignRequest& request, const std::string&, const std::string& pin,
	FIDOSignResponse& response, const std::function<bool()>& keepGoing) const
{
	++ceremony.signedUsb;
	if (!keepGoing() || request.deadlineMs <= GetTickCount64()) return FIDO_ERR_KEEPALIVE_CANCEL;
	if (pin != (_hasPin ? "1234" : "")) return FIDO_ERR_PIN_INVALID;
	response.clientdata = "usb-test";
	if (const auto gate = ceremony.gate)
	{
		gate->waiting = true;
		const auto limit = GetTickCount64() + 5000;
		while (!gate->released && keepGoing() && GetTickCount64() < limit) Sleep(5);
		gate->cancelled = !keepGoing();
		return FIDO_OK;
	}
	return ceremony.usbStatus;
}

namespace
{
	struct TestPolicy
	{
		std::optional<DWORD> rdp, credUi;
		std::optional<DWORD> filter = 1UL;
		DWORD type = REG_DWORD, bytes = sizeof(DWORD);
		std::wstring enforcedSid = L"S-1-5-18";
	};

	template<typename Test>
	HRESULT WithPolicy(const TestPolicy& policy, Test test)
	{
		IsolatedRegistry registry;
		if (policy.rdp) registry.Set(POLICY_REGISTRY_PATH, L"ProtectRdp", policy.type, &*policy.rdp, policy.bytes);
		if (policy.credUi) registry.Set(POLICY_REGISTRY_PATH, L"ProtectCredUI", policy.type, &*policy.credUi, policy.bytes);
		if (policy.filter) registry.Set(CONFIG_REGISTRY_PATH, L"enable_filter", REG_DWORD, &*policy.filter, sizeof(DWORD));
		std::wstring sids = policy.filter == 0UL ? L"" : policy.enforcedSid;
		sids.push_back(L'\0');
		registry.Set(CONFIG_REGISTRY_PATH, ENFORCED_SIDS_REGISTRY_VALUE, REG_MULTI_SZ, sids.c_str(),
			static_cast<DWORD>((sids.size() + 1) * sizeof(wchar_t)));
		registry.Redirect();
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
				for (const DWORD excluded : {
					static_cast<DWORD>(CREDUIWIN_GENERIC | CREDUIWIN_CHECKBOX | CREDUIWIN_PACK_32_WOW),
					static_cast<DWORD>(CREDUIWIN_GENERIC | CREDUIWIN_ENUMERATE_ADMINS | CREDUIWIN_SECURE_PROMPT),
					0ul,
					static_cast<DWORD>(CREDUIWIN_ENUMERATE_CURRENT_USER),
					static_cast<DWORD>(CREDUIWIN_AUTHPACKAGE_ONLY | CREDUIWIN_ENUMERATE_CURRENT_USER),
					static_cast<DWORD>(CREDUIWIN_IN_CRED_ONLY | CREDUIWIN_PACK_32_WOW) })
				{
					allowed[0] = allowed[1] = TRUE;
					Check(SUCCEEDED(filter->Filter(CPUS_CREDUI, excluded, providers, allowed, 2)) &&
						allowed[0] && allowed[1] && provider->SetUsageScenario(CPUS_CREDUI, excluded) == E_NOTIMPL,
						"DLL intercepted generic or non-UAC CredUI");
				}
				allowed[0] = allowed[1] = TRUE;
				Check(SUCCEEDED(filter->Filter(CPUS_CREDUI, CREDUIWIN_ENUMERATE_ADMINS, providers, allowed, 2)) &&
					(allowed[0] != FALSE) == (!item.credUi || item.active) &&
					(allowed[1] != FALSE) == (!item.credUi || !item.active) &&
					provider->SetUsageScenario(CPUS_CREDUI, CREDUIWIN_ENUMERATE_ADMINS) == (item.credUi && item.active ? S_OK : E_NOTIMPL),
					"DLL mishandled admin UAC CredUI");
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

	struct SubmitStatus
	{
		std::wstring text;
		CREDENTIAL_PROVIDER_STATUS_ICON icon = CPSI_NONE;
	};

	bool Submit(ICredentialProviderCredential* tile, Packed& output, SubmitStatus* feedback = nullptr)
	{
		CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE result{};
		CREDENTIAL_PROVIDER_STATUS_ICON icon{};
		PWSTR message = nullptr;
		const HRESULT status = tile->GetSerialization(&result, &output.value, &message, &icon);
		if (feedback)
		{
			feedback->text = message ? message : L"";
			feedback->icon = icon;
		}
		CoTaskMemFree(message);
		Check(SUCCEEDED(status), "GetSerialization failed");
		const bool finished = result == CPGSR_RETURN_CREDENTIAL_FINISHED;
		Check(finished == (output.value.rgbSerialization != nullptr && output.value.cbSerialization != 0),
			"serialization payload disagrees with callback status");
		return finished;
	}

	bool SubmitUsb(ICredentialProviderCredential* tile, Packed& output, SubmitStatus* feedback = nullptr)
	{
		if (Submit(tile, output, feedback)) return true;
		if (Text(tile, FID_SMALL_TEXT) != UiText(UiTextId::WaitingForKey)) return false;
		PumpUntil([&] { return Text(tile, FID_SMALL_TEXT) != UiText(UiTextId::WaitingForKey); });
		return Text(tile, FID_SMALL_TEXT) == UiText(UiTextId::KeyVerified) && Submit(tile, output, feedback);
	}

	void CheckCredUiError(ICredentialProviderCredential* tile, const SubmitStatus& feedback, UiTextId expected,
		bool allowAsyncFallback = false)
	{
		const std::wstring want = UiText(expected);
		const std::wstring inlineText = Text(tile, FID_SMALL_TEXT);
		if (!feedback.text.empty())
		{
			Check(feedback.text == want && feedback.icon == CPSI_ERROR && inlineText.empty(),
				"CredUI duplicated or altered a synchronous error message");
			CheckState(tile, FID_SMALL_TEXT, CPFS_HIDDEN, CPFIS_NONE);
			return;
		}
		Check(allowAsyncFallback && feedback.icon == CPSI_NONE && inlineText == want,
			"CredUI dropped or misplaced an error message");
		CheckState(tile, FID_SMALL_TEXT, CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_NONE);
	}

	void TestCredUiAutoSubmit(const std::wstring& username, const std::wstring& sid, bool native)
	{
		User local;
		local.sid = sid;
		UserArray users;
		users.users = { &local };
		users.options = CPAO_EMPTY_LOCAL;
		ProviderEvents events;
		ComPtr<ICredentialProvider> provider;
		ComPtr<ICredentialProviderSetUserArray> receiver;
		Check(SUCCEEDED(CSample_CreateInstance(IID_PPV_ARGS(&provider))) && SUCCEEDED(provider.As(&receiver)) &&
			SUCCEEDED(SetScenario(provider.Get(), CPUS_CREDUI, CREDUIWIN_SECURE_PROMPT)) &&
			SUCCEEDED(receiver->SetUserArray(&users)) && SUCCEEDED(provider->Advise(&events, 42)), "secure provider setup");
		CheckCount(provider.Get(), 2);
		ComPtr<ICredentialProviderCredential> tile;
		Check(SUCCEEDED(provider->GetCredentialAt(1, &tile)), "missing other-user CredUI tile");
		Packed output;
		auto start = [&](ULONGLONG lifetime = 30000) {
			ceremony = {};
			ceremony.lifetime = lifetime;
			ceremony.gate = std::make_shared<TouchGate>();
			Check(SUCCEEDED(tile->SetStringValue(FID_USERNAME, username.c_str())) &&
				SUCCEEDED(tile->SetStringValue(FID_PASSWORD, L"test-only")) && !SubmitUsb(tile.Get(), output) &&
				Text(tile.Get(), FID_SMALL_TEXT) == UiText(UiTextId::EnterPinAndTouch), "missing initial PIN prompt");
			Check(SUCCEEDED(tile->SetStringValue(FID_FIDO_PIN, L"1234")) && !Submit(tile.Get(), output), "premature USB submission");
			PumpUntil([&] { return ceremony.gate->waiting.load(); });
			CheckState(tile.Get(), FID_FIDO_PIN, CPFS_HIDDEN, CPFIS_NONE);
			CheckState(tile.Get(), FID_SUBMIT_BUTTON, CPFS_HIDDEN, CPFIS_NONE);
			Check(tile->SetStringValue(FID_FIDO_PIN, L"9999") == E_ACCESSDENIED &&
				Text(tile.Get(), FID_FIDO_PIN).empty() && !Submit(tile.Get(), output) &&
				!ceremony.verified && !events.notifications && ceremony.signedUsb == 1, "accepted a second PIN or skipped touch");
			CheckCount(provider.Get(), 2);
		};
		start();
		Check(SUCCEEDED(tile->SetDeselected()), "failed to cancel secure prompt");
		PumpUntil([&] { return ceremony.gate->cancelled.load(); });
		Check(!ceremony.verified && !events.notifications && ceremony.cancelled == 1, "cancelled USB attempted automatic approval");
		CheckCount(provider.Get(), 2);

		start(1500);
		PumpUntil([&] { return ceremony.gate->cancelled && Text(tile.Get(), FID_SMALL_TEXT) == UiText(UiTextId::KeyVerificationExpired); });
		Check(!ceremony.verified && !events.notifications && ceremony.cancelled == 1 &&
			Text(tile.Get(), FID_PASSWORD).empty(), "expired USB operation retained authorization");
		CheckCount(provider.Get(), 2);

		start();
		ceremony.finish = false;
		ceremony.gate->released = true;
		PumpUntil([&] { return Text(tile.Get(), FID_SMALL_TEXT) == UiText(UiTextId::KeyVerificationIncomplete); });
		Check(ceremony.verified == 1 && !events.notifications && Text(tile.Get(), FID_PASSWORD).empty(),
			"rejected signature attempted automatic approval");
		CheckCount(provider.Get(), 2);

		start();
		ceremony.gate->released = true;
		PumpUntil([&] { return events.notifications != 0; });
		Check(events.notifications == 1 && events.thread == GetCurrentThreadId() && events.context == 42 &&
			ceremony.verified == 1 && ceremony.usbVerified && ceremony.signedUsb == 1, "incorrect automatic submission callback");
		DWORD count = 0, selected = 0;
		BOOL automatic = FALSE;
		Check(SUCCEEDED(provider->GetCredentialCount(&count, &selected, &automatic)) && count == 2 && selected == 1 && automatic,
			"verified CredUI tile was not selected for automatic submission");
		ComPtr<ICredentialProviderCredential> other;
		Check(SUCCEEDED(provider->GetCredentialAt(0, &other)) && SUCCEEDED(other->SetSelected(&automatic)) && !automatic,
			"automatic submission escaped the verified tile");
		Check(SUCCEEDED(tile->SetSelected(&automatic)) && automatic, "verified tile did not request submission");
		CheckState(tile.Get(), FID_FIDO_PIN, CPFS_HIDDEN, CPFIS_NONE);
		if (native)
		{
			Packed verified;
			Check(Submit(tile.Get(), verified), "automatic submission did not serialize");
			CheckNoSerialization(tile.Get());
		}
		else Check(SUCCEEDED(tile->SetDeselected()), "reset verified CredUI tile");
		CheckCount(provider.Get(), 2);
		Check(ceremony.started == 1 && ceremony.verified == 1 && events.notifications == 1, "automatic submission repeated verification");
		events.notifications = 0;
		start();
		ceremony.gate->released = true;
		PumpUntil([&] { return events.notifications != 0; });
		Check(SUCCEEDED(provider->UnAdvise()) && events.references == 1, "provider event reference leaked");
		CheckCount(provider.Get(), 2);
		Check(Text(tile.Get(), FID_PASSWORD).empty() && SUCCEEDED(tile->SetSelected(&automatic)) && !automatic,
			"closing the provider retained automatic submission");
	}

	void TestSecureCredUi(const std::wstring& username, const std::wstring& sid, bool native)
	{
		auto settings = std::make_shared<Configuration>();
		settings->provider.scenario = CPUS_CREDUI;
		CCredential unflagged(settings);
		auto unflaggedTile = static_cast<IConnectableCredentialProviderCredential*>(&unflagged);
		Check(SUCCEEDED(unflagged.Initialize(username.c_str(), sid.c_str())), "unflagged CredUI initialization");
		Packed output;
		for (const auto desktop : { localfido::CredUiDesktop::Secure, localfido::CredUiDesktop::Unavailable })
		{
			ceremony = {};
			ceremony.desktop = desktop;
			ceremony.devices = 0;
			unflagged.SetStringValue(FID_PASSWORD, L"test-only");
			const bool secure = desktop == localfido::CredUiDesktop::Secure;
			SubmitStatus feedback;
			Check(!SubmitUsb(unflaggedTile, output, &feedback) && !ceremony.asserted && !ceremony.verified &&
				ceremony.cancelled == 1 && ceremony.scans == (secure ? 1 : 0),
				"unflagged secure or unknown desktop launched Windows UI or chose the wrong transport");
			CheckCredUiError(unflaggedTile, feedback,
				secure ? UiTextId::NoSecurityKeyDetected : UiTextId::WindowsPromptUnavailable, secure);
		}
		settings->provider.flags = CREDUIWIN_SECURE_PROMPT;
		CCredential credential(settings);
		auto tile = static_cast<IConnectableCredentialProviderCredential*>(&credential);
		Check(SUCCEEDED(credential.Initialize(username.c_str(), sid.c_str())), "secure CredUI initialization");
		CheckState(tile, FID_SMALL_TEXT, CPFS_HIDDEN, CPFIS_NONE);
		auto enterPassword = [&] {
			Check(SUCCEEDED(tile->SetStringValue(FID_PASSWORD, L"test-only")), "secure CredUI password entry");
		};
		auto requestPin = [&] {
			enterPassword();
			SubmitStatus pinPrompt;
			Check(!SubmitUsb(tile, output, &pinPrompt) && ceremony.scans == 1 && !ceremony.asserted && !ceremony.verified &&
				pinPrompt.text.empty() && pinPrompt.icon == CPSI_NONE &&
				Text(tile, FID_SMALL_TEXT) == UiText(UiTextId::EnterPinAndTouch), "secure prompt skipped inline PIN");
			CheckState(tile, FID_SMALL_TEXT, CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_NONE);
			CheckState(tile, FID_FIDO_PIN, CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_FOCUSED);
			Check(!Submit(tile, output) && !ceremony.signedUsb && ceremony.started == 1, "empty PIN resubmitted a key request");
		};
		auto checkFailure = [&](const SubmitStatus& feedback, UiTextId reason) {
			Check(!ceremony.asserted && ceremony.cancelled == 1 &&
				Text(tile, FID_PASSWORD).empty() && Text(tile, FID_FIDO_PIN).empty(), "secure failure retained a secret or session");
			CheckCredUiError(tile, feedback, reason, true);
			CheckState(tile, FID_PASSWORD, CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_FOCUSED);
		};
		ceremony = {};
		ceremony.devices = 0;
		enterPassword();
		SubmitStatus feedback;
		Check(!SubmitUsb(tile, output, &feedback) && !ceremony.verified && !ceremony.signedUsb, "missing key accepted");
		checkFailure(feedback, UiTextId::NoSecurityKeyDetected);
		ceremony = {};
		requestPin();
		tile->SetStringValue(FID_FIDO_PIN, L"9999");
		feedback = {};
		Check(!SubmitUsb(tile, output, &feedback) && !ceremony.verified, "wrong initial PIN reached the Broker");
		checkFailure(feedback, UiTextId::KeyVerificationFailed);
		for (const int result : { FIDO_ERR_PIN_INVALID, FIDO_ERR_KEEPALIVE_CANCEL, FIDO_ERR_USER_ACTION_TIMEOUT, FIDO_OK })
		{
			ceremony = {};
			ceremony.finish = false;
			ceremony.usbStatus = result;
			requestPin();
			tile->SetStringValue(FID_FIDO_PIN, L"1234");
			feedback = {};
			Check(!SubmitUsb(tile, output, &feedback) && ceremony.signedUsb == 1 && ceremony.verified == (result == FIDO_OK ? 1 : 0),
				"secure prompt bypassed device or Broker verification");
			checkFailure(feedback, result == FIDO_ERR_PIN_INVALID ? UiTextId::KeyVerificationFailed :
				result == FIDO_ERR_KEEPALIVE_CANCEL ? UiTextId::KeyVerificationCancelled :
				result == FIDO_OK ? UiTextId::KeyVerificationIncomplete : UiTextId::KeyVerificationExpired);
		}
		ceremony = {};
		ceremony.hasPin = false;
		ceremony.finish = false;
		enterPassword();
		feedback = {};
		Check(!SubmitUsb(tile, output, &feedback) && ceremony.usbVerified, "key with onboard verification skipped Broker");
		checkFailure(feedback, UiTextId::KeyVerificationIncomplete);

		ceremony = {};
		const auto gate = ceremony.gate = std::make_shared<TouchGate>();
		requestPin();
		tile->SetStringValue(FID_FIDO_PIN, L"1234");
		const auto started = GetTickCount64();
		Check(!Submit(tile, output) && GetTickCount64() - started < 2000 &&
			Text(tile, FID_SMALL_TEXT) == UiText(UiTextId::WaitingForKey) && Text(tile, FID_FIDO_PIN).empty(),
			"secure prompt blocked on key touch or retained PIN");
		while (!gate->waiting && GetTickCount64() - started < 3000) Sleep(5);
		Check(gate->waiting && !Submit(tile, output) && ceremony.signedUsb == 1, "repeated submit started another assertion");
		Check(SUCCEEDED(credential.Disconnect()), "disconnect while waiting for touch");
		CheckState(tile, FID_SMALL_TEXT, CPFS_HIDDEN, CPFIS_NONE);
		while (!gate->cancelled && GetTickCount64() - started < 4000) Sleep(5);
		Check(gate->cancelled && ceremony.cancelled == 1 && Text(tile, FID_PASSWORD).empty() &&
			!Submit(tile, output) && !ceremony.verified, "late USB success authorized a disconnected tile");

		ceremony = {};
		settings->isRemoteSession = settings->useHostUsb = true;
		CCredential remote(settings);
		Check(SUCCEEDED(remote.Initialize(username.c_str(), sid.c_str())), "remote secure CredUI initialization");
		auto remoteTile = static_cast<IConnectableCredentialProviderCredential*>(&remote);
		remote.SetStringValue(FID_PASSWORD, L"test-only");
		feedback = {};
		Check(!Submit(remoteTile, output, &feedback) && !ceremony.asserted && !ceremony.scans && !ceremony.verified &&
			ceremony.cancelled == 1 && Text(remoteTile, FID_PASSWORD).empty(),
			"remote secure CredUI opened a dialog or used host USB");
		CheckCredUiError(remoteTile, feedback, UiTextId::RemoteKeyUnavailable);
		ceremony = {};
		ceremony.enforced = false;
		WithPolicy({}, [&] {
			remote.SetStringValue(FID_PASSWORD, L"test-only");
			Check(SUCCEEDED(remote.Connect(nullptr)) && !ceremony.scans && !ceremony.asserted && !ceremony.verified,
				"secure desktop restrictions applied to an unenforced SID");
			return remote.Disconnect();
		});

		ceremony = {};
		ceremony.devices = 2;
		ceremony.gate = std::make_shared<TouchGate>();
		requestPin();
		tile->SetStringValue(FID_FIDO_PIN, L"1234");
		Check(!Submit(tile, output) && !ceremony.verified, "secure CredUI completed before touch");
		CheckState(tile, FID_FIDO_PIN, CPFS_HIDDEN, CPFIS_NONE);
		ceremony.gate->released = true;
		PumpUntil([&] { return Text(tile, FID_SMALL_TEXT) == UiText(UiTextId::KeyVerified); });
		if (native)
		{
			Check(Submit(tile, output), "verified secure CredUI did not pack");
			CheckNoSerialization(tile);
		}
		else Check(SUCCEEDED(credential.Disconnect()), "reset verified secure CredUI");
		Check(ceremony.selections == 1 && ceremony.signedUsb == 1 && ceremony.usbVerified && !ceremony.asserted &&
			ceremony.verified == 1, "secure CredUI did not verify the selected USB key exactly once");
		for (const auto scenario : { CPUS_LOGON, CPUS_UNLOCK_WORKSTATION })
		{
			ceremony = {};
			auto console = std::make_shared<Configuration>();
			console->provider.scenario = scenario;
			CCredential local(console);
			Check(SUCCEEDED(local.Initialize(username.c_str(), sid.c_str())), "console initialization");
			local.SetStringValue(FID_PASSWORD, L"test-only");
			Check(SUCCEEDED(local.Connect(nullptr)) && !ceremony.verified && !ceremony.signedUsb, "console skipped PIN");
			local.SetStringValue(FID_FIDO_PIN, L"1234");
			Check(SUCCEEDED(local.Connect(nullptr)) && !ceremony.asserted && ceremony.usbVerified && ceremony.verified == 1,
				"console USB verification changed");
		}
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
	TestSecureCredUi(username, sid, native);
	if (!localfido::RemoteSession()) TestCredUiAutoSubmit(username, sid, native);
	ComPtr<ICredentialProvider> provider;
	Check(SUCCEEDED(CSample_CreateInstance(IID_PPV_ARGS(&provider))), "create CredUI provider");
	for (const DWORD ignored : { 0ul, static_cast<DWORD>(CREDUIWIN_GENERIC),
		static_cast<DWORD>(CREDUIWIN_ENUMERATE_CURRENT_USER),
		static_cast<DWORD>(CREDUIWIN_AUTHPACKAGE_ONLY),
		static_cast<DWORD>(CREDUIWIN_AUTHPACKAGE_ONLY | CREDUIWIN_ENUMERATE_CURRENT_USER),
		static_cast<DWORD>(CREDUIWIN_IN_CRED_ONLY),
		static_cast<DWORD>(CREDUIWIN_PACK_32_WOW),
		static_cast<DWORD>(CREDUIWIN_GENERIC | CREDUIWIN_ENUMERATE_ADMINS | CREDUIWIN_SECURE_PROMPT) })
	{
		Check(SetScenario(provider.Get(), CPUS_CREDUI, ignored) == E_NOTIMPL, "non-UAC or generic CredUI interception");
	}
	Check(SetScenario(provider.Get(), CPUS_CREDUI, CREDUIWIN_SECURE_PROMPT) == S_OK, "secure CredUI not enabled by default");
	CheckCount(provider.Get(), 1);
	Check(SetScenario(provider.Get(), CPUS_CREDUI, CREDUIWIN_ENUMERATE_ADMINS) == S_OK, "admin UAC CredUI not enabled by default");
	CheckCount(provider.Get(), 1);
	Check(SUCCEEDED(SetScenario(provider.Get(), CPUS_CREDUI, CREDUIWIN_SECURE_PROMPT | CREDUIWIN_ENUMERATE_CURRENT_USER)), "current-user prompt rejected");
	CheckCount(provider.Get(), 1);
	ComPtr<ICredentialProviderCredential> current;
	Check(SUCCEEDED(provider->GetCredentialAt(0, &current)), "current-user prompt missing");
	CheckSid(current.Get(), sid.c_str());
	Check(current->SetStringValue(FID_USERNAME, L"other") == E_ACCESSDENIED, "current-user restriction lost");
	Check(SUCCEEDED(SetScenario(provider.Get(), CPUS_CREDUI, CREDUIWIN_SECURE_PROMPT | CREDUIWIN_AUTHPACKAGE_ONLY)), "CredUI package restriction rejected");
	CheckCount(provider.Get(), 0);
	CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION empty{};
	empty.ulAuthenticationPackage = package + 1;
	Check(FAILED(provider->SetSerialization(&empty)), "foreign auth package accepted");
	CheckCount(provider.Get(), 0);
	empty.ulAuthenticationPackage = package;
	Check(SUCCEEDED(provider->SetSerialization(&empty)), "Negotiate package rejected");
	CheckCount(provider.Get(), 1);
	const bool isAdmin = localfido::PermittedCredUiUser(CREDUIWIN_ENUMERATE_ADMINS, username, sid);
	Packed hint;
	hint.value.ulAuthenticationPackage = package;
	Check(SUCCEEDED(localfido::PackInteractive(computer, username, L"do-not-reuse", false, hint.value)), "create CredUI hint");
	if (!isAdmin)
	{
		Check(SUCCEEDED(SetScenario(provider.Get(), CPUS_CREDUI, CREDUIWIN_ENUMERATE_ADMINS | CREDUIWIN_IN_CRED_ONLY)),
			"admin UAC input restriction rejected");
		Check(provider->SetSerialization(&hint.value) == E_ACCESSDENIED, "non-admin accepted for admin UAC prompt");
	}
	const DWORD inCredFlags = (isAdmin ? CREDUIWIN_ENUMERATE_ADMINS : CREDUIWIN_SECURE_PROMPT) | CREDUIWIN_IN_CRED_ONLY;
	Check(SUCCEEDED(SetScenario(provider.Get(), CPUS_CREDUI, inCredFlags)), "CredUI input restriction rejected");
	Check(FAILED(provider->SetSerialization(&empty)), "missing required identity accepted");
	CheckCount(provider.Get(), 0);
	Check(SUCCEEDED(provider->SetSerialization(&hint.value)), "local account hint rejected");
	CheckCount(provider.Get(), 1);
	ComPtr<ICredentialProviderCredential> tile;
	Check(SUCCEEDED(provider->GetCredentialAt(0, &tile)), "CredUI did not enumerate input");
	CheckSid(tile.Get(), sid.c_str());
	CheckState(tile.Get(), FID_SMALL_TEXT, CPFS_HIDDEN, CPFIS_NONE);
	Check(Text(tile.Get(), FID_PASSWORD).empty() && Text(tile.Get(), FID_LARGE_TEXT) == username, "password reused or account hidden");
	auto interactiveSettings = std::make_shared<Configuration>();
	interactiveSettings->provider.scenario = CPUS_CREDUI;
	interactiveSettings->isRemoteSession = localfido::RemoteSession();
	CCredential interactiveCredential(interactiveSettings);
	Check(SUCCEEDED(interactiveCredential.Initialize(username.c_str(), sid.c_str())), "interactive CredUI initialization");
	ICredentialProviderCredential* webAuthnTile = isAdmin ? tile.Get() :
		static_cast<IConnectableCredentialProviderCredential*>(&interactiveCredential);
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
		Check(SUCCEEDED(webAuthnTile->SetStringValue(FID_PASSWORD, L"test-only")), "CredUI password entry failed");
		Packed output;
		SubmitStatus feedback;
		const int challenges = failure.begin ? 1 : 0;
		const int verifications = failure.begin && SUCCEEDED(failure.sign) ? 1 : 0;
		Check(!Submit(webAuthnTile, output, &feedback) && ceremony.started == 1 && ceremony.sid == sid &&
			ceremony.asserted == challenges && ceremony.verified == verifications &&
			ceremony.cancelled == challenges, "CredUI failed open or leaked a challenge");
		const auto remoteMessage = failure.message == UiTextId::WindowsKeyUnavailable || failure.message == UiTextId::WindowsPromptUnavailable ?
			UiTextId::RemoteKeyUnavailable : failure.message;
		const auto expected = localfido::RemoteSession() ? remoteMessage : failure.message;
		Check(Text(webAuthnTile, FID_PASSWORD).empty(), "CredUI retained the password after failure");
		CheckCredUiError(webAuthnTile, feedback, expected);
		remote.SetStringValue(FID_PASSWORD, L"test-only");
		Check(FAILED(remote.Connect(nullptr)) && ceremony.started == 2 && ceremony.asserted == 2 * challenges &&
			ceremony.verified == 2 * verifications && ceremony.cancelled == 2 * challenges,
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
		webAuthnTile->SetStringValue(FID_PASSWORD, L"test-only");
		Packed output;
		SubmitStatus feedback;
		Check(!Submit(webAuthnTile, output, &feedback), "CredUI accepted a password-only decision for a protected SID");
		CheckCredUiError(webAuthnTile, feedback, UiTextId::MfaPolicyUnavailable);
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
		ceremony = {};
		if (!isAdmin) ceremony.hasPin = false;
		const DWORD scenarioFlags = (isAdmin ? CREDUIWIN_ENUMERATE_ADMINS : CREDUIWIN_SECURE_PROMPT) | flags;
		Check(SUCCEEDED(SetScenario(provider.Get(), CPUS_CREDUI, scenarioFlags)), "CredUI usage rejected");
		CheckCount(provider.Get(), 1);
		tile.Reset();
		Check(SUCCEEDED(provider->GetCredentialAt(0, &tile)), "CredUI tile not found");
		if (!isAdmin && localfido::RemoteSession()) continue;
		tile->SetStringValue(FID_USERNAME, username.c_str());
		tile->SetStringValue(FID_PASSWORD, L"test-only");
		Packed packed;
		const bool finished = isAdmin ? Submit(tile.Get(), packed) : SubmitUsb(tile.Get(), packed);
		Check(finished && packed.value.ulAuthenticationPackage == package, "CredUI not packed");
		Check(ceremony.started == 1 && ceremony.verified == 1, "CredUI packing repeated or skipped verification");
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
