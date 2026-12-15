#include "CProvider.h"

#include "SignIn.h"
#include "RegistryReader.h"
#include "scenario.h"
#include "Localization.h"

#include <set>
#include <new>



CProvider::CProvider() : _configuration(std::make_shared<Configuration>())
{
	DllAddRef();
}

CProvider::~CProvider()
{
	UnAdvise();
	ClearCredentials();
	DllRelease();
}

HRESULT CProvider::SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, DWORD flags)
{
	ClearCredentials();
	_hintSid.clear();
	_inputReady = false;
	if ((_configuration->provider.scenario == CPUS_CREDUI) != (scenario == CPUS_CREDUI)) _users.Reset();
	_configuration->provider.scenario = CPUS_INVALID;
	_configuration->isRemoteSession = localfido::RemoteSession();
	const bool uacHost = scenario == CPUS_CREDUI && localfido::UacCredUiHost();
	const auto mode = localfido::SignInPolicy::Read().Mode(scenario, flags, _configuration->isRemoteSession, uacHost);
	if (mode != localfido::SignInMode::Fido)
		return E_NOTIMPL;
	_configuration->useHostUsb = scenario != CPUS_CREDUI && _configuration->isRemoteSession && RegistryReader::UseHostUsbForRdp();
	_configuration->provider.scenario = scenario;
	_configuration->provider.flags = scenario == CPUS_CREDUI ? flags : 0;
	_inputReady = !(_configuration->provider.flags & (CREDUIWIN_IN_CRED_ONLY | CREDUIWIN_AUTHPACKAGE_ONLY));
	return S_OK;
}

HRESULT CProvider::SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* input)
{
	ClearCredentials();
	_hintSid.clear();
	_inputReady = false;
	if (!input) return E_INVALIDARG;
	const auto& provider = _configuration->provider;
	if (provider.scenario == CPUS_INVALID) return E_UNEXPECTED;
	if (provider.scenario != CPUS_CREDUI && !_configuration->isRemoteSession)
	{
		_inputReady = true;
		return E_NOTIMPL;
	}
	ULONG negotiate = 0;
	const HRESULT status = localfido::NegotiatePackage(negotiate);
	if (FAILED(status)) return status;
	if (input->ulAuthenticationPackage != negotiate) return E_NOTIMPL;
	if (input->cbSerialization == 0 && !(provider.flags & CREDUIWIN_IN_CRED_ONLY))
	{
		_inputReady = true;
		return S_OK;
	}
	try
	{
		std::wstring identity, username, computer, sid;
		const bool wow = (provider.flags & CREDUIWIN_PACK_32_WOW) != 0;
		if (FAILED(localfido::ReadIdentity(*input, wow, identity))) return E_INVALIDARG;
		if (!localfido::ResolveLocalAccount(identity, username, computer, sid) ||
			!localfido::PermittedCredUiUser(provider.flags, username, sid)) return E_ACCESSDENIED;
		_hintSid = std::move(sid);
		_inputReady = true;
		return S_OK;
	}
	catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
}

HRESULT CProvider::Advise(ICredentialProviderEvents* events, UINT_PTR context)
{
	if (!events) return E_INVALIDARG;
	UnAdvise();
	_configuration->provider.events = events;
	_configuration->provider.context = context;
	events->AddRef();
	return S_OK;
}

HRESULT CProvider::UnAdvise()
{
	if (_configuration && _configuration->provider.events)
	{
		_configuration->provider.events->Release();
		_configuration->provider.events = nullptr;
		_configuration->provider.context = 0;
	}
	for (auto& credential : _credentials) credential->FullReset();
	return S_OK;
}

HRESULT CProvider::GetFieldDescriptorCount(DWORD* count)
{
	if (!count) return E_INVALIDARG;
	*count = FID_NUM_FIELDS;
	return S_OK;
}

HRESULT CProvider::GetFieldDescriptorAt(DWORD index, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** descriptor)
{
	if (!descriptor || index >= FID_NUM_FIELDS) return E_INVALIDARG;
	const HRESULT status = FieldDescriptorCoAllocCopy(s_rgScenarioCredProvFieldDescriptors[index], descriptor);
	if (FAILED(status)) return status;
	const PCWSTR localizedLabel = UiFieldLabel(static_cast<FIELD_ID>(index));
	if (localizedLabel && *localizedLabel)
	{
		CoTaskMemFree((*descriptor)->pszLabel);
		(*descriptor)->pszLabel = nullptr;
		const HRESULT labelStatus = SHStrDupW(localizedLabel, &(*descriptor)->pszLabel);
		if (FAILED(labelStatus))
		{
			CoTaskMemFree(*descriptor);
			*descriptor = nullptr;
			return labelStatus;
		}
	}
	return S_OK;
}

void CProvider::ClearCredentials()
{
	// LogonUI may still hold references to the old enumeration.
	for (auto& credential : _credentials) credential->Retire();
	_credentials.clear();
	_credentialsReady = false;
}

HRESULT CProvider::SetUserArray(ICredentialProviderUserArray* users)
{
	ClearCredentials();
	_users = users;
	return S_OK;
}

HRESULT CProvider::CreateCredentials()
{
	if (_credentialsReady) return S_OK;
	const auto& provider = _configuration->provider;
	if (provider.scenario == CPUS_INVALID) return E_NOTIMPL;
	if (!_inputReady) return S_OK;
	const bool standalone = provider.scenario == CPUS_CREDUI || _configuration->isRemoteSession;
	if (!_users && !standalone) return S_OK;
	try
	{
		if ((provider.flags & CREDUIWIN_ENUMERATE_CURRENT_USER) && _hintSid.empty())
		{
			std::wstring current;
			if (!localfido::CurrentLocalSid(current)) return E_ACCESSDENIED;
			_hintSid = std::move(current);
		}
		// Commit only a complete enumeration. Never publish a partial user list.
		std::vector<Microsoft::WRL::ComPtr<CCredential>> credentials;
		auto append = [&](PCWSTR username, PCWSTR sid) -> HRESULT
		{
			Microsoft::WRL::ComPtr<CCredential> credential;
			credential.Attach(new CCredential(_configuration));
			const HRESULT status = credential->Initialize(username, sid);
			if (FAILED(status)) return status;
			credentials.push_back(std::move(credential));
			return S_OK;
		};
		DWORD count = 0;
		HRESULT status = _users ? _users->GetCount(&count) : S_OK;
		if (FAILED(status)) return status;
		std::set<std::wstring> seen;
		for (DWORD index = 0; index < count; ++index)
		{
			Microsoft::WRL::ComPtr<ICredentialProviderUser> user;
			status = _users->GetAt(index, &user);
			if (FAILED(status)) return status;
			if (!user) return E_UNEXPECTED;
			GUID providerId{};
			status = user->GetProviderID(&providerId);
			if (FAILED(status)) return status;
			if (providerId != Identity_LocalUserProvider) continue;
			PWSTR rawSid = nullptr;
			status = user->GetSid(&rawSid);
			std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> sid(rawSid, CoTaskMemFree);
			if (FAILED(status)) return status;
			if (!sid || !*sid || (!_hintSid.empty() && _hintSid != sid.get())) continue;
			std::wstring username, computer;
			if (!localfido::ResolveLocalSid(sid.get(), username, computer)) continue;
			if (!localfido::PermittedCredUiUser(provider.flags, username, sid.get())) continue;
			if (!seen.insert(sid.get()).second) continue;
			status = append(username.c_str(), sid.get());
			if (FAILED(status)) return status;
		}
		CREDENTIAL_PROVIDER_ACCOUNT_OPTIONS options = CPAO_EMPTY_LOCAL;
		if (_users) status = _users->GetAccountOptions(&options);
		if (FAILED(status)) return status;
		if (options & CPAO_EMPTY_LOCAL)
		{
			if (!_hintSid.empty() && credentials.empty())
			{
				std::wstring username, computer;
				if (!localfido::ResolveLocalSid(_hintSid, username, computer) ||
					!localfido::PermittedCredUiUser(provider.flags, username, _hintSid)) return E_ACCESSDENIED;
				status = append(username.c_str(), _hintSid.c_str());
			}
			else if (_hintSid.empty()) status = append(nullptr, nullptr);
			if (FAILED(status)) return status;
		}
		_credentials = std::move(credentials);
		_credentialsReady = true;
		return S_OK;
	}
	catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
}

HRESULT CProvider::GetCredentialCount(DWORD* count, DWORD* defaultIndex, BOOL* autoLogon)
{
	if (!count || !defaultIndex || !autoLogon) return E_INVALIDARG;
	*count = 0;
	*defaultIndex = CREDENTIAL_PROVIDER_NO_DEFAULT;
	*autoLogon = FALSE;
	const HRESULT status = CreateCredentials();
	if (FAILED(status)) return status;
	*count = static_cast<DWORD>(_credentials.size());
	if (!_configuration->provider.autoSubmit) return S_OK;
	for (DWORD index = 0; index < *count; ++index)
	{
		if (!_credentials[index]->AutoSubmitReady()) continue;
		*defaultIndex = index;
		*autoLogon = TRUE;
		break;
	}
	return S_OK;
}

HRESULT CProvider::GetCredentialAt(DWORD index, ICredentialProviderCredential** credential)
{
	if (!credential) return E_INVALIDARG;
	*credential = nullptr;
	const HRESULT status = CreateCredentials();
	if (FAILED(status)) return status;
	if (index >= _credentials.size()) return E_INVALIDARG;
	return _credentials[index]->QueryInterface(IID_ICredentialProviderCredential,
		reinterpret_cast<void**>(credential));
}

HRESULT CSample_CreateInstance(REFIID riid, void** value)
{
	if (!value) return E_INVALIDARG;
	*value = nullptr;
	try
	{
		auto provider = new CProvider();
		const HRESULT status = provider->QueryInterface(riid, value);
		provider->Release();
		return status;
	}
	catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
}
