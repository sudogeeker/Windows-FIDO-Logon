/* Apache-2.0; derived from the original project filter. */
#include "CCredentialProviderFilter.h"
#include "FilterPolicy.h"
#include "guid.h"

#include <new>
#include <unknwn.h>

HRESULT CSample_CreateInstance(REFIID riid, void** ppv)
{
	if (!ppv) return E_INVALIDARG;
	*ppv = nullptr;
	auto provider = new (std::nothrow) CCredentialProviderFilter();
	if (!provider) return E_OUTOFMEMORY;
	const HRESULT result = provider->QueryInterface(riid, ppv);
	provider->Release();
	return result;
}

HRESULT CCredentialProviderFilter::Filter(CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, DWORD flags,
	GUID* providers, BOOL* allowed, DWORD count)
{
	const bool uacHost = scenario == CPUS_CREDUI && localfido::UacCredUiHost();
	const auto mode = localfido::SignInPolicy::Read().Mode(scenario, flags, localfido::RemoteSession(), uacHost);
	return localfido::FilterProviders(mode, CLSID_WINDOWS_FIDO_LOGON, providers, allowed, count);
}

HRESULT CCredentialProviderFilter::UpdateRemoteCredential(
	const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* input, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* output)
{
	if (!input || !output || input == output) return E_INVALIDARG;
	*output = {};
	if (localfido::SignInPolicy::Read().Mode(CPUS_LOGON, 0, true) != localfido::SignInMode::Fido) return E_NOTIMPL;
	try { return localfido::RedirectRemoteIdentity(*input, CLSID_WINDOWS_FIDO_LOGON, *output); }
	catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
}

CCredentialProviderFilter::CCredentialProviderFilter() : _cRef(1) { DllAddRef(); }
CCredentialProviderFilter::~CCredentialProviderFilter() { DllRelease(); }
