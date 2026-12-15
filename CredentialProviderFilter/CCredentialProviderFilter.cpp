/* Apache-2.0; derived from the original project filter. */
#include "CCredentialProviderFilter.h"
#include "FilterPolicy.h"
#include "guid.h"
#include "RegistryReader.h"

#include <new>
#include <unknwn.h>

HRESULT CSample_CreateInstance(__in REFIID riid, __deref_out void** ppv)
{
	if (!ppv) return E_INVALIDARG;
	*ppv = nullptr;
	auto provider = new (std::nothrow) CCredentialProviderFilter();
	if (!provider) return E_OUTOFMEMORY;
	const HRESULT result = provider->QueryInterface(riid, ppv);
	provider->Release();
	return result;
}

HRESULT CCredentialProviderFilter::Filter(CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, DWORD,
	GUID* providers, BOOL* allowed, DWORD count)
{
	return localfido::FilterProviders(scenario, GetSystemMetrics(SM_REMOTESESSION) != 0, CLSID_WINDOWS_FIDO_LOGON,
		providers, allowed, count, RegistryReader::FilterEnabled);
}

HRESULT CCredentialProviderFilter::UpdateRemoteCredential(
	const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*)
{
	return E_NOTIMPL;
}

CCredentialProviderFilter::CCredentialProviderFilter() : _cRef(1) { DllAddRef(); }
CCredentialProviderFilter::~CCredentialProviderFilter() { DllRelease(); }
