#pragma once

#include <Windows.h>
#include <credentialprovider.h>

namespace localfido
{
	template<typename ReadPolicy>
	HRESULT FilterProviders(CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, bool remote, const GUID& providerId,
		const GUID* providers, BOOL* allowed, DWORD count, ReadPolicy readPolicy)
	{
		if (!providers || !allowed) return E_INVALIDARG;
		if ((scenario != CPUS_LOGON && scenario != CPUS_UNLOCK_WORKSTATION) || remote) return S_OK;
		const bool useFidoProvider = readPolicy().value_or(true);
		for (DWORD index = 0; index < count; ++index)
		{
			const bool isOurProvider = IsEqualGUID(providers[index], providerId);
			if (isOurProvider != useFidoProvider) allowed[index] = FALSE;
		}
		return S_OK;
	}
}
