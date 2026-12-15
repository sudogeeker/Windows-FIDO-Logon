#pragma once

#include "SignIn.h"

namespace localfido
{
	inline HRESULT FilterProviders(SignInMode mode, const GUID& providerId, const GUID* providers, BOOL* allowed, DWORD count)
	{
		if (!providers || !allowed) return E_INVALIDARG;
		if (mode == SignInMode::Unhandled) return S_OK;
		const bool useFidoProvider = mode == SignInMode::Fido;
		for (DWORD index = 0; index < count; ++index)
		{
			const bool isOurProvider = IsEqualGUID(providers[index], providerId);
			if (isOurProvider != useFidoProvider) allowed[index] = FALSE;
		}
		return S_OK;
	}
}
