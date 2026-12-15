/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
**
** Copyright	2012 Dominik Pretzsch
**				2017 NetKnights GmbH
**
** Author		Dominik Pretzsch
**				Nils Behlen
**
**    Licensed under the Apache License, Version 2.0 (the "License");
**    you may not use this file except in compliance with the License.
**    You may obtain a copy of the License at
**
**        http://www.apache.org/licenses/LICENSE-2.0
**
**    Unless required by applicable law or agreed to in writing, software
**    distributed under the License is distributed on an "AS IS" BASIS,
**    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
**    See the License for the specific language governing permissions and
**    limitations under the License.
**
** * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

#pragma once

#include "Dll.h"

class CCredentialProviderFilter : public ICredentialProviderFilter
{
public:
	IFACEMETHODIMP_(ULONG) AddRef() noexcept override { return InterlockedIncrement(&_cRef); }
	IFACEMETHODIMP_(ULONG) Release() noexcept override
	{
		const LONG remaining = InterlockedDecrement(&_cRef);
		if (!remaining) delete this;
		return remaining;
	}

	IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) noexcept override
	{
		static const QITAB interfaces[] = { QITABENT(CCredentialProviderFilter, ICredentialProviderFilter), { 0 } };
		return QISearch(this, interfaces, riid, ppv);
	}

	IFACEMETHODIMP Filter(CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, DWORD flags, GUID* providers,
		BOOL* allowed, DWORD count) override;
	IFACEMETHODIMP UpdateRemoteCredential(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* input,
		CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* output) override;

	friend HRESULT CSample_CreateInstance(REFIID riid, void** ppv);

private:
	CCredentialProviderFilter();
	~CCredentialProviderFilter();
	LONG _cRef;
};
