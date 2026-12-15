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

#include "Dll.h"

#include <new>

static LONG g_cRef = 0;   // global dll reference count
HINSTANCE g_hinst = nullptr; // global dll hinstance

extern HRESULT CSample_CreateInstance(REFIID riid, void** ppv);
EXTERN_C GUID CLSID_CSample;

class CClassFactory : public IClassFactory
{
public:
	CClassFactory() { DllAddRef(); }

	// IUnknown
	IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) noexcept override
	{
		static const QITAB qit[] =
		{
			QITABENT(CClassFactory, IClassFactory),
			{ 0 },
		};
		return QISearch(this, qit, riid, ppv);
	}

	IFACEMETHODIMP_(ULONG) AddRef() noexcept
	{
		return InterlockedIncrement(&_cRef);
	}

	IFACEMETHODIMP_(ULONG) Release() noexcept
	{
		LONG const cRef = InterlockedDecrement(&_cRef);
		if (!cRef)
			delete this;
		return cRef;
	}

	// IClassFactory
	IFACEMETHODIMP CreateInstance(IUnknown* outer, REFIID riid, void** ppv) override
	{
		if (!ppv) return E_POINTER;
		*ppv = nullptr;
		return outer ? CLASS_E_NOAGGREGATION : CSample_CreateInstance(riid, ppv);
	}

	IFACEMETHODIMP LockServer(BOOL lock) override
	{
		if (lock) DllAddRef();
		else DllRelease();
		return S_OK;
	}

private:
	~CClassFactory() { DllRelease(); }
	LONG _cRef = 1;
};

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv)
{
	if (!ppv) return E_POINTER;
	*ppv = nullptr;
	if (CLSID_CSample != rclsid) return CLASS_E_CLASSNOTAVAILABLE;
	auto factory = new (std::nothrow) CClassFactory();
	if (!factory) return E_OUTOFMEMORY;
	const HRESULT hr = factory->QueryInterface(riid, ppv);
	factory->Release();
	return hr;
}

void DllAddRef() noexcept
{
	InterlockedIncrement(&g_cRef);
}

void DllRelease() noexcept
{
	InterlockedDecrement(&g_cRef);
}

STDAPI DllCanUnloadNow()
{
	return InterlockedCompareExchange(&g_cRef, 0, 0) == 0 ? S_OK : S_FALSE;
}

STDAPI_(BOOL) DllMain(HINSTANCE hinstDll, DWORD reason, void*)
{
	if (reason == DLL_PROCESS_ATTACH) g_hinst = hinstDll;
	return TRUE;
}

