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
#include <Windows.h>
#include <credentialprovider.h>
#include <shlwapi.h>
#include <string>

HRESULT FieldDescriptorCoAllocCopy(const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR& source,
	CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** output);
HRESULT ProtectIfNecessaryAndCopyPassword(PCWSTR password, PWSTR* output);
HRESULT PackCredUi(std::wstring username, std::wstring& password, DWORD flags,
	CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION& output);
