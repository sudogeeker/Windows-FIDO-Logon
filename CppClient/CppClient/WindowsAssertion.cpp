#include "WindowsAssertion.h"
#include "Convert.h"

#include <webauthn.h>
#include <algorithm>
#include <chrono>
#include <future>
#include <memory>
#include <type_traits>

localfido::CredUiDesktop localfido::CurrentCredUiDesktop() noexcept
{
	const HDESK desktop = GetThreadDesktop(GetCurrentThreadId());
	wchar_t name[64]{};
	DWORD bytes = 0;
	if (!desktop || !GetUserObjectInformationW(desktop, UOI_NAME, name, sizeof(name), &bytes))
		return CredUiDesktop::Unavailable;
	if (!_wcsicmp(name, L"Winlogon")) return CredUiDesktop::Secure;
	BOOL active = FALSE;
	if (_wcsicmp(name, L"Default") || !GetUserObjectInformationW(desktop, UOI_IO, &active, sizeof(active), &bytes) || !active)
		return CredUiDesktop::Unavailable;
	return CredUiDesktop::Interactive;
}

HRESULT localfido::WindowsAssertion(HWND owner, const AuthenticationChallenge& challenge, FIDOSignResponse& response,
	const std::function<bool()>& shouldContinue)
{
	response = {};
	const auto& request = challenge.request;
	if (!challenge.enforced || request.allowCredentials.empty() ||
		request.allowCredentials.size() > kMaximumCredentialsPerAccount || !request.deadlineMs ||
		request.rpId.empty() || challenge.origin != "https://" + request.rpId) return E_INVALIDARG;
	const int remaining = RemainingTime(request.deadlineMs, GetTickCount64(), static_cast<int>(kSessionLifetimeMs));
	if (!remaining) return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
	if (shouldContinue && !shouldContinue()) return HRESULT_FROM_WIN32(ERROR_CANCELLED);

	const auto library = LoadLibraryExW(L"webauthn.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
	if (!library) return HRESULT_FROM_WIN32(GetLastError());
	std::unique_ptr<std::remove_pointer_t<HMODULE>, decltype(&FreeLibrary)> module(library, FreeLibrary);
	const auto get = reinterpret_cast<decltype(&WebAuthNAuthenticatorGetAssertion)>(
		GetProcAddress(library, "WebAuthNAuthenticatorGetAssertion"));
	const auto release = reinterpret_cast<decltype(&WebAuthNFreeAssertion)>(GetProcAddress(library, "WebAuthNFreeAssertion"));
	const auto newId = reinterpret_cast<decltype(&WebAuthNGetCancellationId)>(GetProcAddress(library, "WebAuthNGetCancellationId"));
	const auto cancel = reinterpret_cast<decltype(&WebAuthNCancelCurrentOperation)>(
		GetProcAddress(library, "WebAuthNCancelCurrentOperation"));
	if (!get || !release || !newId || !cancel) return E_NOTIMPL;
	GUID cancellation{};
	const HRESULT configured = newId(&cancellation);
	if (FAILED(configured)) return configured;

	std::vector<std::vector<unsigned char>> ids;
	std::vector<WEBAUTHN_CREDENTIAL> credentials;
	for (const auto& allowed : request.allowCredentials)
	{
		auto& id = ids.emplace_back(Convert::Base64URLDecode(allowed));
		if (id.empty() || id.size() > kMaximumCredentialIdBytes) return E_INVALIDARG;
		credentials.push_back({ WEBAUTHN_CREDENTIAL_CURRENT_VERSION, static_cast<DWORD>(id.size()), id.data(),
			WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY });
	}
	auto json = request.ClientData(challenge.origin);
	const WEBAUTHN_CLIENT_DATA data{ WEBAUTHN_CLIENT_DATA_CURRENT_VERSION, static_cast<DWORD>(json.size()),
		reinterpret_cast<PBYTE>(json.data()), WEBAUTHN_HASH_ALGORITHM_SHA_256 };
	WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS options{};
	options.dwVersion = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_3;
	options.dwTimeoutMilliseconds = remaining;
	options.CredentialList = { static_cast<DWORD>(credentials.size()), credentials.data() };
	options.dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM;
	options.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;
	options.pCancellationId = &cancellation;
	const auto rpId = Convert::ToWString(request.rpId);
	PWEBAUTHN_ASSERTION result = nullptr;
	auto authenticate = [&] { return get(owner, rpId.c_str(), &data, &options, &result); };
	HRESULT stopped = S_OK;
	HRESULT status = E_FAIL;
	if (!shouldContinue) status = authenticate();
	else
	{
		auto operation = std::async(std::launch::async, authenticate);
		while (operation.wait_for(std::chrono::milliseconds(100)) != std::future_status::ready)
		{
			if (GetTickCount64() >= request.deadlineMs) stopped = HRESULT_FROM_WIN32(ERROR_TIMEOUT);
			else if (!shouldContinue()) stopped = HRESULT_FROM_WIN32(ERROR_CANCELLED);
			if (FAILED(stopped))
			{
				cancel(&cancellation);
				break;
			}
		}
		status = operation.get();
	}
	std::unique_ptr<WEBAUTHN_ASSERTION, decltype(&WebAuthNFreeAssertion)> assertion(result, release);
	if (FAILED(stopped)) return stopped;
	if (status == NTE_USER_CANCELLED) return HRESULT_FROM_WIN32(ERROR_CANCELLED);
	if (FAILED(status)) return status;
	if (GetTickCount64() >= request.deadlineMs) return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
	if (!result || !result->Credential.pbId || !result->pbAuthenticatorData || !result->pbSignature ||
		result->Credential.cbId > kMaximumCredentialIdBytes || result->cbAuthenticatorData < 37 ||
		result->cbAuthenticatorData > 65536 || !result->cbSignature || result->cbSignature > 1024 ||
		result->cbUserId > 64) return E_INVALIDARG;
	FIDOAssertionData item;
	item.credentialid = Convert::Base64URLEncode(result->Credential.pbId, result->Credential.cbId);
	if (std::find(request.allowCredentials.begin(), request.allowCredentials.end(), item.credentialid) ==
		request.allowCredentials.end()) return E_ACCESSDENIED;
	item.authenticatordata = Convert::Base64URLEncode(result->pbAuthenticatorData, result->cbAuthenticatorData);
	item.signaturedata = Convert::Base64URLEncode(result->pbSignature, result->cbSignature);
	item.userHandle = Convert::Base64URLEncode(result->pbUserId, result->cbUserId);
	response.clientdata = Convert::Base64URLEncode(reinterpret_cast<const unsigned char*>(json.data()), json.size());
	response.assertions.push_back(std::move(item));
	return S_OK;
}
