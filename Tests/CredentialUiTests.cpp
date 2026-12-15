// Exercise credential callbacks without authenticating or changing MFA policy.
#include <ntstatus.h>
#define WIN32_NO_STATUS
#include "core/CCredential.h"
#include "Localization.h"
#include "i18n/en-US.h"
#include "i18n/zh-CN.h"

#include <wincred.h>
#include <iostream>
#include <stdexcept>

void TestProviderEnumeration();

HINSTANCE g_hinst = nullptr;
void DllAddRef() noexcept {}
void DllRelease() noexcept {}

namespace
{
	void Require(bool condition, const char* message)
	{
		if (!condition) throw std::runtime_error(message);
	}

	void TestKeyPrompts()
	{
		constexpr auto prompt = static_cast<size_t>(UiTextId::WindowsKeyPrompt);
		Require(!wcscmp(i18n::kEnUs[prompt], L"Follow the Windows prompt to verify your security key.") &&
			!wcscmp(i18n::kZhCn[prompt], L"请按照 Windows 提示验证安全密钥。"), "incorrect Windows key prompt");
		for (const auto table : { i18n::kEnUs, i18n::kZhCn })
		{
			for (size_t index = 0; index < static_cast<size_t>(UiTextId::Count); ++index)
			{
				const std::wstring text = table[index];
				Require(text.empty() == (index == static_cast<size_t>(UiTextId::SelectUserAndPassword)), "missing UI text");
				Require(text.find(L"WebAuthn") == std::wstring::npos && text.find(L"安全中心") == std::wstring::npos &&
					text.find(L"Windows Security") == std::wstring::npos, "technical or misleading key instructions");
			}
		}
	}

	void TestPasswordProtection()
	{
		constexpr wchar_t password[] = L"Local test fixture";
		PWSTR protectedPassword = nullptr;
		Require(SUCCEEDED(ProtectIfNecessaryAndCopyPassword(password, &protectedPassword)),
			"could not protect password");
		PWSTR secondCopy = nullptr;
		const HRESULT status = ProtectIfNecessaryAndCopyPassword(protectedPassword, &secondCopy);
		const bool same = SUCCEEDED(status) && wcscmp(protectedPassword, secondCopy) == 0;
		wchar_t recovered[64]{};
		DWORD characters = ARRAYSIZE(recovered);
		const bool roundTrip = CredUnprotectW(FALSE, protectedPassword, static_cast<DWORD>(wcslen(protectedPassword) + 1),
			recovered, &characters) && wcscmp(recovered, password) == 0;
		SecureZeroMemory(recovered, sizeof(recovered));
		CoTaskMemFree(secondCopy);
		CoTaskMemFree(protectedPassword);
		Require(same && roundTrip, "password protection changed the credential or double-encrypted it");
	}

	struct CredentialEvents : ICredentialProviderCredentialEvents
	{
		std::wstring visiblePin;
		std::wstring smallText;
		CREDENTIAL_PROVIDER_FIELD_STATE smallTextState = CPFS_HIDDEN;
		DWORD submitAdjacentTo = FID_PASSWORD;
		std::wstring visiblePassword;
		ULONG references = 1;
		HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** value) override
		{
			if (!value) return E_INVALIDARG;
			*value = nullptr;
			if (iid != IID_IUnknown && iid != __uuidof(ICredentialProviderCredentialEvents)) return E_NOINTERFACE;
			*value = static_cast<ICredentialProviderCredentialEvents*>(this);
			AddRef();
			return S_OK;
		}
		ULONG STDMETHODCALLTYPE AddRef() override { return ++references; }
		ULONG STDMETHODCALLTYPE Release() override { return --references; }
		HRESULT STDMETHODCALLTYPE SetFieldState(ICredentialProviderCredential*, DWORD field, CREDENTIAL_PROVIDER_FIELD_STATE state) override
		{
			if (field == FID_SMALL_TEXT) smallTextState = state;
			return S_OK;
		}
		HRESULT STDMETHODCALLTYPE SetFieldInteractiveState(ICredentialProviderCredential*, DWORD, CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE) override { return S_OK; }
		HRESULT STDMETHODCALLTYPE SetFieldString(ICredentialProviderCredential*, DWORD field, LPCWSTR text) override
		{
			if (field == FID_FIDO_PIN) visiblePin = text ? text : L"";
			if (field == FID_SMALL_TEXT) smallText = text ? text : L"";
			if (field == FID_PASSWORD) visiblePassword = text ? text : L"";
			return S_OK;
		}
		HRESULT STDMETHODCALLTYPE SetFieldCheckbox(ICredentialProviderCredential*, DWORD, BOOL, LPCWSTR) override { return S_OK; }
		HRESULT STDMETHODCALLTYPE SetFieldBitmap(ICredentialProviderCredential*, DWORD, HBITMAP) override { return S_OK; }
		HRESULT STDMETHODCALLTYPE SetFieldComboBoxSelectedItem(ICredentialProviderCredential*, DWORD, DWORD) override { return S_OK; }
		HRESULT STDMETHODCALLTYPE DeleteFieldComboBoxItem(ICredentialProviderCredential*, DWORD, DWORD) override { return S_OK; }
		HRESULT STDMETHODCALLTYPE AppendFieldComboBoxItem(ICredentialProviderCredential*, DWORD, LPCWSTR) override { return S_OK; }
		HRESULT STDMETHODCALLTYPE SetFieldSubmitButton(ICredentialProviderCredential*, DWORD, DWORD adjacent) override
		{ submitAdjacentTo = adjacent; return S_OK; }
		HRESULT STDMETHODCALLTYPE OnCreatingWindow(HWND* owner) override { *owner = nullptr; return S_OK; }
	};

	struct QueryStatus : IQueryContinueWithStatus
	{
		std::wstring message;
		bool cancelled = false;
		ULONG references = 1;
		HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** value) override
		{
			if (!value) return E_INVALIDARG;
			*value = nullptr;
			if (iid != IID_IUnknown && iid != __uuidof(IQueryContinue) && iid != __uuidof(IQueryContinueWithStatus)) return E_NOINTERFACE;
			*value = static_cast<IQueryContinueWithStatus*>(this);
			AddRef();
			return S_OK;
		}
		ULONG STDMETHODCALLTYPE AddRef() override { return ++references; }
		ULONG STDMETHODCALLTYPE Release() override { return --references; }
		HRESULT STDMETHODCALLTYPE QueryContinue() override { return cancelled ? S_FALSE : S_OK; }
		HRESULT STDMETHODCALLTYPE SetStatusMessage(LPCWSTR text) override { message = text; return S_OK; }
	};

	std::wstring FieldText(CCredential& credential, DWORD field)
	{
		PWSTR text = nullptr;
		Require(SUCCEEDED(credential.GetStringValue(field, &text)), "field read failed");
		const std::wstring result = text ? text : L"";
		CoTaskMemFree(text);
		return result;
	}

	void CheckInitialTile(CCredential& credential, const CredentialEvents& events)
	{
		CREDENTIAL_PROVIDER_FIELD_STATE state;
		CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE interactive;
		Require(SUCCEEDED(credential.GetFieldState(FID_SMALL_TEXT, &state, &interactive)), "field state read failed");
		Require(state == CPFS_DISPLAY_IN_SELECTED_TILE &&
			FieldText(credential, FID_SMALL_TEXT).empty(),
			"tile shows an initial input prompt");
		Require(events.smallText.empty(), "tile received an unexpected initial status message");
	}

	void TestCredUiStatusLayout()
	{
		auto configuration = std::make_shared<Configuration>();
		configuration->provider.scenario = CPUS_CREDUI;
		configuration->provider.flags = CREDUIWIN_SECURE_PROMPT;
		CredentialEvents events;
		CCredential credential(configuration);
		Require(SUCCEEDED(credential.Initialize(L"alice", L"S-1-5-21-1-2-3-1001")) &&
			SUCCEEDED(credential.Advise(&events)), "secure CredUI setup failed");
		auto checkStatus = [&](CREDENTIAL_PROVIDER_FIELD_STATE expected, PCWSTR message)
		{
			CREDENTIAL_PROVIDER_FIELD_STATE state;
			CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE interactive;
			Require(SUCCEEDED(credential.GetFieldState(FID_SMALL_TEXT, &state, &interactive)) &&
				state == expected && interactive == CPFIS_NONE && FieldText(credential, FID_SMALL_TEXT) == message,
				"incorrect CredUI status row");
			Require(events.smallTextState == expected && events.smallText == message,
				"CredUI was not notified of the status row change");
		};
		checkStatus(CPFS_HIDDEN, L"");
		Require(credential.Connect(nullptr) == E_INVALIDARG, "empty CredUI password accepted");
		checkStatus(CPFS_DISPLAY_IN_SELECTED_TILE, UiText(UiTextId::EnterPasswordPrompt));
		Require(SUCCEEDED(credential.SetDeselected()), "CredUI deselection failed");
		checkStatus(CPFS_HIDDEN, L"");
		CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE response{};
		CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION serialization{};
		PWSTR statusText = nullptr;
		CREDENTIAL_PROVIDER_STATUS_ICON icon = CPSI_NONE;
		Require(SUCCEEDED(credential.GetSerialization(&response, &serialization, &statusText, &icon)) &&
			response == CPGSR_NO_CREDENTIAL_NOT_FINISHED && !serialization.rgbSerialization &&
			statusText && wcscmp(statusText, UiText(UiTextId::EnterPasswordPrompt)) == 0 && icon == CPSI_ERROR,
			"CredUI GetSerialization did not return the error status");
		CoTaskMemFree(statusText);
		checkStatus(CPFS_HIDDEN, L"");
	}

	void TestCredentialCallbacks()
	{
		for (const auto states : { s_rgScenarioUsernamePassword, s_rgScenarioFido, s_rgScenarioChangePassword })
			Require(states[FID_SMALL_TEXT].cpfs == CPFS_DISPLAY_IN_SELECTED_TILE, "scenario hides small text");
		Require(wcscmp(s_rgScenarioCredProvFieldDescriptors[FID_SUBMIT_BUTTON].pszLabel, L"") == 0,
			"submit descriptor has a non-localized fallback");
		Require(wcscmp(UiFieldLabel(FID_SUBMIT_BUTTON), UiText(UiTextId::ContinueButton)) == 0,
			"submit descriptor does not use the localized continue label");
		Require(FID_NUM_FIELDS == 10, "LogonUI unexpectedly exposes a security-key selector");

		auto configuration = std::make_shared<Configuration>();
		CredentialEvents events;
		CCredential credential(configuration);
		Require(SUCCEEDED(credential.Initialize()), "credential initialization failed");
		Require(SUCCEEDED(credential.Advise(&events)), "credential advise failed");
		CheckInitialTile(credential, events);
		HBITMAP firstBitmap = nullptr, secondBitmap = nullptr;
		Require(SUCCEEDED(credential.GetBitmapValue(FID_LOGO, &firstBitmap)) &&
			SUCCEEDED(credential.GetBitmapValue(FID_LOGO, &secondBitmap)), "provider logo failed to load");
		BITMAP info{};
		Require(firstBitmap != secondBitmap && GetObjectW(firstBitmap, sizeof(info), &info) &&
			info.bmWidth == 72 && info.bmHeight == 72, "logo has wrong dimensions or shared ownership");
		Require(info.bmBitsPixel == 24 && info.bmBits, "sign-in option must use its opaque bitmap");
		const auto corner = static_cast<const BYTE*>(info.bmBits);
		Require(corner[0] == 255 && corner[1] == 255 && corner[2] == 255,
			"sign-in option lost its white background");
		DeleteObject(firstBitmap);
		DeleteObject(secondBitmap);

		QueryStatus query;
		Require(credential.Connect(&query) == E_INVALIDARG, "empty password unexpectedly accepted");
		Require(!query.message.empty(), "missing-input feedback was lost");
		Require(FieldText(credential, FID_SMALL_TEXT) == query.message && events.smallText == query.message,
			"runtime status did not replace the small-text content");

		auto enterPin = [&]()
		{
			events.visiblePin = L"123456";
			Require(SUCCEEDED(credential.SetStringValue(FID_FIDO_PIN, events.visiblePin.c_str())), "PIN entry failed");
			Require(!FieldText(credential, FID_FIDO_PIN).empty(), "test did not populate PIN");
			Require(configuration->credential.fidoPin.empty(), "credential leaked PIN into shared settings");
		};
		auto checkPinCleared = [&]()
		{
			Require(configuration->credential.fidoPin.empty(), "configuration retained PIN");
			Require(FieldText(credential, FID_FIDO_PIN).empty(), "credential field retained PIN");
			Require(events.visiblePin.empty(), "LogonUI was not told to clear PIN");
		};

		struct ResultCase { NTSTATUS status; NTSTATUS substatus; UiTextId text; CREDENTIAL_PROVIDER_STATUS_ICON icon; };
		const ResultCase cases[] = {
			{ STATUS_LOGON_FAILURE, STATUS_WRONG_PASSWORD, UiTextId::PasswordVerificationFailed, CPSI_ERROR },
			{ STATUS_WRONG_PASSWORD, STATUS_SUCCESS, UiTextId::PasswordVerificationFailed, CPSI_ERROR },
			{ STATUS_LOGON_FAILURE, STATUS_SUCCESS, UiTextId::SignInFailed, CPSI_ERROR },
			{ STATUS_LOGON_FAILURE, STATUS_NO_SUCH_USER, UiTextId::SignInFailed, CPSI_ERROR },
			{ STATUS_ACCOUNT_LOCKED_OUT, STATUS_SUCCESS, UiTextId::SignInFailed, CPSI_ERROR },
			{ STATUS_ACCOUNT_DISABLED, STATUS_SUCCESS, UiTextId::SignInFailed, CPSI_ERROR },
			{ STATUS_PASSWORD_EXPIRED, STATUS_SUCCESS, UiTextId::SignInFailed, CPSI_ERROR },
			{ STATUS_LOGON_FAILURE, STATUS_PASSWORD_MUST_CHANGE, UiTextId::SignInFailed, CPSI_ERROR },
		};
		for (const auto& test : cases)
		{
			credential.FullReset();
			enterPin();
			PWSTR text = nullptr;
			CREDENTIAL_PROVIDER_STATUS_ICON icon;
			Require(SUCCEEDED(credential.ReportResult(test.status, test.substatus, &text, &icon)), "ReportResult failed");
			const bool matches = text && wcscmp(text, UiText(test.text)) == 0 && icon == test.icon;
			CoTaskMemFree(text);
			Require(matches, "wrong error text or icon for Windows status");
			Require(events.submitAdjacentTo == static_cast<DWORD>(test.icon == CPSI_WARNING ? FID_NEW_PASS_2 : FID_PASSWORD),
				"LogonUI was not notified of submit-arrow movement");
			checkPinCleared();
			Require(FieldText(credential, FID_SMALL_TEXT) == UiText(test.text) && events.smallText == UiText(test.text),
				"result feedback did not replace the small-text content");
		}

		for (const auto reset : { &CCredential::Disconnect, &CCredential::SetDeselected, &CCredential::FullReset })
		{
			enterPin();
			events.visiblePassword = L"secret";
			credential.SetStringValue(FID_PASSWORD, events.visiblePassword.c_str());
			Require(SUCCEEDED((credential.*reset)()), "reset callback failed");
			checkPinCleared();
			Require(events.visiblePassword.empty(), "LogonUI retained password after reset");
			CheckInitialTile(credential, events);
			Require(events.smallTextState == CPFS_DISPLAY_IN_SELECTED_TILE, "LogonUI status row was hidden");
		}
		enterPin();
		credential.SetStringValue(FID_PASSWORD, L"secret");
		query.cancelled = true;
		Require(credential.Connect(&query) == HRESULT_FROM_WIN32(ERROR_CANCELLED), "Connect ignored cancellation");
		checkPinCleared();
		Require(FieldText(credential, FID_PASSWORD).empty(), "cancelled Connect retained password");
		enterPin();
		PWSTR text = nullptr;
		CREDENTIAL_PROVIDER_STATUS_ICON icon;
		Require(SUCCEEDED(credential.ReportResult(STATUS_SUCCESS, STATUS_SUCCESS, &text, &icon)), "success callback failed");
		Require(text == nullptr && icon == CPSI_NONE, "successful sign-in returned an error");
		checkPinCleared();
		Require(FieldText(credential, FID_SMALL_TEXT).empty() && events.smallText.empty(),
			"successful sign-in left stale small-text content");
	}
}

void TestSignInScenarios(bool native);

int main(int argc, char** argv)
{
	g_hinst = GetModuleHandleW(nullptr);
	try
	{
		const bool native = argc == 1;
		Require(native || (argc == 2 && std::string(argv[1]) == "--callbacks"), "unknown test selection");
		TestKeyPrompts();
		TestCredUiStatusLayout();
		TestCredentialCallbacks();
		TestProviderEnumeration();
		TestSignInScenarios(native);
		if (native) TestPasswordProtection();
		std::cout << (native ? "Credential UI tests passed.\n" : "Credential callbacks passed; native packing not selected.\n");
		return 0;
	}
	catch (const std::exception& error)
	{
		std::cerr << error.what() << '\n';
		return 1;
	}
}
