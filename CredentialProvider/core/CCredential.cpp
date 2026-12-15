#ifndef WIN32_NO_STATUS
#include <ntstatus.h>
#define WIN32_NO_STATUS
#endif

#include "CCredential.h"

#include "Convert.h"
#include "LocalAccount.h"
#include "RegistryReader.h"
#include "Secret.h"
#include "SignIn.h"
#include "WindowsAssertion.h"
#include "Localization.h"
#include "Mode.h"
#include "guid.h"
#include "resource.h"

#include <Windows.h>
#include <fido.h>
#include <cwchar>
#include <new>
#include <utility>

CCredential::CCredential(std::shared_ptr<Configuration> configuration) : _configuration(std::make_unique<Configuration>())
{
	// Copy only settings; secrets, mode and event ownership are per credential.
	_configuration->isRemoteSession = configuration->isRemoteSession;
	_configuration->useHostUsb = configuration->useHostUsb;
	_configuration->provider.scenario = configuration->provider.scenario;
	_configuration->provider.flags = configuration->provider.flags;
	DllAddRef();
}

CCredential::~CCredential()
{
	UnAdvise();
	if (_challenge) _broker.CancelSession(_challenge->sessionId);
	DllRelease();
}

HRESULT CCredential::Initialize(PCWSTR username, PCWSTR userSid)
{
	if ((username == nullptr) != (userSid == nullptr)) return E_INVALIDARG;
	_configuration->credential.username = username ? username : L"";
	_userSid = userSid ? userSid : L"";
	return SetMode(Mode::USERNAME_PASSWORD);
}

HRESULT CCredential::Advise(ICredentialProviderCredentialEvents* events)
{
	if (!events) return E_INVALIDARG;
	UnAdvise();
	_events = events;
	_events->AddRef();
	return S_OK;
}

HRESULT CCredential::UnAdvise()
{
	if (_events) { _events->Release(); _events = nullptr; }
	return S_OK;
}

HRESULT CCredential::SetSelected(BOOL* autoLogon)
{
	if (!autoLogon) return E_INVALIDARG;
	*autoLogon = FALSE;
	return _retired ? E_UNEXPECTED : S_OK;
}

HRESULT CCredential::SetDeselected()
{
	return FullReset();
}

HRESULT CCredential::GetUserSid(PWSTR* sid)
{
	if (!sid) return E_INVALIDARG;
	*sid = nullptr;
	return _userSid.empty() ? S_FALSE : SHStrDupW(_userSid.c_str(), sid);
}

PCWSTR CCredential::InitialPrompt() const
{
	return UiText(_userSid.empty() ? UiTextId::SelectUserAndPasswordPrompt : UiTextId::EnterPasswordPrompt);
}

void CCredential::Retire()
{
	_retired = true;
	FullReset();
	UnAdvise();
}

HRESULT CCredential::GetFieldState(DWORD field, CREDENTIAL_PROVIDER_FIELD_STATE* state,
	CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* interactive)
{
	if (field >= FID_NUM_FIELDS || !state || !interactive) return E_INVALIDARG;
	*state = _states[field].cpfs;
	*interactive = _states[field].cpfis;
	return S_OK;
}

HRESULT CCredential::GetStringValue(DWORD field, PWSTR* value)
{
	if (field >= FID_NUM_FIELDS || !value) return E_INVALIDARG;
	const auto& fields = _configuration->credential;
	switch (field)
	{
	case FID_LARGE_TEXT:
	case FID_USERNAME: return SHStrDupW(fields.username.c_str(), value);
	case FID_PASSWORD: return SHStrDupW(fields.password.c_str(), value);
	case FID_FIDO_PIN: return SHStrDupW(fields.fidoPin.c_str(), value);
	case FID_NEW_PASS_1: return SHStrDupW(fields.newPassword1.c_str(), value);
	case FID_NEW_PASS_2: return SHStrDupW(fields.newPassword2.c_str(), value);
	case FID_PROVIDER_LABEL: return SHStrDupW(UiText(UiTextId::ProviderLabel), value);
	case FID_SMALL_TEXT: return SHStrDupW(_status, value);
	case FID_SUBMIT_BUTTON: return SHStrDupW(_submitLabel, value);
	default: return SHStrDupW(L"", value);
	}
}

HRESULT CCredential::GetBitmapValue(DWORD field, HBITMAP* bitmap)
{
	if (field != FID_LOGO || !bitmap) return E_INVALIDARG;
	// The sign-in option uses its own white-backed image, rendered at native size.
	*bitmap = static_cast<HBITMAP>(LoadImageW(HINST_THISDLL, MAKEINTRESOURCEW(IDB_TILE_IMAGE), IMAGE_BITMAP, 0, 0, LR_CREATEDIBSECTION));
	return *bitmap ? S_OK : HRESULT_FROM_WIN32(GetLastError());
}

HRESULT CCredential::GetComboBoxValueCount(DWORD, DWORD*, DWORD*)
{
	return E_NOTIMPL;
}

HRESULT CCredential::GetComboBoxValueAt(DWORD, DWORD, PWSTR*)
{
	return E_NOTIMPL;
}

HRESULT CCredential::GetSubmitButtonValue(DWORD field, DWORD* adjacentTo)
{
	if (field != FID_SUBMIT_BUTTON || !adjacentTo) return E_INVALIDARG;
	*adjacentTo = _configuration->mode == Mode::CHANGE_PASSWORD ? FID_NEW_PASS_2 :
		(_configuration->mode == Mode::FIDO ? FID_FIDO_PIN : FID_PASSWORD);
	return S_OK;
}

HRESULT CCredential::SetStringValue(DWORD field, PCWSTR value)
{
	if (field >= FID_NUM_FIELDS || !value) return E_INVALIDARG;
	if (_retired) return E_UNEXPECTED;
	std::wstring* target = nullptr;
	switch (field)
	{
	case FID_USERNAME:
		if (!_userSid.empty()) return E_ACCESSDENIED;
		if (_configuration->credential.username != value) FullReset();
		target = &_configuration->credential.username;
		break;
	case FID_PASSWORD:
		if ((_authorizedUntil || _challenge || _submitted || _passwordChangeAuthorized) &&
			_configuration->credential.password != value) FullReset();
		target = &_configuration->credential.password;
		break;
	case FID_FIDO_PIN: target = &_configuration->credential.fidoPin; break;
	case FID_NEW_PASS_1: target = &_configuration->credential.newPassword1; break;
	case FID_NEW_PASS_2: target = &_configuration->credential.newPassword2; break;
	default: return E_INVALIDARG;
	}
	if (field != FID_USERNAME) ClearSecret(*target);
	if (wcslen(value) > (field == FID_FIDO_PIN ? 63u : 256u)) return E_INVALIDARG;
	try { *target = value; }
	catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
	return S_OK;
}

HRESULT CCredential::SetComboBoxSelectedValue(DWORD, DWORD)
{
	return E_NOTIMPL;
}

void CCredential::SetStatus(PCWSTR text, IQueryContinueWithStatus* query)
{
	_status = text;
	if (query) query->SetStatusMessage(text);
	if (_events) _events->SetFieldString(EventCredential(), FID_SMALL_TEXT, text);
}

HRESULT CCredential::SetMode(Mode mode)
{
	_configuration->mode = mode;
	const FIELD_STATE_PAIR* requested = mode == Mode::FIDO ? s_rgScenarioFido :
		(mode == Mode::CHANGE_PASSWORD ? s_rgScenarioChangePassword : s_rgScenarioUsernamePassword);
	for (DWORD index = 0; index < FID_NUM_FIELDS; ++index)
	{
		_states[index] = requested[index];
		if (mode == Mode::USERNAME_PASSWORD && !_userSid.empty())
		{
			if (index == FID_LARGE_TEXT && (_configuration->provider.scenario == CPUS_CREDUI || _configuration->isRemoteSession))
				_states[index].cpfs = CPFS_DISPLAY_IN_BOTH;
			if (index == FID_USERNAME) _states[index] = { CPFS_HIDDEN, CPFIS_NONE };
			if (index == FID_PASSWORD) _states[index].cpfis = CPFIS_FOCUSED;
		}
		if (_events)
		{
			_events->SetFieldState(EventCredential(), index, _states[index].cpfs);
			_events->SetFieldInteractiveState(EventCredential(), index, _states[index].cpfis);
		}
	}
	_submitLabel = mode == Mode::FIDO ? UiText(UiTextId::VerifyKeyButton) :
		(mode == Mode::CHANGE_PASSWORD ? UiText(UiTextId::ChangePasswordButton) : UiText(UiTextId::ContinueButton));
	if (_events)
	{
		_events->SetFieldString(EventCredential(), FID_SUBMIT_BUTTON, _submitLabel);
		DWORD adjacentTo = FID_PASSWORD;
		GetSubmitButtonValue(FID_SUBMIT_BUTTON, &adjacentTo);
		_events->SetFieldSubmitButton(EventCredential(), FID_SUBMIT_BUTTON, adjacentTo);
	}
	return S_OK;
}

void CCredential::ResetMfa()
{
	_authorizedUntil = 0;
	_keyVerified = false;
	_submitted = false;
	_passwordChangeAuthorized = false;
	if (_challenge)
	{
		auto session = std::move(_challenge->sessionId);
		_challenge.reset();
		_broker.CancelSession(session);
	}
	_sid.clear();
	_selectedDevice.reset();
	ClearPin();
	SetStatus(L"", nullptr);
}

void CCredential::ClearPin()
{
	ClearSecret(_configuration->credential.fidoPin);
	if (_events) _events->SetFieldString(EventCredential(), FID_FIDO_PIN, L"");
}

HRESULT CCredential::Disconnect()
{
	return FullReset();
}

HRESULT CCredential::Connect(IQueryContinueWithStatus* query)
{
	try { return Authenticate(query); }
	catch (...)
	{
		FullReset();
		SetStatus(UiText(UiTextId::SignInVerificationUnavailable), query);
		return E_FAIL;
	}
}

HRESULT CCredential::Authenticate(IQueryContinueWithStatus* query)
{
	if (_retired) return E_UNEXPECTED;
	if (_submitted) return E_UNEXPECTED;
	_authorizedUntil = 0;
	const auto keepGoing = [query] { return !query || query->QueryContinue() == S_OK; };
	auto cancelled = [&]()
	{
		if (!keepGoing())
		{
			FullReset();
			return true;
		}
		return false;
	};
	if (cancelled()) return HRESULT_FROM_WIN32(ERROR_CANCELLED);
	auto expired = [&]()
	{
		if (!_challenge || !_challenge->request.deadlineMs || GetTickCount64() < _challenge->request.deadlineMs) return false;
		FullReset();
		SetStatus(UiText(UiTextId::KeyVerificationExpired), query);
		return true;
	};
	if (expired()) return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
	if (_configuration->mode == Mode::CHANGE_PASSWORD)
		return _passwordChangeAuthorized ? S_OK : E_ACCESSDENIED;
	if (_configuration->credential.username.empty() || _configuration->credential.password.empty())
	{
		SetStatus(InitialPrompt(), query);
		return E_INVALIDARG;
	}

	if (!_challenge)
	{
		_keyVerified = false;
		std::wstring username, computer, sid;
		DWORD accountError = ERROR_SUCCESS;
		if (!localfido::ResolveLocalAccount(_configuration->credential.username, username, computer, sid, &accountError))
		{
			SetStatus(UiText(UiTextId::LocalAccountsOnly), query);
			return HRESULT_FROM_WIN32(accountError);
		}
		if ((!_userSid.empty() && _wcsicmp(sid.c_str(), _userSid.c_str()) != 0) ||
			!localfido::PermittedCredUiUser(_configuration->provider.flags, username, sid))
		{
			FullReset();
			SetStatus(UiText(UiTextId::AccountNotAllowed), query);
			return E_ACCESSDENIED;
		}
		_configuration->credential.username = username;
		_sid = sid;
		localfido::AuthenticationChallenge challenge;
		std::wstring brokerError;
		if (!_broker.BeginAuthentication(sid, challenge, brokerError))
		{
			FullReset();
			SetStatus(UiText(UiTextId::SignInVerificationUnavailable), query);
			return E_ACCESSDENIED;
		}
		if (!challenge.enforced)
		{
			if (cancelled()) return HRESULT_FROM_WIN32(ERROR_CANCELLED);
			if (!RegistryReader::AllowsPasswordOnly(sid))
			{
				FullReset();
				SetStatus(UiText(UiTextId::MfaPolicyUnavailable), query);
				return E_ACCESSDENIED;
			}
			_authorizedUntil = GetTickCount64() + 15000;
			if (_configuration->provider.scenario != CPUS_CREDUI)
				SetStatus(UiText(UiTextId::PreparingWindowsSignIn), query);
			return S_OK;
		}
		const auto pending = std::make_shared<localfido::AuthenticationChallenge>(std::move(challenge));
		_challenge = pending;
		if (cancelled() || pending != _challenge) return HRESULT_FROM_WIN32(ERROR_CANCELLED);
		if (_configuration->provider.scenario == CPUS_CREDUI ||
			(_configuration->isRemoteSession && !_configuration->useHostUsb))
		{
			HWND owner = nullptr;
			const HRESULT windowStatus = _events ? _events->OnCreatingWindow(&owner) : S_OK;
			SetStatus(UiText(UiTextId::WindowsKeyPrompt), query);
			if (pending != _challenge) return HRESULT_FROM_WIN32(ERROR_CANCELLED);
			FIDOSignResponse assertion;
			const HRESULT result = FAILED(windowStatus) ? windowStatus : localfido::WindowsAssertion(owner, *pending,
				assertion, query ? std::function<bool()>(keepGoing) : std::function<bool()>{});
			if (pending != _challenge || cancelled()) return HRESULT_FROM_WIN32(ERROR_CANCELLED);
			if (expired()) return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
			if (FAILED(result))
			{
				FullReset();
				auto message = _configuration->isRemoteSession ? UiTextId::RemoteKeyUnavailable : UiTextId::WindowsKeyUnavailable;
				if (result == HRESULT_FROM_WIN32(ERROR_CANCELLED)) message = UiTextId::KeyVerificationCancelled;
				else if (result == HRESULT_FROM_WIN32(ERROR_TIMEOUT)) message = UiTextId::KeyVerificationExpired;
				else if (!_configuration->isRemoteSession && (result == E_NOTIMPL || result == HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND)))
					message = UiTextId::WindowsPromptUnavailable;
				SetStatus(UiText(message), query);
				return result;
			}
			return VerifyAssertion(assertion, query);
		}
		auto devices = FIDODevice::GetDevices(keepGoing, _challenge->request.deadlineMs);
		if (cancelled()) return HRESULT_FROM_WIN32(ERROR_CANCELLED);
		if (expired()) return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
		if (devices.empty())
		{
			ResetMfa();
			SetStatus(UiText(UiTextId::NoSecurityKeyDetected), query);
			return HRESULT_FROM_WIN32(ERROR_DEVICE_NOT_AVAILABLE);
		}
		size_t selected = 0;
		if (devices.size() > 1)
		{
			SetStatus(UiText(UiTextId::TouchKey), query);
			const int selectionStatus = FIDODevice::SelectByTouch(devices, selected, keepGoing, _challenge->request.deadlineMs);
			if (selectionStatus == FIDO_ERR_KEEPALIVE_CANCEL)
			{
				FullReset();
				return HRESULT_FROM_WIN32(ERROR_CANCELLED);
			}
			if (cancelled()) return HRESULT_FROM_WIN32(ERROR_CANCELLED);
			if (expired()) return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
			if (selectionStatus != FIDO_OK)
			{
				ResetMfa();
				SetMode(Mode::USERNAME_PASSWORD);
				SetStatus(UiText(UiTextId::KeyVerificationFailed), query);
				return E_ACCESSDENIED;
			}
		}
		_selectedDevice = std::move(devices[selected]);
		if (_selectedDevice->HasPin())
		{
			SetMode(Mode::FIDO);
			SetStatus(UiText(UiTextId::EnterPinAndTouch), query);
			return S_OK;
		}
	}

	if (!_selectedDevice)
	{
		ResetMfa();
		SetMode(Mode::USERNAME_PASSWORD);
		SetStatus(UiText(UiTextId::KeyVerificationFailed), query);
		return E_ACCESSDENIED;
	}
	SetStatus(UiText(UiTextId::TouchKey), query);
	std::string pin = Convert::ToString(_configuration->credential.fidoPin);
	SecretGuard guard(pin);
	ClearPin();
	FIDOSignResponse assertion;
	const int fidoStatus = _selectedDevice->Sign(_challenge->request, _challenge->origin, pin, assertion, keepGoing);
	ClearSecret(pin);
	if (fidoStatus == FIDO_ERR_KEEPALIVE_CANCEL)
	{
		FullReset();
		return HRESULT_FROM_WIN32(ERROR_CANCELLED);
	}
	if (cancelled()) return HRESULT_FROM_WIN32(ERROR_CANCELLED);
	if (expired()) return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
	if (fidoStatus != FIDO_OK)
	{
		ResetMfa();
		SetMode(Mode::USERNAME_PASSWORD);
		SetStatus(UiText(UiTextId::KeyVerificationFailed), query);
		return E_ACCESSDENIED;
	}
	return VerifyAssertion(assertion, query);
}

HRESULT CCredential::VerifyAssertion(const FIDOSignResponse& assertion, IQueryContinueWithStatus* query)
{
	if (!_challenge || _retired) return E_UNEXPECTED;
	std::wstring brokerError;
	if (!_broker.FinishAuthentication(_challenge->sessionId, assertion, brokerError))
	{
		FullReset();
		SetStatus(UiText(UiTextId::KeyVerificationIncomplete), query);
		return E_ACCESSDENIED;
	}
	_challenge.reset();
	_selectedDevice.reset();
	if (query && query->QueryContinue() != S_OK)
	{
		FullReset();
		return HRESULT_FROM_WIN32(ERROR_CANCELLED);
	}
	_keyVerified = true;
	_authorizedUntil = GetTickCount64() + 15000;
	SetStatus(UiText(UiTextId::KeyVerified), query);
	return S_OK;
}

HRESULT CCredential::PackLogon(CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION& serialization)
{
	const auto& provider = _configuration->provider;
	auto& fields = _configuration->credential;
	std::wstring username, computer, sid;
	if (_sid.empty() || !localfido::ResolveLocalAccount(fields.username, username, computer, sid) || sid != _sid ||
		!localfido::PermittedCredUiUser(provider.flags, username, sid)) return E_ACCESSDENIED;
	if (!_keyVerified && !RegistryReader::AllowsPasswordOnly(sid)) return E_ACCESSDENIED;
	ULONG package = 0;
	HRESULT status = localfido::NegotiatePackage(package);
	if (FAILED(status)) return status;
	if (_configuration->mode == Mode::CHANGE_PASSWORD)
		status = localfido::PackChange(computer, username, fields.password, fields.newPassword1, serialization);
	else if (provider.scenario == CPUS_CREDUI)
		status = PackCredUi(computer + L"\\" + username, fields.password, provider.flags, serialization);
	else
	{
		PWSTR protectedPassword = nullptr;
		status = ProtectIfNecessaryAndCopyPassword(fields.password.c_str(), &protectedPassword);
		if (FAILED(status)) return status;
		status = localfido::PackInteractive(computer, username, protectedPassword,
			provider.scenario == CPUS_UNLOCK_WORKSTATION, serialization);
		SecureZeroMemory(protectedPassword, (wcslen(protectedPassword) + 1) * sizeof(wchar_t));
		CoTaskMemFree(protectedPassword);
	}
	if (FAILED(status)) return status;
	serialization.ulAuthenticationPackage = package;
	serialization.clsidCredentialProvider = CLSID_CSample;
	return S_OK;
}

HRESULT CCredential::GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* response,
	CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* serialization, PWSTR* statusText,
	CREDENTIAL_PROVIDER_STATUS_ICON* statusIcon)
{
	if (!response || !serialization || !statusText || !statusIcon) return E_INVALIDARG;
	*response = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
	*statusText = nullptr;
	*statusIcon = CPSI_NONE;
	ZeroMemory(serialization, sizeof(*serialization));
	if (_retired) return E_UNEXPECTED;
	if (_submitted) return S_OK;
	const bool change = _configuration->mode == Mode::CHANGE_PASSWORD;
	const bool credUi = _configuration->provider.scenario == CPUS_CREDUI;
	if (change)
	{
		const auto& fields = _configuration->credential;
		if (credUi || !_passwordChangeAuthorized || fields.newPassword1.empty() || fields.newPassword1 != fields.newPassword2)
		{
			const PCWSTR message = UiText(UiTextId::PasswordUpdateFailed);
			SetStatus(message, nullptr);
			SHStrDupW(message, statusText);
			*statusIcon = CPSI_ERROR;
			return S_OK;
		}
		_passwordChangeAuthorized = false;
	}
	else
	{
		if (credUi && !_authorizedUntil && FAILED(Connect(nullptr)))
		{
			if (*_status)
			{
				SHStrDupW(_status, statusText);
				*statusIcon = CPSI_ERROR;
			}
			return S_OK;
		}
		if (!_authorizedUntil) return S_OK;
		if (GetTickCount64() >= std::exchange(_authorizedUntil, 0))
		{
			FullReset();
			SetStatus(UiText(UiTextId::KeyVerificationExpired), nullptr);
			return S_OK;
		}
	}
	HRESULT status = E_FAIL;
	try { status = PackLogon(*serialization); }
	catch (const std::bad_alloc&) { status = E_OUTOFMEMORY; }
	if (FAILED(status))
	{
		FullReset();
		return status;
	}
	if (credUi || change) FullReset();
	_submitted = true;
	*response = CPGSR_RETURN_CREDENTIAL_FINISHED;
	return S_OK;
}

HRESULT CCredential::ReportResult(NTSTATUS status, NTSTATUS substatus, PWSTR* statusText,
	CREDENTIAL_PROVIDER_STATUS_ICON* statusIcon)
{
	if (!statusText || !statusIcon) return E_INVALIDARG;
	*statusText = nullptr;
	*statusIcon = CPSI_NONE;
	if (_submitted && !_sid.empty() && _configuration->provider.scenario != CPUS_CREDUI &&
		(status == STATUS_PASSWORD_MUST_CHANGE || status == STATUS_PASSWORD_EXPIRED ||
		substatus == STATUS_PASSWORD_MUST_CHANGE || substatus == STATUS_PASSWORD_EXPIRED))
	{
		_submitted = false;
		_passwordChangeAuthorized = true;
		ClearPin();
		SetMode(Mode::CHANGE_PASSWORD);
		const PCWSTR message = UiText(UiTextId::PasswordMustChange);
		SetStatus(message, nullptr);
		SHStrDupW(message, statusText);
		*statusIcon = CPSI_WARNING;
		return S_OK;
	}
	FullReset();
	if (status == STATUS_SUCCESS) return S_OK;
	const bool wrongPassword = status == STATUS_WRONG_PASSWORD || substatus == STATUS_WRONG_PASSWORD;
	const PCWSTR message = UiText(wrongPassword ? UiTextId::PasswordVerificationFailed : UiTextId::SignInFailed);
	SetStatus(message, nullptr);
	SHStrDupW(message, statusText);
	*statusIcon = CPSI_ERROR;
	return S_OK;
}

HRESULT CCredential::FullReset()
{
	ResetMfa();
	_configuration->ClearSecrets();
	for (const auto field : { FID_PASSWORD, FID_NEW_PASS_1, FID_NEW_PASS_2 })
	{
		if (_events) _events->SetFieldString(EventCredential(), field, L"");
	}
	SetMode(Mode::USERNAME_PASSWORD);
	return S_OK;
}
