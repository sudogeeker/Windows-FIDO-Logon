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
#include <atomic>
#include <cwchar>
#include <new>
#include <utility>
#include <wrl/client.h>

namespace
{
	constexpr wchar_t kUsbWindowClass[] = L"WindowsFidoLogon.UsbCompletion";
}

struct CCredential::UsbOperation
{
	std::shared_ptr<const localfido::AuthenticationChallenge> challenge;
	std::optional<FIDODevice> device;
	std::string pin;
	FIDOSignResponse assertion;
	bool needsPin = false;
	int status = FIDO_ERR_INTERNAL;
	std::atomic<bool> cancelled{ false };
	HANDLE ready = nullptr;

	~UsbOperation()
	{
		ClearSecret(pin);
		if (ready) CloseHandle(ready);
	}

	int Run(const std::function<bool()>& keepGoing, const std::function<void()>& touch)
	{
		const auto& request = challenge->request;
		if (!device)
		{
			auto devices = FIDODevice::GetDevices(keepGoing, request.deadlineMs);
			if (!keepGoing()) return FIDO_ERR_KEEPALIVE_CANCEL;
			if (devices.empty()) return FIDO_ERR_NOTFOUND;
			size_t selected = 0;
			if (devices.size() > 1)
			{
				if (touch) touch();
				const int result = FIDODevice::SelectByTouch(devices, selected, keepGoing, request.deadlineMs);
				if (result != FIDO_OK) return result;
			}
			device = std::move(devices[selected]);
			if (device->HasPin())
			{
				needsPin = true;
				return FIDO_OK;
			}
		}
		if (touch) touch();
		return device->Sign(request, challenge->origin, pin, assertion, keepGoing);
	}

	static void CALLBACK Worker(PTP_CALLBACK_INSTANCE, void* context) noexcept
	{
		std::unique_ptr<std::shared_ptr<UsbOperation>> owner(static_cast<std::shared_ptr<UsbOperation>*>(context));
		auto& work = **owner;
		try { work.status = work.Run([&work] { return !work.cancelled.load(); }, {}); }
		catch (...) { work.status = FIDO_ERR_INTERNAL; }
		ClearSecret(work.pin);
		SetEvent(work.ready);
	}

	static bool Start(const std::shared_ptr<UsbOperation>& work)
	{
		work->ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
		if (!work->ready) return false;
		auto context = new std::shared_ptr<UsbOperation>(work);
		TP_CALLBACK_ENVIRON environment;
		InitializeThreadpoolEnvironment(&environment);
		SetThreadpoolCallbackLibrary(&environment, HINST_THISDLL);
		SetThreadpoolCallbackRunsLong(&environment);
		const BOOL queued = TrySubmitThreadpoolCallback(Worker, context, &environment);
		DestroyThreadpoolEnvironment(&environment);
		if (!queued) delete context;
		return queued != FALSE;
	}
};

CCredential::CCredential(std::shared_ptr<Configuration> configuration) :
	_owner(configuration), _configuration(std::make_unique<Configuration>())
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
	StopUsbWatch();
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
	if (_configuration->provider.scenario == CPUS_CREDUI && (_challenge || (_authorizedUntil && !AutoSubmitReady()))) FullReset();
	return S_OK;
}

bool CCredential::AutoSubmitReady() const
{
	const auto owner = _owner.lock();
	return owner && owner->provider.autoSubmit == this && owner->provider.events &&
		_keyVerified && !_retired && !_submitted && GetTickCount64() < _authorizedUntil;
}

HRESULT CCredential::SetSelected(BOOL* autoLogon)
{
	if (!autoLogon) return E_INVALIDARG;
	*autoLogon = AutoSubmitReady() ? TRUE : FALSE;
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
	switch (_configuration->mode)
	{
	case Mode::CHANGE_PASSWORD: *adjacentTo = FID_NEW_PASS_2; break;
	case Mode::FIDO: *adjacentTo = FID_FIDO_PIN; break;
	case Mode::CREDUI_WAIT: *adjacentTo = FID_SMALL_TEXT; break;
	default: *adjacentTo = FID_PASSWORD; break;
	}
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
	case FID_FIDO_PIN:
		if (*value && _configuration->provider.scenario == CPUS_CREDUI &&
			(_configuration->mode != Mode::FIDO || !_selectedDevice)) return E_ACCESSDENIED;
		target = &_configuration->credential.fidoPin;
		break;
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

CREDENTIAL_PROVIDER_FIELD_STATE CCredential::StatusFieldState() const
{
	return _configuration->provider.scenario == CPUS_CREDUI && !*_status ? CPFS_HIDDEN : CPFS_DISPLAY_IN_SELECTED_TILE;
}

void CCredential::SetStatus(PCWSTR text, IQueryContinueWithStatus* query)
{
	_status = text;
	const auto state = StatusFieldState();
	const bool changed = std::exchange(_states[FID_SMALL_TEXT].cpfs, state) != state;
	if (query) query->SetStatusMessage(text);
	if (_events) _events->SetFieldString(EventCredential(), FID_SMALL_TEXT, text);
	if (_events && changed) _events->SetFieldState(EventCredential(), FID_SMALL_TEXT, state);
}

HRESULT CCredential::SetMode(Mode mode)
{
	_configuration->mode = mode;
	const FIELD_STATE_PAIR* requested = (mode == Mode::FIDO || mode == Mode::CREDUI_WAIT) ? s_rgScenarioFido :
		(mode == Mode::CHANGE_PASSWORD ? s_rgScenarioChangePassword : s_rgScenarioUsernamePassword);
	for (DWORD index = 0; index < FID_NUM_FIELDS; ++index)
	{
		_states[index] = requested[index];
		if (index == FID_SMALL_TEXT) _states[index].cpfs = StatusFieldState();
		if (mode == Mode::CREDUI_WAIT && (index == FID_FIDO_PIN || (index == FID_SUBMIT_BUTTON && !_keyVerified)))
			_states[index] = { CPFS_HIDDEN, CPFIS_NONE };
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
	StopUsbWatch();
	_authorizedUntil = 0;
	_keyVerified = false;
	_submitted = false;
	_passwordChangeAuthorized = false;
	if (_usb)
	{
		_usb->cancelled = true;
		_usb.reset();
	}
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
	if (_configuration->mode == Mode::CREDUI_WAIT && _keyVerified)
	{
		if (GetTickCount64() < _authorizedUntil) return S_OK;
		FullReset();
		SetStatus(UiText(UiTextId::KeyVerificationExpired), query);
		return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
	}
	_authorizedUntil = 0;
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

	if (_challenge && !_usb && !_selectedDevice) return E_UNEXPECTED;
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
		bool windowsPrompt = _configuration->isRemoteSession && !_configuration->useHostUsb;
		if (_configuration->provider.scenario == CPUS_CREDUI)
		{
			const auto desktop = (_configuration->provider.flags & CREDUIWIN_SECURE_PROMPT) ?
				localfido::CredUiDesktop::Secure : localfido::CurrentCredUiDesktop();
			windowsPrompt = desktop == localfido::CredUiDesktop::Interactive;
			if (!windowsPrompt && (_configuration->isRemoteSession || desktop == localfido::CredUiDesktop::Unavailable))
			{
				FullReset();
				SetStatus(UiText(_configuration->isRemoteSession ? UiTextId::RemoteKeyUnavailable :
					UiTextId::WindowsPromptUnavailable), query);
				return E_ACCESSDENIED;
			}
		}
		if (windowsPrompt)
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
	}
	return AuthenticateUsb(query);
}

bool CCredential::WatchUsb()
{
	WNDCLASSW type{};
	type.hInstance = HINST_THISDLL;
	type.lpszClassName = kUsbWindowClass;
	type.lpfnWndProc = UsbWindowProc;
	if (!RegisterClassW(&type) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;
	_usbWindow = CreateWindowExW(0, kUsbWindowClass, nullptr, 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, HINST_THISDLL, nullptr);
	if (!_usbWindow)
	{
		UnregisterClassW(kUsbWindowClass, HINST_THISDLL);
		return false;
	}
	SetLastError(ERROR_SUCCESS);
	SetWindowLongPtrW(_usbWindow, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(this));
	return GetLastError() == ERROR_SUCCESS && SetTimer(_usbWindow, 1, 50, nullptr) != 0;
}

void CCredential::StopUsbWatch()
{
	if (!_usbWindow) return;
	const auto owner = _owner.lock();
	if (owner && owner->provider.autoSubmit == this) owner->provider.autoSubmit = nullptr;
	SetWindowLongPtrW(_usbWindow, GWLP_USERDATA, 0);
	DestroyWindow(std::exchange(_usbWindow, nullptr));
	UnregisterClassW(kUsbWindowClass, HINST_THISDLL);
}

LRESULT CALLBACK CCredential::UsbWindowProc(HWND window, UINT message, WPARAM parameter, LPARAM data)
{
	if (message != WM_TIMER) return DefWindowProcW(window, message, parameter, data);
	Microsoft::WRL::ComPtr<CCredential> credential = reinterpret_cast<CCredential*>(GetWindowLongPtrW(window, GWLP_USERDATA));
	if (credential && credential->_usbWindow == window) credential->OnUsbReady();
	return 0;
}

void CCredential::OnUsbReady()
{
	if (!_usb)
	{
		if (_authorizedUntil && GetTickCount64() >= _authorizedUntil)
		{
			FullReset();
			SetStatus(UiText(UiTextId::KeyVerificationExpired), nullptr);
		}
		return;
	}
	if (WaitForSingleObject(_usb->ready, 0) == WAIT_TIMEOUT && GetTickCount64() < _usb->challenge->request.deadlineMs) return;
	if (FAILED(Connect(nullptr)) || !_keyVerified || !_authorizedUntil || !_usbWindow) return;
	SetMode(Mode::CREDUI_WAIT);
	const auto owner = _owner.lock();
	if (!owner || !owner->provider.events || !_keyVerified || GetTickCount64() >= _authorizedUntil) return;
	auto& provider = owner->provider;
	Microsoft::WRL::ComPtr<ICredentialProviderEvents> events = provider.events;
	provider.autoSubmit = this;
	if (events->CredentialsChanged(provider.context) != S_OK && provider.autoSubmit == this) provider.autoSubmit = nullptr;
}

HRESULT CCredential::AuthenticateUsb(IQueryContinueWithStatus* query)
{
	const bool credUi = _configuration->provider.scenario == CPUS_CREDUI;
	auto work = _usb;
	if (!work)
	{
		if (_selectedDevice && _configuration->credential.fidoPin.empty())
		{
			SetStatus(UiText(UiTextId::EnterPinAndTouch), query);
			return S_OK;
		}
		work = std::make_shared<UsbOperation>();
		work->challenge = _challenge;
		if (_selectedDevice)
		{
			work->device = std::exchange(_selectedDevice, std::nullopt);
			work->pin = Convert::ToString(_configuration->credential.fidoPin);
			ClearPin();
			if (work->challenge != _challenge) return HRESULT_FROM_WIN32(ERROR_CANCELLED);
			if (work->pin.empty())
			{
				FullReset();
				SetStatus(UiText(UiTextId::KeyVerificationFailed), query);
				return E_INVALIDARG;
			}
		}
		if (credUi)
		{
			if (!UsbOperation::Start(work))
			{
				FullReset();
				SetStatus(UiText(UiTextId::SignInVerificationUnavailable), query);
				return E_FAIL;
			}
			_usb = work;
		}
		else
		{
			work->status = work->Run([&] { return work->challenge == _challenge && (!query || query->QueryContinue() == S_OK); },
				[&] { SetStatus(UiText(UiTextId::TouchKey), query); });
			ClearSecret(work->pin);
		}
	}
	const DWORD wait = credUi ? WaitForSingleObject(work->ready, _usbWindow ? 0 : 150) : WAIT_OBJECT_0;
	if (query && query->QueryContinue() != S_OK)
	{
		FullReset();
		return HRESULT_FROM_WIN32(ERROR_CANCELLED);
	}
	if (work->challenge != _challenge) return HRESULT_FROM_WIN32(ERROR_CANCELLED);
	if (wait == WAIT_TIMEOUT)
	{
		if (_usbWindow) return S_OK;
		if (!WatchUsb())
		{
			FullReset();
			SetStatus(UiText(UiTextId::SignInVerificationUnavailable), query);
			return E_FAIL;
		}
		SetStatus(UiText(UiTextId::WaitingForKey), query);
		SetMode(Mode::CREDUI_WAIT);
		return S_OK;
	}
	if (wait != WAIT_OBJECT_0)
	{
		FullReset();
		SetStatus(UiText(UiTextId::SignInVerificationUnavailable), query);
		return E_FAIL;
	}
	_usb.reset();
	const int status = work->status;
	if (status == FIDO_ERR_KEEPALIVE_CANCEL)
	{
		FullReset();
		if (credUi) SetStatus(UiText(UiTextId::KeyVerificationCancelled), query);
		return HRESULT_FROM_WIN32(ERROR_CANCELLED);
	}
	if (status == FIDO_ERR_TIMEOUT || status == FIDO_ERR_USER_ACTION_TIMEOUT || status == FIDO_ERR_ACTION_TIMEOUT ||
		GetTickCount64() >= work->challenge->request.deadlineMs)
	{
		FullReset();
		SetStatus(UiText(UiTextId::KeyVerificationExpired), query);
		return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
	}
	if (status != FIDO_OK)
	{
		if (credUi) FullReset();
		else { ResetMfa(); SetMode(Mode::USERNAME_PASSWORD); }
		const bool missing = status == FIDO_ERR_NOTFOUND;
		SetStatus(UiText(missing ? UiTextId::NoSecurityKeyDetected : UiTextId::KeyVerificationFailed), query);
		return missing ? HRESULT_FROM_WIN32(ERROR_DEVICE_NOT_AVAILABLE) : E_ACCESSDENIED;
	}
	if (work->needsPin)
	{
		StopUsbWatch();
		_selectedDevice = std::move(work->device);
		SetMode(Mode::FIDO);
		SetStatus(UiText(UiTextId::EnterPinAndTouch), query);
		return S_OK;
	}
	return VerifyAssertion(work->assertion, query);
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
			if (SUCCEEDED(SHStrDupW(message, statusText)))
			{
				*statusIcon = CPSI_ERROR;
				if (credUi) SetStatus(L"", nullptr);
				else SetStatus(message, nullptr);
			}
			else SetStatus(message, nullptr);
			return S_OK;
		}
		_passwordChangeAuthorized = false;
	}
	else
	{
		if (credUi && !_authorizedUntil && FAILED(Connect(nullptr)))
		{
			if (*_status && SUCCEEDED(SHStrDupW(_status, statusText)))
			{
				*statusIcon = CPSI_ERROR;
				SetStatus(L"", nullptr);
			}
			return S_OK;
		}
		if (!_authorizedUntil) return S_OK;
		if (GetTickCount64() >= std::exchange(_authorizedUntil, 0))
		{
			FullReset();
			const PCWSTR message = UiText(UiTextId::KeyVerificationExpired);
			if (credUi && SUCCEEDED(SHStrDupW(message, statusText))) *statusIcon = CPSI_ERROR;
			else SetStatus(message, nullptr);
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
	if (SUCCEEDED(SHStrDupW(message, statusText))) *statusIcon = CPSI_ERROR;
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
