#pragma once

#include "BrokerClient.h"
#include "Configuration.h"
#include "Dll.h"
#include "FIDODevice.h"
#include "helpers.h"
#include "scenario.h"
#include "LocalAccount.h"

#include <credentialprovider.h>
#include <memory>
#include <optional>
#include <string>
#include <vector>

class CCredential : public IConnectableCredentialProviderCredential, public ICredentialProviderCredential2
{
public:
	IFACEMETHODIMP_(ULONG) AddRef() noexcept override { return InterlockedIncrement(&_references); }
	IFACEMETHODIMP_(ULONG) Release() noexcept override
	{
		const LONG value = InterlockedDecrement(&_references);
		if (!value) delete this;
		return value;
	}
	IFACEMETHODIMP QueryInterface(REFIID riid, void** value) noexcept override
	{
		static const QITAB interfaces[] = {
			QITABENTMULTI(CCredential, ICredentialProviderCredential, IConnectableCredentialProviderCredential),
			QITABENT(CCredential, IConnectableCredentialProviderCredential),
			QITABENT(CCredential, ICredentialProviderCredential2),
			{ 0 }
		};
		return QISearch(this, interfaces, riid, value);
	}

	IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents* events) override;
	IFACEMETHODIMP UnAdvise() override;
	IFACEMETHODIMP SetSelected(BOOL* autoLogon) override;
	IFACEMETHODIMP SetDeselected() override;
	IFACEMETHODIMP GetUserSid(PWSTR* sid) override;
	IFACEMETHODIMP GetFieldState(DWORD field, CREDENTIAL_PROVIDER_FIELD_STATE* state,
		CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* interactive) override;
	IFACEMETHODIMP GetStringValue(DWORD field, PWSTR* value) override;
	IFACEMETHODIMP GetBitmapValue(DWORD field, HBITMAP* bitmap) override;
	IFACEMETHODIMP GetCheckboxValue(DWORD, BOOL*, PWSTR*) override { return E_NOTIMPL; }
	IFACEMETHODIMP GetComboBoxValueCount(DWORD field, DWORD* count, DWORD* selected) override;
	IFACEMETHODIMP GetComboBoxValueAt(DWORD field, DWORD item, PWSTR* value) override;
	IFACEMETHODIMP GetSubmitButtonValue(DWORD field, DWORD* adjacentTo) override;
	IFACEMETHODIMP SetStringValue(DWORD field, PCWSTR value) override;
	IFACEMETHODIMP SetCheckboxValue(DWORD, BOOL) override { return E_NOTIMPL; }
	IFACEMETHODIMP SetComboBoxSelectedValue(DWORD field, DWORD selected) override;
	IFACEMETHODIMP CommandLinkClicked(DWORD) override { return E_NOTIMPL; }
	IFACEMETHODIMP GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* response,
		CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* serialization, PWSTR* statusText,
		CREDENTIAL_PROVIDER_STATUS_ICON* statusIcon) override;
	IFACEMETHODIMP ReportResult(NTSTATUS status, NTSTATUS substatus, PWSTR* statusText,
		CREDENTIAL_PROVIDER_STATUS_ICON* statusIcon) override;
	IFACEMETHODIMP Connect(IQueryContinueWithStatus* query) override;
	IFACEMETHODIMP Disconnect() override;

	explicit CCredential(std::shared_ptr<Configuration> configuration);
	~CCredential();
	HRESULT Initialize(PCWSTR username = nullptr, PCWSTR userSid = nullptr);
	HRESULT FullReset();
	bool AutoSubmitReady() const;
	void Retire();

private:
	ICredentialProviderCredential* EventCredential() { return static_cast<IConnectableCredentialProviderCredential*>(this); }
	PCWSTR InitialPrompt() const;
	HRESULT SetMode(Mode mode);
	CREDENTIAL_PROVIDER_FIELD_STATE StatusFieldState() const;
	void SetStatus(PCWSTR text, IQueryContinueWithStatus* query);
	HRESULT Authenticate(IQueryContinueWithStatus* query);
	struct UsbOperation;
	HRESULT AuthenticateUsb(IQueryContinueWithStatus* query);
	bool WatchUsb();
	void StopUsbWatch();
	void OnUsbReady();
	static LRESULT CALLBACK UsbWindowProc(HWND window, UINT message, WPARAM parameter, LPARAM data);
	HRESULT VerifyAssertion(const FIDOSignResponse& assertion, IQueryContinueWithStatus* query);
	void ResetMfa();
	void ClearPin();
	HRESULT PackLogon(CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION& serialization);

	LONG _references = 1;
	std::weak_ptr<Configuration> _owner;
	std::unique_ptr<Configuration> _configuration;
	FIELD_STATE_PAIR _states[FID_NUM_FIELDS]{};
	PCWSTR _status = L"";
	PCWSTR _submitLabel = L"";
	ICredentialProviderCredentialEvents* _events = nullptr;
	localfido::BrokerClient _broker;
	std::shared_ptr<localfido::AuthenticationChallenge> _challenge;
	std::shared_ptr<UsbOperation> _usb;
	HWND _usbWindow = nullptr;
	std::optional<FIDODevice> _selectedDevice;
	std::wstring _userSid;
	std::wstring _sid;
	bool _retired = false;
	ULONGLONG _authorizedUntil = 0;
	bool _keyVerified = false;
	bool _submitted = false;
	bool _passwordChangeAuthorized = false;
};
