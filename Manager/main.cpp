#include "BrokerClient.h"
#include "Convert.h"
#include "CredentialProviderFilters.h"
#include "FIDODevice.h"
#include "FIDOException.h"
#include "FIDORegistrationRequest.h"
#include "LocalAccount.h"

#include <Windows.h>
#include <objbase.h>
#include <shellapi.h>
#include <algorithm>
#include <atomic>
#include <functional>
#include <memory>
#include <thread>
#include <cstdlib>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace
{
	constexpr int IDC_KEYS = 100;
	constexpr int IDC_ADD_KEY = 101;
	constexpr int IDC_TEST_KEY = 102;
	constexpr int IDC_REMOVE_KEY = 103;
	constexpr int IDC_ENABLE = 104;
	constexpr int IDC_DISABLE = 105;
	constexpr int IDC_REFRESH = 106;
	constexpr int IDI_APP_ICON = 101;
	constexpr UINT WM_UI_CALL = WM_APP + 1;
	constexpr UINT WM_OPERATION_DONE = WM_APP + 2;
	constexpr UINT WM_INITIAL_REFRESH = WM_APP + 3;
	void Progress(HWND window, const std::wstring& text);

	// All HWND mutations and dialogs run on the window's thread. The worker waits
	// here only for user interaction; broker/USB I/O never runs on the UI thread.
	void OnUi(HWND window, const std::function<void()>& action)
	{
		if (GetCurrentThreadId() == GetWindowThreadProcessId(window, nullptr)) action();
		else SendMessageW(window, WM_UI_CALL, 0, reinterpret_cast<LPARAM>(&action));
	}

	int ShowMessage(HWND owner, const std::wstring& text, const std::wstring& title, UINT flags)
	{
		int result = IDCANCEL;
		OnUi(owner, [&] { result = MessageBoxW(owner, text.c_str(), title.c_str(), flags); });
		return result;
	}
	constexpr wchar_t kOurFilterGuid[] = L"{54B25B17-C7AE-4C2B-B3C4-E3B29A73D9B1}";
	constexpr wchar_t kFilterRegistry[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Provider Filters";

	struct FilterConflict
	{
		std::wstring clsid;
		std::wstring name;
	};

	std::optional<FilterConflict> FindConflictingFilter()
	{
		HKEY key = nullptr;
		const LONG opened = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kFilterRegistry, 0, KEY_READ | KEY_WOW64_64KEY, &key);
		if (opened == ERROR_FILE_NOT_FOUND) return std::nullopt;
		if (opened != ERROR_SUCCESS) throw std::runtime_error("Unable to inspect installed Credential Provider Filters.");
		for (DWORD index = 0;; ++index)
		{
			wchar_t name[128]{};
			DWORD length = ARRAYSIZE(name);
			const LONG status = RegEnumKeyExW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr);
			if (status == ERROR_NO_MORE_ITEMS) break;
			if (status != ERROR_SUCCESS) { RegCloseKey(key); throw std::runtime_error("Unable to enumerate Credential Provider Filters."); }
			if (_wcsicmp(name, kOurFilterGuid) == 0 || localfido::IsWindowsGenericFilter(name)) continue;
			HKEY filter = nullptr;
			std::wstring displayName = L"Unknown provider filter";
			if (RegOpenKeyExW(key, name, 0, KEY_READ | KEY_WOW64_64KEY, &filter) == ERROR_SUCCESS)
			{
				wchar_t value[256]{};
				DWORD bytes = sizeof(value);
				DWORD type = 0;
				if (RegQueryValueExW(filter, nullptr, nullptr, &type, reinterpret_cast<LPBYTE>(value), &bytes) == ERROR_SUCCESS &&
					(type == REG_SZ || type == REG_EXPAND_SZ) && value[0] != L'\0')
					displayName = value;
				RegCloseKey(filter);
			}
			RegCloseKey(key);
			return FilterConflict{ name, displayName };
		}
		RegCloseKey(key);
		return std::nullopt;
	}

	int DpiFor(HWND window)
	{
		const auto function = reinterpret_cast<UINT(WINAPI*)(HWND)>(GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetDpiForWindow"));
		return function && window ? static_cast<int>(function(window)) : 96;
	}

	int Scale(HWND window, int value)
	{
		return MulDiv(value, DpiFor(window), 96);
	}

	HMENU ControlId(int value)
	{
		return reinterpret_cast<HMENU>(static_cast<INT_PTR>(value));
	}

	template<typename Character>
	void ClearSecret(std::basic_string<Character>& value)
	{
		if (!value.empty()) SecureZeroMemory(value.data(), value.size() * sizeof(Character));
		value.clear();
	}

	struct Secrets
	{
		std::wstring password, entered, confirmation;
		std::string pin;
		~Secrets()
		{
			ClearSecret(password);
			ClearSecret(entered);
			ClearSecret(confirmation);
			ClearSecret(pin);
		}
	};

	struct PromptState
	{
		std::wstring message;
		std::wstring value;
		bool password = false;
		bool accepted = false;
		HWND edit = nullptr;
		HFONT font = nullptr;
		int messageHeight = 0;
		bool scrollMessage = false;
	};

	LRESULT CALLBACK PromptWindow(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
	{
		auto state = reinterpret_cast<PromptState*>(GetWindowLongPtrW(window, GWLP_USERDATA));
		if (message == WM_NCCREATE)
		{
			state = static_cast<PromptState*>(reinterpret_cast<CREATESTRUCTW*>(lParam)->lpCreateParams);
			SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
		}
		switch (message)
		{
		case WM_CREATE:
		{
			const int margin = Scale(window, 16), width = Scale(window, 420);
			const int editTop = margin + state->messageHeight + Scale(window, 12);
			const int buttonsTop = editTop + Scale(window, 42);
			HWND label = CreateWindowW(state->scrollMessage ? L"EDIT" : L"STATIC", state->message.c_str(), WS_CHILD | WS_VISIBLE |
				(state->scrollMessage ? ES_READONLY | ES_MULTILINE | WS_VSCROLL : 0), margin, margin, width, state->messageHeight, window, nullptr, nullptr, nullptr);
			state->edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP |
				ES_AUTOHSCROLL | (state->password ? ES_PASSWORD : 0), margin, editTop, width, Scale(window, 28), window, nullptr, nullptr, nullptr);
			HWND ok = CreateWindowW(L"BUTTON", L"OK", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, Scale(window, 270), buttonsTop, Scale(window, 78), Scale(window, 30),
				window, ControlId(IDOK), nullptr, nullptr);
			HWND cancel = CreateWindowW(L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | WS_TABSTOP, Scale(window, 358), buttonsTop, Scale(window, 78), Scale(window, 30),
				window, ControlId(IDCANCEL), nullptr, nullptr);
			for (HWND control : { label, state->edit, ok, cancel })
				SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(state->font), FALSE);
			return 0;
		}
		case WM_COMMAND:
			if (HIWORD(wParam) != BN_CLICKED) return 0;
			if (LOWORD(wParam) == IDOK)
			{
				const int length = GetWindowTextLengthW(state->edit);
				state->value.resize(static_cast<size_t>(length) + 1);
				GetWindowTextW(state->edit, state->value.data(), length + 1);
				state->value.resize(static_cast<size_t>(length));
				state->accepted = true;
				DestroyWindow(window);
				return 0;
			}
			if (LOWORD(wParam) == IDCANCEL) { DestroyWindow(window); return 0; }
			break;
		case WM_CLOSE: DestroyWindow(window); return 0;
		}
		return DefWindowProcW(window, message, wParam, lParam);
	}

	bool Prompt(HWND owner, const std::wstring& title, const std::wstring& message, bool password, std::wstring& value)
	{
		if (GetCurrentThreadId() != GetWindowThreadProcessId(owner, nullptr))
		{
			bool accepted = false;
			OnUi(owner, [&] { accepted = Prompt(owner, title, message, password, value); });
			return accepted;
		}
		static bool registered = false;
		if (!registered)
		{
			WNDCLASSW cls{};
			cls.lpfnWndProc = PromptWindow;
			cls.hInstance = GetModuleHandleW(nullptr);
			cls.hCursor = LoadCursorW(nullptr, IDC_ARROW);
			cls.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
			cls.lpszClassName = L"WindowsFidoLogonPrompt";
			if (!RegisterClassW(&cls) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;
			registered = true;
		}
		PromptState state{ message, L"", password };
		state.font = CreateFontW(-MulDiv(10, DpiFor(owner), 72), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
			DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
		HDC dc = GetDC(owner);
		HGDIOBJ oldFont = SelectObject(dc, state.font);
		RECT measured{ 0, 0, Scale(owner, 420), 0 };
		DrawTextW(dc, message.c_str(), -1, &measured, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
		SelectObject(dc, oldFont);
		ReleaseDC(owner, dc);
		MONITORINFO monitor{ sizeof(monitor) };
		GetMonitorInfoW(MonitorFromWindow(owner, MONITOR_DEFAULTTONEAREST), &monitor);
		const int maximumHeight = std::max<int>(Scale(owner, 44), monitor.rcWork.bottom - monitor.rcWork.top - Scale(owner, 180));
		state.messageHeight = std::min(std::max<int>(Scale(owner, 44), measured.bottom), maximumHeight);
		state.scrollMessage = measured.bottom > state.messageHeight;
		const DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU;
		RECT frame{ 0, 0, Scale(owner, 452), state.messageHeight + Scale(owner, 116) };
		AdjustWindowRectExForDpi(&frame, style, FALSE, WS_EX_DLGMODALFRAME, DpiFor(owner));
		RECT ownerRect{};
		GetWindowRect(owner, &ownerRect);
		const int width = frame.right - frame.left, height = frame.bottom - frame.top;
		const int x = std::max(monitor.rcWork.left, std::min((ownerRect.left + ownerRect.right - width) / 2, monitor.rcWork.right - width));
		const int y = std::max(monitor.rcWork.top, std::min((ownerRect.top + ownerRect.bottom - height) / 2, monitor.rcWork.bottom - height));
		EnableWindow(owner, FALSE);
		HWND dialog = CreateWindowExW(WS_EX_DLGMODALFRAME, L"WindowsFidoLogonPrompt", title.c_str(),
			style, x, y, width, height, owner, nullptr,
			GetModuleHandleW(nullptr), &state);
		if (!dialog) { DeleteObject(state.font); EnableWindow(owner, TRUE); return false; }
		ShowWindow(dialog, SW_SHOW);
		SetFocus(state.edit);
		MSG msg{};
		BOOL received = TRUE;
		while (IsWindow(dialog) && (received = GetMessageW(&msg, nullptr, 0, 0)) > 0)
		{
			if (!IsDialogMessageW(dialog, &msg)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
		}
		if (IsWindow(dialog)) DestroyWindow(dialog);
		if (received == 0) PostQuitMessage(static_cast<int>(msg.wParam));
		DeleteObject(state.font);
		EnableWindow(owner, TRUE);
		SetForegroundWindow(owner);
		if (state.accepted) value = std::move(state.value);
		return state.accepted;
	}

	void Error(HWND owner, const std::wstring& text)
	{
		if (!owner) MessageBoxW(nullptr, text.c_str(), L"Windows FIDO Logon", MB_OK | MB_ICONERROR);
		else ShowMessage(owner, text, L"Windows FIDO Logon", MB_OK | MB_ICONERROR);
	}

	std::optional<size_t> ChooseDevice(HWND owner, const std::vector<FIDODevice>& devices, const std::wstring& purpose)
	{
		if (devices.empty()) { Error(owner, L"No compatible CTAP2 ES256 USB security key was found."); return std::nullopt; }
		if (devices.size() == 1) return 0;
		std::wstring message = purpose + L"\r\n";
		for (size_t index = 0; index < devices.size(); ++index)
			message += std::to_wstring(index + 1) + L". " + Convert::ToWString(devices[index].ToString()) + L"\r\n";
		message += L"Enter the device number:";
		std::wstring choice;
		if (!Prompt(owner, L"Choose security key", message, false, choice)) return std::nullopt;
		try
		{
			const size_t index = static_cast<size_t>(std::stoul(choice));
			if (index >= 1 && index <= devices.size()) return index - 1;
		}
		catch (...) {}
		Error(owner, L"Invalid device number.");
		return std::nullopt;
	}

	struct AppState
	{
		HWND window = nullptr;
		HWND list = nullptr;
		HWND subtitle = nullptr;
		HWND addButton = nullptr;
		HWND testButton = nullptr;
		HWND removeButton = nullptr;
		HWND enableButton = nullptr;
		HWND disableButton = nullptr;
		HWND refreshButton = nullptr;
		HWND progress = nullptr;
		std::wstring username;
		std::wstring sid;
		localfido::AccountStatus status;
		HFONT uiFont = nullptr;
		HFONT titleFont = nullptr;
		HICON largeIcon = nullptr;
		HICON smallIcon = nullptr;
		bool busy = false;
		bool statusLoaded = false;
		bool closePending = false;
		bool cancellable = false;
		std::atomic<bool> cancelRequested{ false };
		std::string approvalId;
		std::thread worker;
	};

	void UpdateWindowIcons(AppState& app, UINT dpi)
	{
		const auto instance = reinterpret_cast<HINSTANCE>(GetWindowLongPtrW(app.window, GWLP_HINSTANCE));
		const std::pair<WPARAM, HICON*> targets[] = {
			{ ICON_BIG, &app.largeIcon }, { ICON_SMALL, &app.smallIcon }
		};
		for (const auto& target : targets)
		{
			const bool small = target.first == ICON_SMALL;
			const int width = GetSystemMetricsForDpi(small ? SM_CXSMICON : SM_CXICON, dpi);
			const int height = GetSystemMetricsForDpi(small ? SM_CYSMICON : SM_CYICON, dpi);
			// Load the matching ICO frame on each monitor instead of scaling a 32px HICON.
			const auto icon = static_cast<HICON>(LoadImageW(instance, MAKEINTRESOURCEW(IDI_APP_ICON),
				IMAGE_ICON, width, height, LR_DEFAULTCOLOR));
			if (!icon) continue;
			SendMessageW(app.window, WM_SETICON, target.first, reinterpret_cast<LPARAM>(icon));
			if (*target.second) DestroyIcon(*target.second);
			*target.second = icon;
		}
	}

	struct Operation
	{
		AppState& ui;
		HWND window;
		std::wstring username, sid;
		localfido::AccountStatus status;
		localfido::BrokerClient broker;
		LRESULT selectedItem;
		explicit Operation(AppState& app) : ui(app), window(app.window), username(app.username), sid(app.sid),
			status(app.status), selectedItem(SendMessageW(app.list, LB_GETCURSEL, 0, 0)) {}
		bool Continue() const { return !ui.cancelRequested.load(); }
	};

	struct PendingSession
	{
		localfido::BrokerClient& broker;
		std::string id;
		~PendingSession()
		{
			if (!id.empty())
			{
				try { broker.CancelSession(id); }
				catch (...) {}
			}
		}
	};

	void Progress(HWND window, const std::wstring& text)
	{
		OnUi(window, [&] {
			auto app = reinterpret_cast<AppState*>(GetWindowLongPtrW(window, GWLP_USERDATA));
			SetWindowTextW(app->progress, text.c_str());
		});
	}

	void SetBusy(AppState& app, bool busy)
	{
		app.busy = busy;
		const bool available = !busy && app.statusLoaded && app.approvalId.empty();
		const auto count = app.status.credentials.size();
		const bool selected = available && static_cast<size_t>(SendMessageW(app.list, LB_GETCURSEL, 0, 0)) < count;
		const bool lastProtected = app.status.enforced && count == 1;
		EnableWindow(app.list, available);
		EnableWindow(app.addButton, available && count < localfido::kMaximumCredentialsPerAccount);
		EnableWindow(app.testButton, selected);
		EnableWindow(app.removeButton, selected && !lastProtected);
		EnableWindow(app.enableButton, available && !app.status.enforced && count > 0);
		EnableWindow(app.disableButton, available && app.status.enforced);
		EnableWindow(app.refreshButton, (!busy && app.approvalId.empty()) || (app.cancellable && !app.cancelRequested));
		if (!busy) SetWindowTextW(app.progress, lastProtected ?
			L"MFA requires at least one key. Add another key or disable MFA before removal." : L"");
	}

	struct UsbWait
	{
		Operation& app;
		UsbWait(Operation& operation, const wchar_t* text) : app(operation)
		{
			OnUi(app.window, [&] {
				app.ui.cancellable = true;
				SetWindowTextW(app.ui.progress, text);
				SetWindowTextW(app.ui.refreshButton, L"Cancel");
				EnableWindow(app.ui.refreshButton, app.Continue());
			});
		}
		~UsbWait()
		{
			OnUi(app.window, [&] {
				app.ui.cancellable = false;
				EnableWindow(app.ui.refreshButton, FALSE);
				SetWindowTextW(app.ui.refreshButton, L"Refresh");
			});
		}
	};

	void CancelOperation(AppState& app)
	{
		app.cancelRequested = true;
		EnableWindow(app.refreshButton, FALSE);
		SetWindowTextW(app.progress, L"Cancelling USB operation...");
	}

	bool StartOperation(AppState& app, const std::function<void()>& work)
	{
		if (app.busy || app.closePending) return false;
		app.cancelRequested = false;
		SetBusy(app, true);
		SetWindowTextW(app.progress, L"Working...");
		try
		{
			app.worker = std::thread([window = app.window, work] {
				try { work(); }
				catch (const FIDOException& exception)
				{
					if (exception.getErrorCode() == FIDO_ERR_USER_ACTION_TIMEOUT)
						Error(window, L"The security-key session expired. Please try again.");
					else if (exception.getErrorCode() != FIDO_ERR_KEEPALIVE_CANCEL)
						Error(window, Convert::ToWString(exception.what()));
				}
				catch (const std::exception& exception) { Error(window, Convert::ToWString(exception.what())); }
				catch (...) { Error(window, L"The operation could not be completed."); }
				PostMessageW(window, WM_OPERATION_DONE, 0, 0);
			});
		}
		catch (...)
		{
			SetBusy(app, false);
			SetWindowTextW(app.progress, L"Unable to start operation.");
			return false;
		}
		return true;
	}

	void SetControlFont(HWND control, HFONT font)
	{
		if (control && font) SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
	}

	void LayoutMainWindow(AppState& app, int width, int height)
	{
		const int margin = Scale(app.window, 24);
		const int headerHeight = Scale(app.window, 136);
		const int gap = Scale(app.window, 12);
		const int buttonHeight = Scale(app.window, 38);
		const int listTop = headerHeight + Scale(app.window, 26);
		const int contentWidth = (width - margin * 2);

		const int buttonTop = height - margin - Scale(app.window, 28) - buttonHeight;
		const int buttonWidth = (contentWidth - gap * 2) / 3;
		const int secondRowTop = buttonTop - gap - buttonHeight;
		struct Placement { HWND control; int x, y, width, height; };
		const Placement placements[] = {
			{ app.addButton, margin, buttonTop, buttonWidth, buttonHeight },
			{ app.testButton, margin + buttonWidth + gap, buttonTop, buttonWidth, buttonHeight },
			{ app.removeButton, margin + (buttonWidth + gap) * 2, buttonTop, buttonWidth, buttonHeight },
			{ app.list, margin, listTop, contentWidth, std::max(0, secondRowTop - gap - listTop) },
			{ app.enableButton, margin, secondRowTop, buttonWidth, buttonHeight },
			{ app.disableButton, margin + buttonWidth + gap, secondRowTop, buttonWidth, buttonHeight },
			{ app.refreshButton, margin + (buttonWidth + gap) * 2, secondRowTop, buttonWidth, buttonHeight },
			{ app.subtitle, margin, headerHeight - Scale(app.window, 30), contentWidth, Scale(app.window, 22) },
			{ app.progress, margin, height - margin - Scale(app.window, 20), contentWidth, Scale(app.window, 20) }
		};

		HDWP deferred = BeginDeferWindowPos(ARRAYSIZE(placements));
		for (const auto& placement : placements)
		{
			if (!deferred) break;
			deferred = DeferWindowPos(deferred, placement.control, nullptr, placement.x, placement.y,
				placement.width, placement.height, SWP_NOACTIVATE | SWP_NOZORDER | SWP_NOCOPYBITS);
		}
		const bool positioned = deferred && EndDeferWindowPos(deferred);
		if (!positioned)
		{
			for (const auto& placement : placements)
				SetWindowPos(placement.control, nullptr, placement.x, placement.y, placement.width, placement.height,
					SWP_NOACTIVATE | SWP_NOZORDER | SWP_NOCOPYBITS);
		}
		RedrawWindow(app.window, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW);
	}

	void ApplyWindowFonts(AppState& app)
	{
		const int dpi = DpiFor(app.window);
		if (app.uiFont) DeleteObject(app.uiFont);
		if (app.titleFont) DeleteObject(app.titleFont);
		app.uiFont = CreateFontW(-MulDiv(10, dpi, 72), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
			DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
		app.titleFont = CreateFontW(-MulDiv(18, dpi, 72), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
			DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
		for (HWND control : { app.list, app.subtitle, app.progress, app.addButton, app.testButton, app.removeButton, app.enableButton, app.disableButton, app.refreshButton })
			SetControlFont(control, app.uiFont);
	}

	std::wstring KeyDescription(const localfido::CredentialRecord& item, size_t index)
	{
		return L"#" + std::to_wstring(index + 1) + L"  " + Convert::ToWString(item.createdAt) + L"  [" +
			Convert::ToWString(item.credentialId.substr(0, 12)) + L"]  " + Convert::ToWString(item.label);
	}

	void ClearStatus(AppState& app)
	{
		app.status = {};
		app.statusLoaded = false;
		SendMessageW(app.list, LB_RESETCONTENT, 0, 0);
		SetWindowTextW(app.subtitle, L"MFA status unknown. Refresh to retry.");
		SetBusy(app, app.busy);
	}

	bool Refresh(Operation& app, bool reportError = true)
	{
		Progress(app.window, L"Reading account status...");
		std::wstring error;
		if (!app.broker.GetStatus(app.sid, app.status, error))
		{
			OnUi(app.window, [&] { ClearStatus(app.ui); });
			if (reportError) Error(app.window, error);
			return false;
		}
		bool populated = false;
		OnUi(app.window, [&] {
			app.ui.status = app.status;
			SendMessageW(app.ui.list, LB_RESETCONTENT, 0, 0);
			for (size_t index = 0; index < app.status.credentials.size(); ++index)
			{
				const auto line = KeyDescription(app.status.credentials[index], index);
				if (SendMessageW(app.ui.list, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(line.c_str())) != static_cast<LRESULT>(index))
				{
					ClearStatus(app.ui);
					return;
				}
			}
			populated = app.ui.statusLoaded = true;
			if (app.status.credentials.size() == 1) SendMessageW(app.ui.list, LB_SETCURSEL, 0, 0);
			const auto enrollment = app.status.found ?
				std::to_wstring(app.status.credentials.size()) + (app.status.credentials.size() == 1 ? L" registered key" : L" registered keys") +
				(app.status.enforced ? L"  |  MFA enabled" : L"  |  MFA disabled") : L"Not enrolled on this computer";
			const std::wstring summary = L"Managing local account " + app.username + L"  |  " + enrollment;
			SetWindowTextW(app.ui.subtitle, summary.c_str());
			SetWindowTextW(app.window, L"Windows FIDO Logon");
			InvalidateRect(app.window, nullptr, TRUE);
		});
		if (!populated && reportError) Error(app.window, L"Unable to display the registered keys. Refresh to retry.");
		return populated;
	}

	bool RequestElevation(Operation& app, localfido::ManagementApproval& approval, std::wstring& password)
	{
		approval.username = app.username;
		approval.sid = app.sid;
		std::wstring error;
		const bool prepared = app.broker.PrepareApproval(approval, password, error);
		ClearSecret(password);
		if (!prepared) { Error(app.window, error); return false; }
		PendingSession pending{ app.broker, approval.id };
		if (!app.Continue()) return false;
		std::wstring path(32768, L'\0');
		const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
		if (!length || length >= path.size()) throw std::runtime_error("Unable to locate the Manager.");
		path.resize(length);
		const auto directory = path.substr(0, path.find_last_of(L'\\'));
		const auto arguments = L"--approve " + Convert::ToWString(approval.id);
		Progress(app.window, L"Waiting for administrator approval...");
		SHELLEXECUTEINFOW launch{};
		launch.cbSize = sizeof(launch);
		launch.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
		launch.hwnd = app.window;
		launch.lpVerb = L"runas";
		launch.lpFile = path.c_str();
		launch.lpDirectory = directory.c_str();
		launch.lpParameters = arguments.c_str();
		launch.nShow = SW_SHOWNORMAL;
		const HRESULT initialized = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
		if (FAILED(initialized)) throw std::runtime_error("Unable to initialize administrator approval.");
		const BOOL launched = ShellExecuteExW(&launch);
		const DWORD launchError = launched ? ERROR_SUCCESS : GetLastError();
		CoUninitialize();
		if (!launched || !launch.hProcess)
		{
			if (launchError != ERROR_CANCELLED) Error(app.window, L"Unable to request administrator approval.");
			return false;
		}
		DWORD wait = WAIT_TIMEOUT;
		const auto deadline = GetTickCount64() + 2 * localfido::kSessionLifetimeMs + 15000;
		while (app.Continue() && wait == WAIT_TIMEOUT && GetTickCount64() < deadline)
			wait = WaitForSingleObject(launch.hProcess, 200);
		CloseHandle(launch.hProcess);
		if (wait != WAIT_OBJECT_0 && app.Continue()) Error(app.window, L"Unable to check the approval result. Refresh before retrying.");
		return app.Continue() && Refresh(app);
	}

	std::vector<FIDODevice> FindDevices(Operation& app)
	{
		UsbWait wait(app, L"Finding USB security keys...");
		return FIDODevice::GetDevices(false, [&] { return app.Continue(); });
	}

	bool OfferUsbApproval(Operation& app)
	{
		return ShowMessage(app.window,
			L"No compatible USB key is accessible. Windows may restrict direct USB access. If your key is connected, "
			L"request administrator approval for this operation on " + app.username + L"'s account?",
			L"USB security-key access", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) == IDYES;
	}

	bool ReadPin(HWND owner, bool create, Secrets& secrets)
	{
		if (create)
		{
			if (!Prompt(owner, L"Set security-key PIN", L"Enter a new PIN for this key:", true, secrets.entered) ||
				!Prompt(owner, L"Confirm security-key PIN", L"Enter the same new PIN again:", true, secrets.confirmation)) return false;
			if (secrets.entered != secrets.confirmation) { Error(owner, L"The PIN values did not match."); return false; }
			ClearSecret(secrets.confirmation);
		}
		else if (!Prompt(owner, L"Security-key PIN", L"Enter the PIN for the selected USB security key:", true, secrets.entered))
			return false;
		secrets.pin = Convert::ToString(secrets.entered);
		ClearSecret(secrets.entered);
		if (secrets.pin.empty()) { Error(owner, L"A non-empty PIN is required."); return false; }
		return true;
	}

	bool AddKey(Operation& app, const localfido::ManagementApproval* approval = nullptr)
	{
		Secrets secrets;
		std::wstring label;
		if (approval) label = Convert::ToWString(approval->label);
		else if (!Prompt(app.window, L"Name security key", L"Enter a label for this security key:", false, label)) return false;
		auto devices = FindDevices(app);
		if (!app.Continue()) return false;
		const bool elevate = devices.empty() && !approval && !localfido::IsCurrentProcessElevated();
		std::optional<size_t> selected;
		if (elevate)
		{
			if (!OfferUsbApproval(app)) return false;
		}
		else
		{
			selected = ChooseDevice(app.window, devices, L"Choose the new key to register.");
			if (!selected || !ReadPin(app.window, !devices[*selected].HasPin(), secrets)) return false;
		}
		if (!approval && !Prompt(app.window, L"Authorize enrollment", L"Enter the Windows password for " + app.username + L":",
			true, secrets.password)) return false;
		if (elevate)
		{
			localfido::ManagementApproval pending;
			pending.action = "register";
			pending.label = Convert::ToString(label);
			return RequestElevation(app, pending, secrets.password);
		}
		FIDODevice& device = devices[*selected];
		localfido::RegistrationChallenge registration;
		std::wstring error;
		Progress(app.window, L"Authorizing enrollment...");
		const bool authorized = approval ? app.broker.Approve(*approval, error, &registration) :
			app.broker.BeginRegistration(app.sid, app.username, secrets.password, Convert::ToString(label), registration, error);
		ClearSecret(secrets.password);
		if (!authorized) { Error(app.window, error); return false; }
		PendingSession pending{ app.broker, registration.sessionId };
		if (!app.Continue()) return false;
		if (!device.HasPin())
		{
			Progress(app.window, L"Setting security-key PIN...");
			device.SetPin(secrets.pin, "", registration.deadlineMs);
		}

		FIDORegistrationRequest request;
		request.deadlineMs = registration.deadlineMs;
		request.rpId = registration.rpId;
		request.rpName = "Windows FIDO Logon";
		request.userName = Convert::ToString(app.username);
		request.userDisplayName = request.userName;
		request.userId = registration.userId;
		request.challenge = registration.challenge;
		request.type = "webauthn";
		request.pubKeyCredParams = { {"public-key", COSE_ES256} };
		request.excludeCredentials = registration.excludeCredentials;
		request.residentKey = true;
		request.userVerification = true;
		std::optional<FIDORegistrationResponse> created;
		{
			UsbWait wait(app, L"Touch the new security key to register it...");
			created = device.Register(request, registration.origin, secrets.pin, [&] { return app.Continue(); });
		}
		ClearSecret(secrets.pin);
		if (!created) throw std::runtime_error("The authenticator did not return a credential.");
		Progress(app.window, L"Saving the credential...");
		const bool committed = app.broker.CommitRegistration(registration.sessionId, Convert::ToString(label),
			created->attestationObject, created->clientDataJSON, error);
		pending.id.clear();
		if (!committed)
		{
			const bool refreshed = Refresh(app, false);
			if (!refreshed || std::none_of(app.status.credentials.begin(), app.status.credentials.end(),
				[&](const auto& record) { return record.credentialId == created->credentialId; }))
			{
				Error(app.window, error + L"\r\n\r\nThe key created a credential, but enrollment could not be confirmed. "
					L"Refresh and check the key before trying again.");
				return false;
			}
		}
		ShowMessage(app.window, L"Security key registered.", L"Windows FIDO Logon", MB_OK | MB_ICONINFORMATION);
		return !committed || Refresh(app);
	}

	bool TestKey(Operation& app, const localfido::ManagementApproval* approval = nullptr)
	{
		const auto index = static_cast<size_t>(app.selectedItem);
		if (index >= app.status.credentials.size()) { Error(app.window, L"Select a registered key to test."); return false; }
		const auto& record = app.status.credentials[index];
		const auto description = KeyDescription(record, index);
		auto devices = FindDevices(app);
		if (!app.Continue()) return false;
		Secrets secrets;
		if (devices.empty() && !approval && !localfido::IsCurrentProcessElevated())
		{
			if (!OfferUsbApproval(app)) return false;
			localfido::ManagementApproval pending;
			pending.action = "test";
			pending.credentialId = record.credentialId;
			return RequestElevation(app, pending, secrets.password);
		}
		auto selected = ChooseDevice(app.window, devices, L"Choose the USB key for " + description);
		if (!selected) return false;
		auto& device = devices[*selected];
		if (device.HasPin() && !ReadPin(app.window, false, secrets)) return false;
		localfido::AuthenticationChallenge challenge;
		std::wstring error;
		const bool started = approval ? app.broker.Approve(*approval, error, nullptr, &challenge) :
			app.broker.BeginTest(app.sid, challenge, error, record.credentialId);
		if (!started) { Error(app.window, error); return false; }
		PendingSession pending{ app.broker, challenge.sessionId };
		FIDOSignResponse assertion;
		int result = FIDO_OK;
		{
			UsbWait wait(app, L"Touch the selected security key to test it...");
			result = device.Sign(challenge.request, challenge.origin, secrets.pin, assertion, [&] { return app.Continue(); });
		}
		ClearSecret(secrets.pin);
		if (!app.Continue() || result == FIDO_ERR_KEEPALIVE_CANCEL) return false;
		if (result != FIDO_OK && result != FIDO_ERR_NO_CREDENTIALS) throw FIDOException(result);
		if (result != FIDO_OK || assertion.assertions.size() != 1 || assertion.assertions.front().credentialid != record.credentialId)
		{
			Error(app.window, L"The USB key does not match the selected credential:\r\n" + description);
			return false;
		}
		pending.id.clear();
		if (!app.broker.FinishAuthentication(challenge.sessionId, assertion, error)) { Error(app.window, error); return false; }
		ShowMessage(app.window, L"Verified security key:\r\n" + description, L"Windows FIDO Logon", MB_OK | MB_ICONINFORMATION);
		return Refresh(app);
	}

	bool RemoveKey(Operation& app)
	{
		const LRESULT selectedItem = app.selectedItem;
		if (selectedItem == LB_ERR || static_cast<size_t>(selectedItem) >= app.status.credentials.size())
		{
			Error(app.window, L"Select a security key to remove."); return false;
		}
		if (app.status.enforced && app.status.credentials.size() == 1) return false;
		Secrets secrets;
		if (!Prompt(app.window, L"Authorize removal", L"Enter your current Windows password:", true, secrets.password)) return false;
		std::wstring error;
		const bool removed = app.broker.RemoveCredentialWithPassword(app.sid, app.username, secrets.password,
			app.status.credentials[static_cast<size_t>(selectedItem)].credentialId, error);
		ClearSecret(secrets.password);
		if (!removed) { Error(app.window, error); Refresh(app, false); return false; }
		return Refresh(app);
	}

	void ChangePolicy(Operation& app, bool enabled)
	{
		if (!Refresh(app) || app.status.enforced == enabled) return;
		if (enabled && app.status.credentials.empty())
		{
			Error(app.window, L"Register at least one security key before enabling MFA.");
			return;
		}
		bool allowFilterConflict = false;
		if (enabled && app.status.credentials.size() == 1)
		{
			const int answer = ShowMessage(app.window,
				L"Only one security key is registered. If it is lost or damaged, you may be locked out.\r\n\r\nDo you want to enable MFA anyway?",
				L"Enable MFA with one key", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2);
			if (answer != IDYES) return;
		}
		if (enabled)
		{
			if (const auto conflict = FindConflictingFilter())
			{
				const std::wstring warning = L"Another Credential Provider Filter is registered:\r\n" + conflict->name +
					L"\r\n" + conflict->clsid +
					L"\r\n\r\nMultiple filters may hide sign-in tiles unexpectedly. Continue and enable MFA anyway?";
				if (ShowMessage(app.window, warning, L"Credential Provider Filter conflict", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
					return;
				allowFilterConflict = true;
			}
		}
		Secrets secrets;
		if (!Prompt(app.window, enabled ? L"Authorize MFA enablement" : L"Authorize MFA disablement",
			L"Enter the Windows password for " + app.username + L":", true, secrets.password)) return;
		Progress(app.window, enabled ? L"Enabling MFA..." : L"Disabling MFA...");
		if (!localfido::IsCurrentProcessElevated())
		{
			localfido::ManagementApproval approval;
			approval.action = enabled ? "enable" : "disable";
			approval.allowFilterConflict = allowFilterConflict;
			RequestElevation(app, approval, secrets.password);
			return;
		}
		std::wstring error;
		const bool changed = app.broker.SetEnforcement(app.sid, app.username, secrets.password, enabled, error, allowFilterConflict);
		ClearSecret(secrets.password);
		if (!changed) { Error(app.window, error); Refresh(app, false); return; }
		Refresh(app);
	}

	void ApproveOperation(Operation& app)
	{
		std::wstring error;
		localfido::ManagementApproval approval;
		if (!app.broker.DescribeApproval(app.ui.approvalId, approval, error)) { Error(app.window, error); return; }
		app.sid = approval.sid;
		app.username = approval.username;
		if (!Refresh(app)) return;
		std::wstring action;
		if (approval.action == "enable") action = L"Enable MFA";
		else if (approval.action == "disable") action = L"Disable MFA";
		else if (approval.action == "register") action = L"Register a USB key";
		else if (approval.action == "test") action = L"Test a registered USB key";
		else { Error(app.window, L"Unsupported approval request."); return; }
		std::wstring question = action + L" for this local account?\r\n\r\nAccount: " + app.username + L"\r\nSID: " + app.sid;
		if (approval.action == "test")
		{
			const auto selected = std::find_if(app.status.credentials.begin(), app.status.credentials.end(),
				[&](const auto& item) { return item.credentialId == approval.credentialId; });
			if (selected == app.status.credentials.end()) { Error(app.window, L"The selected key is no longer registered."); return; }
			app.selectedItem = selected - app.status.credentials.begin();
			question += L"\r\nKey: " + KeyDescription(*selected, static_cast<size_t>(app.selectedItem));
		}
		if (approval.action == "register") question += L"\r\nKey label: " + Convert::ToWString(approval.label);
		if (approval.action == "enable")
		{
			if (approval.credentialCount == 1) question += L"\r\n\r\nOnly one key is registered. Losing it could lock out this user.";
			const auto conflict = FindConflictingFilter();
			if (conflict)
			{
				if (!approval.allowFilterConflict) { Error(app.window, L"Filter configuration changed. Request approval again."); return; }
				question += L"\r\n\r\nAnother filter may hide sign-in tiles: " + conflict->name + L" " + conflict->clsid;
			}
			else approval.allowFilterConflict = false;
		}
		if (ShowMessage(app.window, question, L"Administrator approval", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
			return;
		if (approval.action == "register") AddKey(app, &approval);
		else if (approval.action == "test") TestKey(app, &approval);
		else if (!app.broker.Approve(approval, error)) Error(app.window, error);
	}

	void DispatchCommand(AppState& app, int id)
	{
		if (app.busy && app.cancellable && id == IDC_REFRESH)
		{
			CancelOperation(app);
			return;
		}
		if (app.busy || app.closePending || !app.approvalId.empty()) return;
		HWND button = GetDlgItem(app.window, id);
		if (!button || !IsWindowEnabled(button)) return;
		auto operation = std::make_shared<Operation>(app);
		StartOperation(app, [operation, id] {
			switch (id)
			{
			case IDC_ADD_KEY: AddKey(*operation); break;
			case IDC_TEST_KEY: TestKey(*operation); break;
			case IDC_REMOVE_KEY: RemoveKey(*operation); break;
			case IDC_ENABLE: ChangePolicy(*operation, true); break;
			case IDC_DISABLE: ChangePolicy(*operation, false); break;
			case IDC_REFRESH: Refresh(*operation); break;
			}
		});
	}

	LRESULT CALLBACK MainWindow(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
	{
		auto app = reinterpret_cast<AppState*>(GetWindowLongPtrW(window, GWLP_USERDATA));
		if (message == WM_NCCREATE)
		{
			app = static_cast<AppState*>(reinterpret_cast<CREATESTRUCTW*>(lParam)->lpCreateParams);
			app->window = window;
			SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(app));
		}
		switch (message)
		{
		case WM_UI_CALL:
			if (!app->closePending) (*reinterpret_cast<const std::function<void()>*>(lParam))();
			return 0;
		case WM_OPERATION_DONE:
			if (app->worker.joinable()) app->worker.join();
			app->cancellable = false;
			SetBusy(*app, false);
			if (app->closePending || !app->approvalId.empty()) DestroyWindow(window);
			return 0;
		case WM_INITIAL_REFRESH:
			if (app->approvalId.empty()) DispatchCommand(*app, IDC_REFRESH);
			else
			{
				auto operation = std::make_shared<Operation>(*app);
				if (!StartOperation(*app, [operation] { ApproveOperation(*operation); })) DestroyWindow(window);
			}
			return 0;
		case WM_CREATE:
		{
			app->subtitle = CreateWindowW(L"STATIC", L"Loading account status...", WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, window, nullptr, nullptr, nullptr);
			app->list = CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT,
				0, 0, 0, 0, window, ControlId(IDC_KEYS), nullptr, nullptr);
			app->addButton = CreateWindowW(L"BUTTON", L"Add key", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_NOTIFY, 0, 0, 0, 0, window, ControlId(IDC_ADD_KEY), nullptr, nullptr);
			app->testButton = CreateWindowW(L"BUTTON", L"Test selected key", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_NOTIFY, 0, 0, 0, 0, window, ControlId(IDC_TEST_KEY), nullptr, nullptr);
			app->removeButton = CreateWindowW(L"BUTTON", L"Remove", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_NOTIFY, 0, 0, 0, 0, window, ControlId(IDC_REMOVE_KEY), nullptr, nullptr);
			app->enableButton = CreateWindowW(L"BUTTON", L"Enable MFA", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_NOTIFY, 0, 0, 0, 0, window, ControlId(IDC_ENABLE), nullptr, nullptr);
			app->disableButton = CreateWindowW(L"BUTTON", L"Disable MFA", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_NOTIFY, 0, 0, 0, 0, window, ControlId(IDC_DISABLE), nullptr, nullptr);
			app->refreshButton = CreateWindowW(L"BUTTON", L"Refresh", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_NOTIFY, 0, 0, 0, 0, window, ControlId(IDC_REFRESH), nullptr, nullptr);
			app->progress = CreateWindowW(L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_ENDELLIPSIS, 0, 0, 0, 0, window, nullptr, nullptr, nullptr);
			ApplyWindowFonts(*app);
			UpdateWindowIcons(*app, DpiFor(window));
			RECT client{};
			GetClientRect(window, &client);
			LayoutMainWindow(*app, client.right, client.bottom);
			SetBusy(*app, false);
			PostMessageW(window, WM_INITIAL_REFRESH, 0, 0);
			return 0;
		}
		case WM_GETMINMAXINFO:
		{
			auto info = reinterpret_cast<MINMAXINFO*>(lParam);
			info->ptMinTrackSize.x = Scale(window, 680);
			info->ptMinTrackSize.y = Scale(window, 520);
			return 0;
		}
		case WM_SIZE:
		{
			RECT client{};
			GetClientRect(window, &client);
			LayoutMainWindow(*app, client.right, client.bottom);
			return 0;
		}
		case WM_DPICHANGED:
		{
			UpdateWindowIcons(*app, HIWORD(wParam));
			const auto suggested = reinterpret_cast<const RECT*>(lParam);
			SetWindowPos(window, nullptr, suggested->left, suggested->top,
				suggested->right - suggested->left, suggested->bottom - suggested->top,
				SWP_NOZORDER | SWP_NOACTIVATE);
			ApplyWindowFonts(*app);
			return 0;
		}
		case WM_ERASEBKGND: return 1;
		case WM_PAINT:
		{
			PAINTSTRUCT paint{};
			HDC dc = BeginPaint(window, &paint);
			RECT client{};
			GetClientRect(window, &client);
			HBRUSH background = CreateSolidBrush(RGB(247, 249, 252));
			FillRect(dc, &client, background);
			DeleteObject(background);
			RECT header{ 0, 0, client.right, Scale(window, 136) };
			HBRUSH headerBrush = CreateSolidBrush(RGB(20, 45, 78));
			FillRect(dc, &header, headerBrush);
			DeleteObject(headerBrush);
			SetBkMode(dc, TRANSPARENT);
			SetTextColor(dc, RGB(255, 255, 255));
			HFONT oldFont = reinterpret_cast<HFONT>(SelectObject(dc, app->titleFont));
			RECT titleRect{ Scale(window, 24), Scale(window, 18), client.right - Scale(window, 24), Scale(window, 52) };
			DrawTextW(dc, L"Windows FIDO Logon", -1, &titleRect, DT_SINGLELINE | DT_VCENTER);
			SelectObject(dc, app->uiFont);
			SetTextColor(dc, RGB(189, 212, 239));
			RECT hintRect{ Scale(window, 24), Scale(window, 54), client.right - Scale(window, 24), Scale(window, 82) };
			DrawTextW(dc, L"Password plus a USB security key, protected locally", -1, &hintRect, DT_SINGLELINE | DT_VCENTER);
			SelectObject(dc, oldFont);
			EndPaint(window, &paint);
			return 0;
		}
		case WM_CTLCOLORSTATIC:
			SetBkMode(reinterpret_cast<HDC>(wParam), TRANSPARENT);
			SetTextColor(reinterpret_cast<HDC>(wParam), reinterpret_cast<HWND>(lParam) == app->subtitle ? RGB(189, 212, 239) : RGB(74, 85, 104));
			{
				const bool header = reinterpret_cast<HWND>(lParam) == app->subtitle;
				SetDCBrushColor(reinterpret_cast<HDC>(wParam), header ? RGB(20, 45, 78) : RGB(247, 249, 252));
				return reinterpret_cast<LRESULT>(GetStockObject(DC_BRUSH));
			}
		case WM_CLOSE:
			if (app->busy)
			{
				app->closePending = true;
				CancelOperation(*app);
				SetWindowTextW(app->progress, L"Closing after the current operation finishes...");
				return 0;
			}
			DestroyWindow(window);
			return 0;
		case WM_DESTROY:
			if (app->uiFont) DeleteObject(app->uiFont);
			if (app->titleFont) DeleteObject(app->titleFont);
			if (app->largeIcon) DestroyIcon(app->largeIcon);
			if (app->smallIcon) DestroyIcon(app->smallIcon);
			app->largeIcon = app->smallIcon = nullptr;
			PostQuitMessage(0); return 0;
		case WM_COMMAND:
			if (LOWORD(wParam) == IDC_KEYS && HIWORD(wParam) == LBN_SELCHANGE)
			{
				SetBusy(*app, app->busy);
				return 0;
			}
			// BS_NOTIFY also sends focus/double-click notifications. Only a real
			// click from the expected button may start a workflow.
			if (HIWORD(wParam) != BN_CLICKED || !lParam ||
				reinterpret_cast<HWND>(lParam) != GetDlgItem(window, LOWORD(wParam))) return 0;
			DispatchCommand(*app, LOWORD(wParam));
			return 0;
		}
		return DefWindowProcW(window, message, wParam, lParam);
	}
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR arguments, int show)
{
	AppState app;
	const std::wstring command = arguments ? arguments : L"";
	if (!command.empty())
	{
		const std::wstring prefix = L"--approve ";
		if (command.compare(0, prefix.size(), prefix) != 0 || !localfido::IsCurrentProcessElevated()) return 1;
		app.approvalId = Convert::ToString(command.substr(prefix.size()));
		if (Convert::Base64URLDecode(app.approvalId).size() != 24) return 1;
	}
	else
	{
		std::wstring computer;
		if (!localfido::GetCurrentProcessUser(app.username, app.sid) || !localfido::ResolveLocalSid(app.sid, app.username, computer))
		{
			Error(nullptr, L"Windows FIDO Logon Manager requires a local Windows account.");
			return 1;
		}
	}
	SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
	WNDCLASSW cls{};
	cls.lpfnWndProc = MainWindow;
	cls.hInstance = instance;
	cls.hCursor = LoadCursorW(nullptr, IDC_ARROW);
	cls.hbrBackground = nullptr;
	cls.lpszClassName = L"WindowsFidoLogonManager";
	if (!RegisterClassW(&cls)) return 1;
	HWND window = CreateWindowExW(WS_EX_APPWINDOW | WS_EX_CONTROLPARENT, cls.lpszClassName, L"Windows FIDO Logon",
		WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_THICKFRAME | WS_CLIPCHILDREN,
		CW_USEDEFAULT, CW_USEDEFAULT, MulDiv(760, GetDpiForSystem(), 96), MulDiv(560, GetDpiForSystem(), 96), nullptr, nullptr, instance, &app);
	if (!window) return 1;
	ShowWindow(window, show);
	UpdateWindow(window);
	MSG message{};
	while (GetMessageW(&message, nullptr, 0, 0) > 0)
	{
		if (!IsDialogMessageW(window, &message)) { TranslateMessage(&message); DispatchMessageW(&message); }
	}
	return static_cast<int>(message.wParam);
}
