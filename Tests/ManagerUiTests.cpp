// Exercise the actual Win32 dispatcher without contacting the installed Broker
// or changing the machine's MFA policy.
#define wWinMain ManagerEntryForTests
#include "../Manager/main.cpp"
#undef wWinMain
#include "BrokerPipeIo.h"
#include "IsolatedRegistry.h"
#include <atomic>
#include <iostream>

namespace
{
	void Require(bool condition, const char* message)
	{
		if (!condition) throw std::runtime_error(message);
	}

	int timerMessages = 0;
	bool promptOnUi = false;
	bool promptFits = false;
	void CALLBACK CancelTestPrompt(HWND owner, UINT, UINT_PTR timer, DWORD)
	{
		HWND prompt = FindWindowW(L"WindowsFidoLogonPrompt", L"Test PIN");
		if (!prompt) return;
		promptOnUi = GetWindowThreadProcessId(prompt, nullptr) == GetCurrentThreadId();
		auto state = reinterpret_cast<PromptState*>(GetWindowLongPtrW(prompt, GWLP_USERDATA));
		RECT edit{}, cancel{}, client{};
		GetWindowRect(state->edit, &edit);
		GetWindowRect(GetDlgItem(prompt, IDCANCEL), &cancel);
		GetClientRect(prompt, &client);
		MapWindowPoints(prompt, nullptr, reinterpret_cast<POINT*>(&client), 2);
		promptFits = edit.bottom < cancel.top && cancel.bottom < client.bottom && cancel.right < client.right;
		KillTimer(owner, timer);
		PostMessageW(prompt, WM_COMMAND, MAKEWPARAM(IDCANCEL, BN_CLICKED), reinterpret_cast<LPARAM>(GetDlgItem(prompt, IDCANCEL)));
	}
	const std::wstring testPassword = L" Test-密码-9! ";
	void CALLBACK AcceptTestPrompt(HWND owner, UINT, UINT_PTR timer, DWORD)
	{
		HWND prompt = FindWindowW(L"WindowsFidoLogonPrompt", L"Test password");
		if (!prompt) return;
		auto state = reinterpret_cast<PromptState*>(GetWindowLongPtrW(prompt, GWLP_USERDATA));
		SetWindowTextW(state->edit, testPassword.c_str());
		KillTimer(owner, timer);
		PostMessageW(prompt, WM_COMMAND, MAKEWPARAM(IDOK, BN_CLICKED), reinterpret_cast<LPARAM>(GetDlgItem(prompt, IDOK)));
	}
	void PumpUntil(const std::function<bool()>& done)
	{
		const ULONGLONG deadline = GetTickCount64() + 5000;
		while (!done())
		{
			Require(GetTickCount64() < deadline, "UI message loop stalled");
			MSG msg{};
			while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE))
			{
				if (msg.message == WM_TIMER) ++timerMessages;
				TranslateMessage(&msg);
				DispatchMessageW(&msg);
			}
			MsgWaitForMultipleObjects(0, nullptr, FALSE, 10, QS_ALLINPUT);
		}
	}

	void TestPipeTimeout()
	{
		const auto name = L"\\\\.\\pipe\\WflUiTest-" + std::to_wstring(GetCurrentProcessId());
		HANDLE server = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
			PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 1024, 1024, 0, nullptr);
		Require(server != INVALID_HANDLE_VALUE, "test pipe creation failed");
		HANDLE client = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
		Require(client != INVALID_HANDLE_VALUE, "test pipe connection failed");
		char buffer[16]{};
		DWORD count = 0;
		const auto started = GetTickCount64();
		const bool ok = localfido::TransferBrokerMessage(client, buffer, sizeof(buffer), count, false, 80);
		const auto error = GetLastError();
		Require(!ok && error == ERROR_SEM_TIMEOUT, "stalled Broker read was not cancelled");
		Require(GetTickCount64() - started < 2000, "Broker timeout exceeded bound");
		char sent[] = "ok";
		Require(localfido::TransferBrokerMessage(server, sent, sizeof(sent), count, true, 500), "test reply failed");
		Require(localfido::TransferBrokerMessage(client, buffer, sizeof(buffer), count, false, 500), "read after cancellation failed");
		Require(count == sizeof(sent) && buffer[0] == 'o', "pipe reply corrupted");
		CloseHandle(client);
		CloseHandle(server);
	}

	void TestFilterRecognition()
	{
		const std::wstring generic = L"{DDC0EED2-ADBE-40B6-A217-EDE16A79A0DE}";
		const std::wstring remote = L"{ABAB58FA-6248-41B2-8A93-BC708BDA572D}";
		const std::wstring other = L"{00000000-0000-0000-0000-000000000001}";
		const std::wstring filters = std::wstring(localfido::kFilterRegistry) + L"\\";
		constexpr wchar_t display[] = L"RemoteDeviceLockFilter";
		constexpr wchar_t server[] = L"%SystemRoot%\\System32\\RemoteDeviceLockCredProvider.dll";
		IsolatedRegistry registry;
		auto setServer = [&](const std::wstring& clsid, const std::wstring& value, DWORD type = REG_SZ)
		{
			const auto path = L"SOFTWARE\\Classes\\CLSID\\" + clsid + L"\\InprocServer32";
			registry.Set(path.c_str(), nullptr, type, value.c_str(), static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
		};
		registry.CreateKey((filters + localfido::kOurFilterClsid).c_str());
		registry.CreateKey((filters + generic).c_str());
		setServer(generic, L"\"%SystemRoot%\\System32\\credprovs.dll\"", REG_EXPAND_SZ);
		registry.Redirect();
		Require(!localfido::FindConflictingFilter(), "built-in GenericFilter rejected");
		setServer(generic, L"C:\\Temp\\credprovs.dll");
		Require(localfido::FindConflictingFilter().has_value(), "non-system GenericFilter accepted");
		setServer(generic, L"%SystemRoot%\\System32\\credprovs.dll", REG_EXPAND_SZ);
		registry.Set((filters + remote).c_str(), nullptr, REG_SZ, display, sizeof(display));
		const auto missing = localfido::FindConflictingFilter();
		Require(missing && missing->clsid == remote && missing->name == display, "missing remote lock server not reported");
		for (const auto invalid : { L"C:\\Temp\\RemoteDeviceLockCredProvider.dll", L"%SystemRoot%\\System32\\credprovs.dll",
			L"%SystemRoot%\\System32\\thirdparty.dll", L".\\RemoteDeviceLockCredProvider.dll" })
		{
			setServer(remote, invalid, REG_EXPAND_SZ);
			Require(localfido::FindConflictingFilter().has_value(), "wrong remote lock server accepted");
		}
		setServer(remote, server, REG_BINARY);
		Require(localfido::FindConflictingFilter().has_value(), "binary remote lock server accepted");
		setServer(remote, server, REG_EXPAND_SZ);
		Require(!localfido::FindConflictingFilter(), "Windows RemoteDeviceLockFilter misidentified as a conflict");
		registry.Set((filters + other).c_str(), nullptr, REG_SZ, display, sizeof(display));
		setServer(other, server, REG_EXPAND_SZ);
		const auto conflict = localfido::FindConflictingFilter();
		Require(conflict && conflict->clsid == other, "matching display name and DLL hid an unknown filter");
	}

	void TestUi()
	{
		SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
		WNDCLASSW cls{};
		cls.lpfnWndProc = MainWindow;
		cls.hInstance = GetModuleHandleW(nullptr);
		cls.lpszClassName = L"WflManagerUiTest";
		Require(RegisterClassW(&cls) != 0, "test window registration failed");
		AppState app;
		app.username = L"Test account";
		HWND window = CreateWindowExW(0, cls.lpszClassName, L"Manager UI tests", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
			0, 0, 900, 700, nullptr, nullptr, cls.hInstance, &app);
		Require(window != nullptr, "test window creation failed");
		MSG initial{};
		PeekMessageW(&initial, window, WM_INITIAL_REFRESH, WM_INITIAL_REFRESH, PM_REMOVE);
		for (UINT dpi : { 96u, 120u, 144u, 168u, 192u, 240u, 288u, 384u })
		{
			UpdateWindowIcons(app, dpi);
			for (int type : { ICON_BIG, ICON_SMALL })
			{
				const auto icon = reinterpret_cast<HICON>(SendMessageW(window, WM_GETICON, type, 0));
				ICONINFO iconInfo{};
				Require(icon && GetIconInfo(icon, &iconInfo), "window icon missing after DPI change");
				BITMAP bitmap{};
				const bool matches = GetObjectW(iconInfo.hbmColor, sizeof(bitmap), &bitmap) &&
					bitmap.bmWidth == GetSystemMetricsForDpi(type == ICON_SMALL ? SM_CXSMICON : SM_CXICON, dpi) &&
					bitmap.bmBitsPixel == 32;
				DeleteObject(iconInfo.hbmColor);
				DeleteObject(iconInfo.hbmMask);
				Require(matches, "window icon has wrong DPI size or bit depth");
			}
		}
		UpdateWindowIcons(app, DpiFor(window));
		app.statusLoaded = true;
		SetBusy(app, false);
		Require(!IsWindowEnabled(app.enableButton) && !IsWindowEnabled(app.disableButton), "invalid policy actions enabled");
		Require(!IsWindowEnabled(app.testButton) && !IsWindowEnabled(app.removeButton), "empty key actions enabled");
		app.status.enforced = true;
		app.status.credentials.resize(1);
		app.status.credentials.front().credentialId = "first";
		SendMessageW(app.list, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Backup"));
		SetBusy(app, false);
		Require(!IsWindowEnabled(app.testButton), "test accepted an unselected credential");
		SendMessageW(app.list, LB_SETCURSEL, 0, 0);
		SetBusy(app, false);
		Require(IsWindowEnabled(app.testButton) && !IsWindowEnabled(app.removeButton) &&
			GetWindowTextLengthW(app.progress) > 0, "last protected key removal was not explained and blocked");
		app.status.credentials.push_back(app.status.credentials.front());
		app.status.credentials.back().credentialId = "second";
		SendMessageW(app.list, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Backup"));
		SendMessageW(app.list, LB_SETCURSEL, 1, 0);
		SetBusy(app, false);
		Require(IsWindowEnabled(app.removeButton) && Operation(app).selectedItem == 1 &&
			KeyDescription(app.status.credentials[0], 0) != KeyDescription(app.status.credentials[1], 1),
			"same-label keys cannot be distinguished");
		app.status.requireBackupKey = true;
		SetBusy(app, false);
		Require(!IsWindowEnabled(app.removeButton) && GetWindowTextLengthW(app.progress) > 0,
			"backup policy allowed removing a required key");
		app.status.enforced = false;
		SetBusy(app, false);
		Require(IsWindowEnabled(app.enableButton), "backup policy blocked two keys");
		app.status.credentials.pop_back();
		SetBusy(app, false);
		Require(!IsWindowEnabled(app.enableButton) && GetWindowTextLengthW(app.progress) > 0,
			"backup policy allowed single-key enforcement");
		ClearStatus(app);
		Require(!app.statusLoaded && app.status.credentials.empty() && SendMessageW(app.list, LB_GETCOUNT, 0, 0) == 0 &&
			!IsWindowEnabled(app.addButton) && !IsWindowEnabled(app.disableButton) && IsWindowEnabled(app.refreshButton),
			"status failure left stale keys or actions available");
		app.statusLoaded = true;
		SetBusy(app, false);
		Require(IsWindowEnabled(app.addButton), "status recovery left enrollment disabled");
		for (int height : { 520, 560, 800 })
		{
			SetWindowPos(window, nullptr, 0, 0, Scale(window, 680), Scale(window, height), SWP_NOMOVE | SWP_NOZORDER);
			RECT list{}, button{}, progress{}, add{};
			GetWindowRect(app.list, &list);
			GetWindowRect(app.enableButton, &button);
			GetWindowRect(app.addButton, &add);
			GetWindowRect(app.progress, &progress);
			Require(list.bottom + Scale(window, 12) <= button.top, "list overlaps policy buttons");
			Require(button.bottom < add.top && add.bottom < progress.top, "button rows/progress overlap");
			Require(list.bottom - list.top >= Scale(window, 100), "key list too short at minimum size");
		}
		for (int notification : { BN_SETFOCUS, BN_KILLFOCUS, BN_DOUBLECLICKED })
		{
			SendMessageW(window, WM_COMMAND, MAKEWPARAM(IDC_REFRESH, notification), reinterpret_cast<LPARAM>(app.refreshButton));
			Require(!app.busy, "focus/double-click notification started a workflow");
		}
		SendMessageW(window, WM_COMMAND, MAKEWPARAM(IDC_REFRESH, BN_CLICKED), 0);
		Require(!app.busy, "non-control command started a workflow");
		const DWORD uiThread = GetCurrentThreadId();
		std::atomic<bool> workerStarted{ false }, releaseWorker{ false };
		bool uiCalled = false;
		SetTimer(window, 7, 10, nullptr);
		Require(StartOperation(app, [&] {
			workerStarted = GetCurrentThreadId() != uiThread;
			while (!releaseWorker.load()) std::this_thread::sleep_for(std::chrono::milliseconds(5));
			OnUi(window, [&] { uiCalled = GetCurrentThreadId() == uiThread; });
		}), "worker failed to start");
		PumpUntil([&] { return workerStarted.load() && timerMessages >= 5; });
		Require(app.busy && !IsWindowEnabled(app.refreshButton), "busy controls remain enabled");
		Require(!StartOperation(app, [] {}), "overlapping operation accepted");
		for (int index = 0; index < 20; ++index)
			SendMessageW(window, WM_COMMAND, MAKEWPARAM(IDC_DISABLE, BN_CLICKED), reinterpret_cast<LPARAM>(app.disableButton));
		releaseWorker = true;
		PumpUntil([&] { return !app.busy; });
		Require(uiCalled && IsWindowEnabled(app.refreshButton), "UI completion did not restore controls");
		Operation operation(app);
		Require(StartOperation(app, [&] {
			UsbWait wait(operation, L"Waiting for a test key");
			while (operation.Continue()) Sleep(5);
		}), "USB worker failed to start");
		PumpUntil([&] { return app.cancellable && IsWindowEnabled(app.refreshButton); });
		SendMessageW(window, WM_COMMAND, MAKEWPARAM(IDC_REFRESH, BN_CLICKED), reinterpret_cast<LPARAM>(app.refreshButton));
		PumpUntil([&] { return !app.busy; });
		Require(app.cancelRequested && !app.cancellable && IsWindowEnabled(app.refreshButton), "USB cancellation did not restore controls");
		bool promptAccepted = true;
		std::wstring secret;
		SetTimer(window, 8, 10, CancelTestPrompt);
		Require(StartOperation(app, [&] { promptAccepted = Prompt(window, L"Test PIN", L"Cancel this test prompt", true, secret); }), "prompt worker failed");
		PumpUntil([&] { return !app.busy; });
		Require(promptOnUi && !app.cancelRequested, "prompt thread or cancellation reset failed");
		Require(promptFits, "prompt controls overlap or clip");
		Require(!promptAccepted && IsWindowEnabled(window), "cancel failed to restore owner");
		SetTimer(window, 9, 10, AcceptTestPrompt);
		Require(StartOperation(app, [&] { promptAccepted = Prompt(window, L"Test password", L"Test password entry", true, secret); }), "password prompt worker failed");
		PumpUntil([&] { return !app.busy; });
		Require(promptAccepted && secret == testPassword, "password changed between prompt and worker");
		ClearSecret(secret);
		releaseWorker = false;
		Require(StartOperation(app, [&] {
			while (!releaseWorker.load()) std::this_thread::sleep_for(std::chrono::milliseconds(5));
			Progress(window, L"Late update");
		}), "close-test worker failed");
		SendMessageW(window, WM_CLOSE, 0, 0);
		Require(IsWindow(window) && app.closePending && app.cancelRequested, "close did not request cancellation and defer destruction");
		releaseWorker = true;
		PumpUntil([&] { return !IsWindow(window); });
		Require(!app.worker.joinable(), "worker not joined on close");
	}
}

int main()
{
	try
	{
		TestPipeTimeout();
		TestFilterRecognition();
		TestUi();
		std::cout << "ManagerUiTests passed: responsive dispatch, duplicate notifications, prompt cancel, close, layout, Filter recognition, pipe timeout\n";
		return 0;
	}
	catch (const std::exception& error)
	{
		std::cerr << "ManagerUiTests failed: " << error.what() << '\n';
		return 1;
	}
}
