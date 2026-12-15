#include "BrokerService.h"
#include "LocalFidoTypes.h"

#include <Windows.h>
#include <atomic>
#include <cwchar>
#include <string>

namespace
{
	SERVICE_STATUS_HANDLE g_statusHandle = nullptr;
	HANDLE g_stopEvent = nullptr;
	SRWLOCK g_serviceLock = SRWLOCK_INIT;

	void WriteAudit(DWORD eventId, PCWSTR action, bool success, PCWSTR callerSid, DWORD desktopSession) noexcept
	{
		static std::atomic<ULONGLONG> nextFailure{};
		if (!success && eventId != 100)
		{
			const auto now = GetTickCount64();
			auto next = nextFailure.load();
			if (now < next || !nextFailure.compare_exchange_strong(next, now + 1000)) return;
		}
		const HANDLE source = RegisterEventSourceW(nullptr, localfido::kServiceName);
		if (!source) return;
		wchar_t text[512]{};
		swprintf_s(text, L"%ls: %ls. Caller SID: %ls. Windows session: %lu.",
			action, success ? L"accepted" : L"rejected", callerSid, desktopSession);
		PCWSTR strings[] = { text };
		ReportEventW(source, success ? EVENTLOG_INFORMATION_TYPE : EVENTLOG_WARNING_TYPE,
			0, eventId, nullptr, 1, 0, strings, nullptr);
		DeregisterEventSource(source);
	}

	void SetState(DWORD state, DWORD error = NO_ERROR)
	{
		SERVICE_STATUS status{};
		status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
		status.dwCurrentState = state;
		status.dwControlsAccepted = state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
		status.dwWin32ExitCode = error;
		const bool pending = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING;
		status.dwCheckPoint = pending ? 1 : 0;
		status.dwWaitHint = pending ? 30000 : 0;
		SetServiceStatus(g_statusHandle, &status);
	}

	DWORD WINAPI ControlHandler(DWORD control, DWORD, void*, void*)
	{
		if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN)
		{
			AcquireSRWLockExclusive(&g_serviceLock);
			if (g_stopEvent)
			{
				SetState(SERVICE_STOP_PENDING);
				SetEvent(g_stopEvent);
			}
			ReleaseSRWLockExclusive(&g_serviceLock);
		}
		return NO_ERROR;
	}

	void WINAPI ServiceMain(DWORD, LPWSTR*)
	{
		g_statusHandle = RegisterServiceCtrlHandlerExW(localfido::kServiceName, ControlHandler, nullptr);
		if (!g_statusHandle) return;
		SetState(SERVICE_START_PENDING);
		g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
		if (!g_stopEvent) { SetState(SERVICE_STOPPED, GetLastError()); return; }
		BrokerService service(WriteAudit);
		const DWORD error = service.Run(g_stopEvent, [] {
			SetState(SERVICE_RUNNING);
			WriteAudit(100, L"Broker startup", true, L"S-1-5-18", 0);
		});
		if (error) WriteAudit(100, L"Broker startup or processing", false, L"S-1-5-18", 0);
		AcquireSRWLockExclusive(&g_serviceLock);
		CloseHandle(g_stopEvent);
		g_stopEvent = nullptr;
		SetState(SERVICE_STOPPED, error);
		ReleaseSRWLockExclusive(&g_serviceLock);
	}
}

int wmain(int argc, wchar_t** argv)
{
	if (argc == 2 && _wcsicmp(argv[1], L"--initialize-vault") == 0)
		return static_cast<int>(localfido::LocalCredentialStore().InitializeForInstall());
	if (argc == 2 && _wcsicmp(argv[1], L"--validate-maintenance") == 0)
		return static_cast<int>(localfido::LocalCredentialStore().ValidateMaintenance());
	if (argc == 2 && _wcsicmp(argv[1], L"--console") == 0)
	{
		HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
		if (!stop) return static_cast<int>(GetLastError());
		BrokerService service;
		const DWORD error = service.Run(stop);
		CloseHandle(stop);
		return static_cast<int>(error);
	}
	SERVICE_TABLE_ENTRYW table[] = {
		{ const_cast<LPWSTR>(localfido::kServiceName), ServiceMain },
		{ nullptr, nullptr }
	};
	return StartServiceCtrlDispatcherW(table) ? 0 : static_cast<int>(GetLastError());
}
