#pragma once
#include <Windows.h>

namespace localfido
{
	inline constexpr DWORD kPipeClientAccess = GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES;

	inline bool TransferBrokerMessage(HANDLE pipe, void* buffer, DWORD bytes, DWORD& transferred,
		bool write, DWORD timeoutMs = 15000, HANDLE stop = nullptr)
	{
		OVERLAPPED operation{};
		operation.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
		if (!operation.hEvent) return false;
		BOOL ok = write ? WriteFile(pipe, buffer, bytes, &transferred, &operation) :
			ReadFile(pipe, buffer, bytes, &transferred, &operation);
		DWORD error = ok ? ERROR_SUCCESS : GetLastError();
		if (!ok && error == ERROR_IO_PENDING)
		{
			const HANDLE waits[] = { stop, operation.hEvent };
			const DWORD wait = stop ? WaitForMultipleObjects(2, waits, FALSE, timeoutMs) :
				WaitForSingleObject(operation.hEvent, timeoutMs);
			if (wait == WAIT_OBJECT_0 + (stop ? 1u : 0u))
			{
				ok = GetOverlappedResult(pipe, &operation, &transferred, FALSE);
				error = ok ? ERROR_SUCCESS : GetLastError();
			}
			else
			{
				error = wait == WAIT_TIMEOUT ? ERROR_SEM_TIMEOUT : wait == WAIT_FAILED ? GetLastError() : ERROR_OPERATION_ABORTED;
				CancelIoEx(pipe, &operation);
				// Drain cancellation before the stack OVERLAPPED and buffer are released.
				DWORD ignored = 0;
				GetOverlappedResult(pipe, &operation, &ignored, TRUE);
			}
		}
		CloseHandle(operation.hEvent);
		SetLastError(error);
		return ok == TRUE;
	}
}
