# Local libfido2 changes

The pinned Windows static build disables Windows Hello, PC/SC and NFC.

`cancellable-io.diff` adds the local `fido_dev_set_cancel_callback` API. It is
required by `FIDODevice::Sign`; restore dependencies after changing this patch
before using `build.ps1 -SkipDependencies`.

The callback runs synchronously on the caller's thread and must not re-enter
libfido2. A nonzero return interrupts the HID receive operation. Reads are
limited to 100 ms per cancellation check while retaining the remaining ceremony
timeout and the same pending request. Without a callback, the original read
behavior is retained. The caller latches cancellation, clears the callback,
sends CTAPHID_CANCEL, discards the result and closes the device. Windows HID
close drains pending overlapped I/O before releasing its storage.

The extension applies to the HID receive path used by this product; it is not
an upstream API or a cancellation contract for other transports. It does not
make libfido2 device objects safe to share between threads.

`FidoCancellationTests.cpp` exercises the real assertion receive loop with
simulated silent/keepalive devices, cancellation before and during reads,
simultaneous response/cancel, a normal response, timeout, and unplug.
