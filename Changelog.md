# Changelog

## 1.1.4

- Scope `ProtectCredUI` filtering and provider activation to UAC and secure-desktop prompts (`CREDUIWIN_ENUMERATE_ADMINS`, `CREDUIWIN_SECURE_PROMPT`, the `Winlogon` desktop, or `consent.exe`) so ordinary desktop application prompts such as Windows Hello PIN verification (e.g., 1Password) remain handled by Windows.
- Clear and collapse the inline `FID_SMALL_TEXT` row in `CPUS_CREDUI` when `GetSerialization` returns a synchronous error via `*statusText`, avoiding duplicate inline and error-banner messages.
- Expand Filter, DLL, and CredUI regression tests for non-UAC pass-through and synchronous CredUI error reporting.

## 1.1.3

- Hide the PIN field while a local secure UAC prompt waits for the USB key. After the Broker verifies the touch and signature, ask Windows to continue automatically. Some hosts may still require a click on **Continue**, not a second PIN.
- Fix “account changed during approval” when UAC advances a security key's signature counter while Manager is disabling MFA. Account, key and policy changes still invalidate pending approvals.
- Add regression tests for delayed touch, cancellation, timeout, one-use submission, and MFA approval across counter updates.

## 1.1.2

- Remove the blank row between the account name and password in Windows credential prompts, including UAC prompts that request credentials. The row expands for instructions and errors and collapses when cleared. Sign-in and unlock layouts are unchanged.

## 1.1.1

- Avoid a second Windows key dialog on the UAC secure desktop. Local secure credential prompts use the original PIN field and perform USB work in the background. Touch the key when it flashes, then press Enter to continue.
- Deny protected remote secure credential prompts without using host USB or falling back to a password. Test local elevation and recovery before deployment.
- Recognize the built-in Windows RemoteDeviceLockFilter by its CLSID and System32 registration without showing a conflict warning. Unknown or mismatched filters still trigger a warning.

## 1.1.0

- Protect remote interactive LogonUI and applicable Windows credential prompts by default when MFA is active. Allow separate machine-policy exclusions. Route identity-only remote hints, require fresh input and support native/WOW CredUI output. This does not change NLA or protect consent-only UAC.
- Clarify English and Simplified Chinese Windows key prompts and distinguish cancellation, timeout and remote key failures.
- Add administrative templates, a read-only deployment check, an optional existing-key management proof, a two-credential policy and local Broker audit events.
- Isolate stalled pipe clients, restrict pipe rights, bind challenges to Windows sessions and retire abandoned challenges. Reject ambiguous signed data and backup-eligible credentials.
- Fix the Manager icon build error caused by the Windows SDK `small` macro. Exercise the actual COM DLLs, malformed input, concurrency, management authorization, and CI timeouts and diagnostics.

- Block maintenance unless the registry and primary vault agree that MFA is off. Report Broker readiness only after account reconciliation and pipe creation.
- Share one deadline across USB operations and reserve time for the Broker. Allow cancellation in Manager and reconcile uncertain enrollment results.
- Run Manager as the original user. Bind elevated approvals to the original account and requested action. Test the selected credential, protect the last enforced key, and show unknown status on read failures.
- Fit full-size accounts in Broker responses, reject oversized encrypted vaults, reuse validated snapshots, and release CBOR map references.
- Add isolated Broker lifecycle, Filter, packed-attestation, USB cancellation and UI regression tests. Check release file versions and support comparing installed binaries to the tested build.

## 1.0.5

- Regenerate logo assets from key.svg with transparent backgrounds and 17 icon sizes; keep the LogonUI sign-in option on a white background and render it at its native size.
- Load separate Manager window icons for the current monitor DPI and refresh them when moving between monitors.
- Add a 1024-pixel transparent logo export, reproducible asset-generation instructions, and icon regression checks.

## 1.0.3

- Authorize all security-key enrollment with the current local account password only; remove existing-key authorization and the additional post-registration assertion.
- Explain missing account credentials in Manager security-key errors.

## 1.0.2

- Block installation, upgrade, repair, and uninstall while MFA is enabled, including silent setup.
- Keep the MSI UpgradeCode and component identities stable; replace older releases and equal-version rebuilds instead of installing duplicate products.
- Keep the LogonUI small-text area blank, shorten English and Chinese prompts, and report password rejection only for a Windows wrong-password result.
- Clear the security-key PIN from provider memory and the LogonUI input after use, retry, cancellation, and device changes.
- Include Windows error codes in Broker password-validation failures and distinguish local-account resolution errors.
- Add credential UI regression coverage and verify that Manager password prompts preserve Unicode and whitespace across the UI/worker boundary.

## 1.0.1

- Require the current Windows password for both MFA enablement and disablement, reject normal uninstall while MFA is active, harden installed component ACLs, and restart the Broker after service failure.
- Batch Manager control repositioning and invalidate all child controls to prevent lower-button paint artifacts while resizing vertically.
- Run Manager broker and USB operations in the background, reject duplicate button notifications, and bound Broker I/O waits.
- Apply MFA policy in the elevated Manager without launching a second process; refresh status on completion.
- Remove runtime WinTrust validation and recognize the Windows GenericFilter by its CLSID and system COM server path.
- Remove the header logo, separate the key list from button rows, and size input dialogs for DPI and text length.
- Add Win32 responsiveness, cancellation, layout, Filter recognition, and pipe timeout regression tests.

## 1.0.0

- Replaced the server-backed authentication client with a local FIDO core and Named Pipe Broker.
- Removed HTTP, OTP, Push, polling, server challenge, realm/UPN, domain-account, and server offline-cache code.
- Added per-machine RP identity, machine-DPAPI credential vault, replay-resistant 120-second ceremonies, ES256 verification, UP/UV checks, and signature-counter enforcement.
- Added multiple-key management, proof-of-possession enrollment, an at-least-one-key enforcement floor, and password plus existing-key authorization for changes.
- Added new Credential Provider and Filter GUIDs, independent MSI UpgradeCode, and `HKLM\SOFTWARE\WindowsFidoLogon` configuration.
- Pinned static libfido2 1.17.0 dependencies through vcpkg.
- Added a hash-pinned local-only libfido2 overlay with Windows Hello, PC/SC, and NFC disabled, plus static-link/import auditing.
- Added strict UTF-8/Base64URL validation, bounded Broker sessions and credential counts, LocalSystem pipe-server verification, and fail-closed registry/vault policy reconciliation.
- Added reproducible GitHub Actions MSI packaging, unsigned tag releases without certificate secrets, SHA-256 sidecars, and build-provenance attestations.
