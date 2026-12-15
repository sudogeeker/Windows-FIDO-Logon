# Test and release gate

Do not enable enforcement in production until all applicable items pass on the exact Release x64 binaries being deployed. Current CI releases are unsigned, so verify both the published SHA-256 checksum and GitHub provenance before testing.

## Automated

- Run `FidoVerifierTests` for `none`, packed self and packed certificate attestation, assertion verification, strict encoding, flag, signature, origin/RP, credential and counter tampering, shared deadlines, and simulated HID cancellation.
- Run `BrokerProtocolTests` as a local user and as an elevated local administrator. The isolated harness uses a temporary DPAPI vault, redirected registry and real local pipe. Only the test executable substitutes a synthetic password check and temporary-directory file permissions for the Windows password and SYSTEM ACL operations. Cover startup failure, registration, policy approval, signing and counter persistence, removal, restart, cancellation, replay, selected-key matching, full-size messages, invalid vaults and Filter decisions.
- Run `ManagerUiTests` for UI dispatch, selection, last-key protection, unknown status, duplicate notifications, USB cancellation, deferred close, layout and Broker I/O timeouts.
- Build and run `CredentialUiTests` for V2 COM identity/SID binding, native user-array lifecycle and account options, failed/empty enumeration, stale credential rejection, cross-user secret/mode isolation, SID mismatch rejection before Broker I/O, localized prompts, 72×72 embedded logo ownership, Windows error classification, submit-arrow notifications, and secret clearing after cancellation/deselection/reset. These tests require a local Windows account but perform no sign-in or policy writes.
- Run `powershell -ExecutionPolicy Bypass -File tests\security-contract.ps1`.
- Inspect every shipped binary with `dumpbin /imports`; fail if WinHTTP, WinINet, HTTPAPI, URLMon, or a telemetry/update library appears.
## Installed service and account identity

- On disposable Windows 10/11 VMs, verify real password validation, SYSTEM file ownership, SCM and pipe identity checks, and user access with the installed service. Exercise rejection of cross-account writes, wrong Windows sessions, expired and repeated approvals, unavailable service, and concurrent requests.
- Delay initialization and verify `SERVICE_START_PENDING` until the first pipe is created. Query status immediately after `SERVICE_RUNNING`. Force primary and pipe initialization failures; verify the service exits with the Windows error and never reports running.
- Open Manager normally as a standard local user and a split-token administrator. For policy changes and restricted USB access, test same-user and different-administrator UAC, denial, closing the helper and expiration. Confirm the original account/SID and action appear in the prompt. Verify only the original account changes, the parent refreshes, and command lines contain no passwords or PINs.
- After a successful status read, interrupt the service or make the primary unreadable. Refresh must clear the list, show unknown status and permit only refresh. Restore availability and retry. Compare small and large vaults for read/write count and P50/P95 latency with unchanged and increasing signature counters.
- In a disposable Windows VM, verify fresh MSI installation provisions the primary before service startup. Repair and upgrade must preserve its RP ID. With a backup from before enforcement or key removal, confirm a missing, corrupt or unreadable primary blocks Broker requests across a restart without changing the registry policy or accepting the old key. Removing both files must not initialize a new vault.
- For local logon and unlock, test a missing, unreadable, mistyped or out-of-range `enable_filter` value: only the FIDO provider may remain, and any prior denial from another filter must stay in effect. A valid DWORD zero restores normal provider selection. CredUI and RDP filtering must remain unchanged.

## Policy and hardware

- Cover zero, one, two, and three credentials; same-device duplicate creation; enable with zero (rejected) and one (warning plus confirmation); wrong and correct Windows passwords for both enable and disable; deletion at the one-key floor; account rename; account deletion; and Broker failure.
- On Windows 10 and Windows 11 x64, test Logon, Unlock, Safe Mode, local-account selection, first-submit transition to PIN, wrong-password retry, password expiry/change, wrong and locked PIN, cancel, key unplug/replug, and touch selection among multiple devices.
- In both English and Chinese, confirm the small-text area is empty initially and after reset for both a named user and "Other user", and the password placeholder is "Password" in English or "密码" in Chinese. Each Connect status must replace its prior content without becoming a persistent subtitle; submitting missing credentials still shows M18 or M02. Confirm LogonUI never displays a device-name selector. With multiple keys attached, touch each key in turn and verify only the touched key is subsequently asked for PIN or an assertion; cancelling or timing out must cancel every pending touch request. Wrong-password status must show only the localized password-verification failure in the error area; lockout/disabled-account failures must not be described as a wrong password. Enter a wrong Windows password with a valid key PIN, retry with the correct password, and confirm PIN entry is empty and required again. Also verify no PIN remains after wrong PIN, touch timeout, cancellation, or switching users.
- Register two different USB keys, enable MFA, log in with either, add a third using the account password, remove a lost key, restart, and unlock. Repeat with two same-model keys and identical labels. **Test selected key** must reject the other credential and identify the successful one by list position, label, date and ID prefix. If the authenticator omits the credential descriptor, only a single assertion with a single allowed ID may use that ID, and the signature must still verify against its public key.
- Wait more than 120 seconds before completing Manager device/PIN input without elevation. The FIDO challenge must start only after input. In LogonUI, let the current challenge expire during PIN input or touch selection; a retry must start with a fresh challenge and cleared PIN.
- In Manager, cancel discovery, silent and keepalive waits, close during touch, unplug, and retry. Race cancellation with successful credential creation and interrupt the commit response. Confirm a completed credential is submitted, an uncertain result triggers a status check by ID, and retries never happen automatically.
- Enroll a first factory-new key, then a second with the first unplugged (MFA both enabled and disabled). Only the account password authorizes enrollment; complete the new key's PIN/UV and creation touch without an extra assertion. Test both keys afterward. Check wrong passwords, duplicate credentials, and the 64-key limit. With synthetic records, verify oversized encrypted output preserves the primary and backup and that the last accepted state loads after restart.

## Installer

- Cover clean install, same-product upgrade, uninstall, service/provider/filter component failure, and coexistence with the old privacyIDEA product.
- Confirm enforcement is off after install; the Windows built-in GenericFilter does not block enablement; an unknown third-party global Filter requires explicit confirmation; installation, repair, upgrade, and uninstall are rejected while MFA is enabled in both interactive and silent setup. After password-authorized disablement, upgrade replaces the existing product and uninstall removes Filter registration before its DLL and stops/removes the Broker.
- Repeat interactive and silent repair, upgrade and uninstall with missing, mistyped, unreadable or contradictory policy, malformed `EnforcedSids` and missing/corrupt primary. Confirm maintenance stops without removing data, including a state change between launch and service stop. Verify rollback and service availability after failure.
- Upgrade 1.0.0, 1.0.1 and tagged 1.0.5 to 1.0.6 with MFA disabled; also test same-version detection and downgrade rejection. Confirm a single product entry, preserved RP ID and working keys. After the 1.0.5 upgrade, compare all four installed files to the build using [the installed-directory audit](release.md#installer-identity-and-upgrades), rebooting first if requested.
- Confirm `credentials.dat`, backup, and product registry state are removed on uninstall according to the documented recovery procedure.

## Native LogonUI acceptance matrix

Run on isolated Windows 10 and Windows 11 x64 machines, in both English and Simplified Chinese, at 100%, 150% and 200% scaling. Do not treat callback tests as evidence of secure-desktop rendering.

- One and multiple local users: native chooser shows system display names and portraits, with no embedded user dropdown or duplicate product heading. Switch users during password, PIN and password-change stages; returning starts with empty secrets, password focus and no retained authorization.
- Logon, unlock, Fast User Switching and Safe Mode: honor the user array supplied for the scenario; never select the first SAM account as a fallback. Hidden/disabled users must not be reintroduced through a separate enumeration.
- Enable/disable the Windows policy that hides the last username. Where Windows supplies `CPAO_EMPTY_LOCAL`, show "Other user" with username focus, accept local account syntax, and reject domain/UPN syntax. Verify changing the typed username clears password/PIN. No anonymous tile should be invented when Windows does not request one.
- Custom portrait, no custom portrait, forced default account-picture policy, and missing default-picture resource: compare against the Windows native account tile on that OS. Confirm the provider does not substitute its logo or a hard-coded BMP for the portrait. Restore test policy/resources after each case.
- Sign-in options: verify the 72×72 provider logo has a white background and smooth edges, with its localized label; verify changing authentication stages keeps the arrow beside the active input. This logo is the white-background exception; Manager, shell and installer logos remain transparent. With filtering enabled, alternate providers must remain filtered.
- Correct/incorrect Windows passwords, wrong/locked PIN, touch cancellation/timeout, unplug/replug, password expiration/change, and Broker failure: preserve the existing enforcement and retry behavior. Confirm cancellation or switching users cannot serialize an earlier user's credentials.

### Implementation verification record — 2026-09-07

- Passed: `build.ps1 -Configuration Release -SkipDependencies -SkipMsi` completed the Release x64 build, `FidoVerifierTests`, `BrokerProtocolTests`, `ManagerUiTests`, `CredentialUiTests`, security contracts, and runtime import/hardening checks using the existing pinned static dependencies. MSI packaging was not requested or run.
- Not executed in this workspace: the Windows 10/11 secure-desktop acceptance matrix, avatar-policy visual comparisons, physical USB-key login/unlock/expiry scenarios, and Safe Mode. These remain manual acceptance items; no provider was installed and no login policy was changed.

### Cancel while waiting for key touch

- With one USB key, submit the PIN (or start built-in UV), leave the key untouched,
  and click Cancel. The spinner must stop promptly without touching/unplugging
  the key; password/PIN fields and the pending MFA state must be cleared.
- Repeat with several keys during selection and after selecting a key, including
  Cancel at the same moment as touch. A cancelled attempt must never log in.
- After cancellation, touch the key and confirm that the old attempt cannot
  resume; enter credentials again and verify that a fresh attempt can succeed.
- Repeat during both login and unlock. Also verify normal touch, wrong PIN,
  unplug/replug, and the full no-touch timeout without clicking Cancel.
- Automated coverage: `FidoVerifierTests` includes `FidoCancellationTests.cpp`,
  which uses the actual patched libfido2 assertion and registration loops with simulated HID I/O.
  This does not replace physical-key testing on the Windows secure desktop.
