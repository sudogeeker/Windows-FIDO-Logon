# Test and release gate

Do not enable enforcement in production until all applicable items pass on the exact Release x64 binaries being deployed. Current CI releases are unsigned, so verify both the published SHA-256 checksum and GitHub provenance before testing.

## Automated

- Run `FidoVerifierTests` for `none`, packed self and packed certificate attestation, assertion verification, strict encoding, flag, signature, origin/RP, credential and counter tampering, shared deadlines, and simulated HID cancellation.
- Run `BrokerProtocolTests` as a local user and as an elevated local administrator. The isolated harness uses a temporary DPAPI vault, redirected registry and real local pipe. Only the test executable substitutes a synthetic password check and temporary-directory file permissions for the Windows password and SYSTEM ACL operations. Cover startup failure, registration, policy approval, signing and counter persistence, removal, restart, cancellation, replay, selected-key matching, full-size messages, invalid vaults and Filter decisions.
- Run `ManagerUiTests` for UI dispatch, selection, last-key protection, unknown status, duplicate notifications, USB cancellation, deferred close, layout and Broker I/O timeouts.
- Build both provider DLLs and run `CredentialUiTests` as a local Windows account. It loads the COM factories without registering them and tests provider/filter agreement with process-local HKLM redirection. Exercise V2 user arrays, SID binding, stale tiles, secret isolation, localized prompts, logo ownership, Windows error classification, malformed native/WOW input, identity-only redirection and native credential round trips. Callback fixtures simulate desktop, Broker, WebAuthn and USB outcomes, including a delayed touch returning success after cancellation. `--callbacks` omits Windows password protection and native packing; never use it for release acceptance.
- `Tests\run-native.ps1` runs all four suites with per-suite timeouts, captures stdout/stderr and writes `summary.json`. CI uploads the reports and per-project MSBuild logs, including warnings and errors, from `obj\TestResults\Release` even on failure.
- Run `powershell -ExecutionPolicy Bypass -File tests\security-contract.ps1`.
- Inspect every shipped binary with `dumpbin /imports`; fail if WinHTTP, WinINet, HTTPAPI, URLMon, or a telemetry/update library appears.

## Installed service and account identity

- On disposable Windows 10/11 VMs, verify real password validation, SYSTEM file ownership, SCM and pipe identity checks, and user access with the installed service. Exercise rejection of cross-account writes, wrong Windows sessions, expired and repeated approvals, unavailable service, and concurrent requests.
- Delay initialization and verify `SERVICE_START_PENDING` until all four pipe instances and workers are created. Query status immediately after `SERVICE_RUNNING`. Force primary and pipe initialization failures; verify the service exits with the Windows error and never reports running. Hold a client idle while other users complete operations.
- Open Manager normally as a standard local user and a split-token administrator. For policy changes and restricted USB access, test same-user and different-administrator UAC, denial, closing the helper and expiration. Confirm the original account/SID and action appear in the prompt. Verify only the original account changes, the parent refreshes, and command lines contain no passwords or PINs.
- With credentialed UAC and a key whose signing counter increases, choose **Disable MFA** in a non-elevated Manager. Verify that UAC advances the counter but leaves MFA enabled until the administrator confirms the original request. Confirm that the latest counter persists after disablement. Repeat with a real key or policy change before confirmation: even another successful authentication must not revive the stale approval.
- After a successful status read, interrupt the service or make the primary unreadable. Refresh must clear the list, show unknown status and permit only refresh. Restore availability and retry. Compare small and large vaults for read/write count and P50/P95 latency with unchanged and increasing signature counters.
- In a disposable Windows VM, verify fresh MSI installation provisions the primary before service startup. Repair and upgrade must preserve its RP ID. With a backup from before enforcement or key removal, confirm a missing, corrupt or unreadable primary blocks Broker requests across a restart without changing the registry policy or accepting the old key. Removing both files must not initialize a new vault.
- Test missing, unreadable, mistyped and out-of-range `enable_filter` and a contradictory or malformed `EnforcedSids` list. Only the FIDO provider may remain on eligible surfaces; any prior denial must stay in effect. A valid DWORD zero plus an empty SID list restores normal Windows providers. Check this before enabling MFA and after disabling the final account.
- Confirm Application events match the [audit map](security-model.md#local-audit-events). Check rate limiting and ensure the events contain no secrets.

## Remote Desktop and Windows credential prompts

Run on disposable Windows 10/11 x64 hosts with two tested keys, console access and a recovery snapshot. Record OS/client builds, desktop, process account, privilege level, flags, chosen provider and observed result. A callback or in-session key test is not evidence that a pre-logon or secure-desktop prompt works.

- Start without machine policies. Enable MFA for one of two local users. Verify local and remote interactive logon/unlock and supported credential prompts for both SIDs. Set `ProtectRdp` and `ProtectCredUI` independently and together to DWORD `0`, `1`, missing, unreadable, DWORD `2`, truncated data, binary zero and string `"0"`. Only DWORD `0` excludes that scenario. Console protection and the other three policy defaults must not change.
- Keep NLA enabled throughout. Observe network admission separately from host LogonUI. Exercise first logon, unlock, saved credentials, SSO, reconnect, Restricted Admin and Remote Credential Guard where supported. Record paths that skip the provider as **outside coverage**, not successful MFA tests. Confirm remote hints cannot silently submit passwords.
- Test WebAuthn redirection allowed and blocked, in-session and on the secure desktop. Confirm failure does not retry on a host USB key. Separately test explicit host USB on a host under the user's control; it must not change CredUI. Verify no NLA, UAC or redirection settings are written.
- Exercise Windows credential prompts from x64 and WOW callers, including secure prompts and package-only, input-only, current-user and administrator restrictions. Check missing/malformed input, foreign packages and non-local accounts. Generic prompts (including combined flags) and consent-only UAC must appear unchanged.
- Keep a separate elevated recovery shell open on a disposable VM. For local secure-desktop UAC, test with the secure flag and with an unflagged Winlogon desktop. Check that no blank status row separates the account name and password initially or after reset, and that prompts and errors expand the row. Verify the original prompt displays the masked key PIN and remains operable without opening Windows WebAuthn.
- Try slow discovery, two keys and a key with built-in verification. Submit the PIN once if requested. Verify that the PIN field disappears, repeated Enter cannot advance before touch, and touching the key alone resumes the verified tile. Record any Windows build that requires a separate Continue click after verification. Check Esc, Cancel, switching accounts, wrong PIN, unavailable USB, timeout and late success. Reopening elevation must require fresh input.
- For a protected remote secure CredUI request, check prompt denial without either key transport, including with `UseHostUsbForRdp=1`. Test an ordinary active Default desktop separately for Windows WebAuthn. Unknown desktops must not open another prompt.
- Compare credentialed UAC for a split-token administrator and a standard user supplying a different administrator. Record the hosting identity. Expect denial, not an account substitution or privilege change, when the caller cannot request the target SID. Verify the requesting user's Manager action stays bound to the original SID.
- Stop the Broker, remove the key, block the Windows prompt, cancel, disconnect during verification and let the deadline expire. For a protected account none may yield a password serialization or revive a late response. Enable MFA between password authorization and submission for a previously unprotected account and verify rejection. Check English and Simplified Chinese error text.

## Policy and hardware

- Cover zero, one, two, and three credentials; same-device duplicate creation; enable with zero (rejected) and one (warning plus confirmation); wrong and correct Windows passwords for both enable and disable; deletion at the one-key floor; account rename; account deletion; and Broker failure.
- On Windows 10 and Windows 11 x64, test Logon, Unlock, Safe Mode, local-account selection, first-submit transition to PIN, wrong-password retry, password expiry/change, wrong and locked PIN, cancel, key unplug/replug, and touch selection among multiple devices.
- In both English and Chinese, confirm the small-text area is empty initially and after reset for both a named user and "Other user", and the password placeholder is "Password" in English or "密码" in Chinese. Each Connect status must replace its prior content without becoming a persistent subtitle; submitting missing credentials still shows M18 or M02. Confirm LogonUI never displays a device-name selector. With multiple keys attached, touch each key in turn and verify only the touched key is subsequently asked for PIN or an assertion; cancelling or timing out must cancel every pending touch request. Wrong-password status must show only the localized password-verification failure in the error area; lockout/disabled-account failures must not be described as a wrong password. Enter a wrong Windows password with a valid key PIN, retry with the correct password, and confirm PIN entry is empty and required again. Also verify no PIN remains after wrong PIN, touch timeout, cancellation, or switching users.
- Register two different USB keys, enable MFA, log in with either, add a third using the account password, remove a lost key, restart, and unlock. Repeat with two same-model keys and identical labels. **Test selected key** must reject the other credential and identify the successful one by list position, label, date and ID prefix. If the authenticator omits the credential descriptor, only a single assertion with a single allowed ID may use that ID, and the signature must still verify against its public key.
- Wait more than 120 seconds before completing Manager device/PIN input without elevation. The FIDO challenge must start only after input. In LogonUI, let the current challenge expire during PIN input or touch selection; a retry must start with a fresh challenge and cleared PIN.
- In Manager, cancel discovery, silent and keepalive waits, close during touch, unplug, and retry. Race cancellation with successful credential creation and interrupt the commit response. Confirm a completed credential is submitted, an uncertain result triggers a status check by ID, and retries never happen automatically.
- With default management policies, enroll a first factory-new key, then a second with the first unplugged (MFA both enabled and disabled). Complete the new key's PIN/UV and creation touch without an extra assertion. Test both keys afterward. Check wrong passwords, duplicate credentials and the 64-key limit. With synthetic records, verify oversized encrypted output preserves the primary and backup and that the last accepted state loads after restart.
- Enable `RequireBackupKey` and verify enforcement and removal respect a two-credential minimum. Enable `RequireKeyForManagement` and verify first enrollment, existing-key proof on later changes, cancellation, replay, approval across elevation and rejection after changing the requested action or vault revision.

## Installer

- Cover clean install, same-product upgrade, uninstall, service/provider/filter component failure, and coexistence with the old privacyIDEA product.
- Confirm enforcement is off after install. Windows GenericFilter and RemoteDeviceLockFilter with their expected System32 registrations should not prompt for compatibility confirmation. An unknown filter or a mismatched COM server must still prompt. On a managed test device, verify that an active Windows remote lock still prevents sign-in and that the administrator can release it.
- Confirm installation, repair, upgrade, and uninstall are rejected while MFA is enabled in both interactive and silent setup. After password-authorized disablement, upgrade replaces the existing product and uninstall removes Filter registration before its DLL and stops/removes the Broker.
- Repeat interactive and silent repair, upgrade and uninstall with missing, mistyped, unreadable or contradictory policy, malformed `EnforcedSids` and missing/corrupt primary. Confirm maintenance stops without removing data, including a state change between launch and service stop. Verify rollback and service availability after failure.
- Upgrade 1.0.0, 1.0.1, 1.0.5, 1.1.0, 1.1.1 and 1.1.2 to 1.1.3 with MFA disabled; also test same-version detection and downgrade rejection. Confirm a single product entry, preserved RP ID and working keys. After each upgrade, compare all four installed files to the build using [the installed-directory audit](release.md#installer-identity-and-upgrades), rebooting first if requested.
- Confirm `credentials.dat`, backup, and product registry state are removed on uninstall according to the documented recovery procedure.

## Native LogonUI acceptance matrix

Run on isolated Windows 10 and Windows 11 x64 machines, in both English and Simplified Chinese, at 100%, 150% and 200% scaling. Do not treat callback tests as evidence of secure-desktop rendering.

- One and multiple local users: native chooser shows system display names and portraits, with no embedded user dropdown or duplicate product heading. Switch users during password, PIN and password-change stages; returning starts with empty secrets, password focus and no retained authorization.
- Logon, unlock, Fast User Switching and Safe Mode: honor the user array supplied for the scenario; never select the first SAM account as a fallback. Hidden/disabled users must not be reintroduced through a separate enumeration.
- Enable/disable the Windows policy that hides the last username. Where Windows supplies `CPAO_EMPTY_LOCAL`, show "Other user" with username focus, accept local account syntax, and reject domain/UPN syntax. Verify changing the typed username clears password/PIN. Local console LogonUI must not invent an anonymous tile when Windows does not request one.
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
