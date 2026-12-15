# Windows FIDO Logon

Windows FIDO Logon is a local-only Windows 10/11 x64 Credential Provider for local SAM accounts. For enforced sign-in and unlock, the provider submits the Windows password to LSA only after the local Broker verifies an assertion from a registered USB FIDO2 security key. Separately, Manager sends the account password to the local Broker for Windows validation when adding or removing a key or changing MFA policy. The product does not persist passwords or PINs.

There is no server, HTTP client, OTP, Push, telemetry, update checker, remote realm, domain-account flow, or offline server cache in the runtime. The only IPC endpoint is the versioned local named pipe `\\.\pipe\WindowsFidoLogon.Broker.v1`.

## Components

- `FidoCore`: USB HID/CTAP2 device access, ES256 registration/assertion validation, local-account resolution, Broker client, and DPAPI vault.
- `WindowsFidoLogonBroker`: LocalSystem service that owns challenges, SID authorization, signature counters, policy, and atomic vault writes.
- `WindowsFidoLogonCredentialProvider`: Local and remote interactive Logon/Unlock and applicable Windows credential prompts for local accounts.
- `WindowsFidoLogonFilter`: Restricts eligible sign-in surfaces to the FIDO provider while at least one SID is enforced. It never restores a provider denied by another filter.
- `WindowsFidoLogonManager`: Post-login UI for managing the current local user's keys and requesting MFA policy changes.

Read [architecture](doc/architecture.md), [security boundary](doc/security-model.md), and the [test plan](doc/test-plan.md) before deploying it.

## Remote Desktop and CredUI

**Both are on by default when you enable MFA in Manager.** No registry edits are required. With no enforced accounts, the native Windows providers remain available. With any enforced account, provider selection changes machine-wide; the Broker decides which local accounts require a key. Administrators can explicitly disable either scenario with its own machine policy (`REG_DWORD 0`). Missing or invalid settings do not opt out. See [machine policy and deployment checks](RegistryHelpers/README.md).

- **Remote Desktop:** `ProtectRdp` handles interactive logon and unlock **on the host** when Windows invokes LogonUI. Keep NLA on. Incoming Negotiate credentials provide a local account hint only. Re-enter the password and verify a registered key. Windows WebAuthn redirection depends on the exact client, host, session and desktop; alternatively, explicitly select host USB. A missing key or unavailable verification fails the protected attempt.
- **CredUI:** `ProtectCredUI` applies to UAC and secure-desktop Windows credential prompts when they ask for a local Windows username and password. It does not apply to generic dialogs, yes/no consent, or ordinary desktop application prompts (such as Windows Hello PIN/biometric verification in apps like 1Password). Incoming credentials are never silently submitted.
- **Secure-desktop UAC:** At the local console, enter the USB key PIN once when asked. The PIN field disappears while the key is busy. Touch the key when it flashes. After verification, the provider asks Windows to continue automatically. If Windows still shows a Continue button, select it without entering another PIN. No separate Windows key dialog opens. A protected request is denied if the host cannot access the key. Remote secure-desktop credential prompts are not supported for protected accounts, even with host USB enabled for RDP logon.
- **Not network admission:** Windows may authenticate or reconnect without invoking this provider. Use RD Gateway or an equivalent independently enforced MFA boundary for network admission. Do not rely on a Credential Provider to protect NLA, saved-credential paths, reconnection, Remote Credential Guard or Restricted Admin.

Test in a disposable VM with a working console recovery path **before enabling MFA**. Key redirection inside an existing session does not guarantee availability at sign-in or on a secure desktop. Elevation prompts and cross-account requests depend on the Windows host process and its permissions. Unsupported protected attempts fail rather than falling back to a password.

### Require credentials for administrator UAC prompts (optional)

If UAC only shows **Yes / No**, Windows is asking for consent, not credentials. To require credentials instead, change the [Windows UAC policy](https://learn.microsoft.com/windows/security/application-security/application-control/user-account-control/settings-and-configuration) for **all administrators in Admin Approval Mode on this PC**. This setting survives restarts unless overridden by policy. It does not enable MFA, change standard-user prompts or configure Windows Hello.

In **64-bit PowerShell as administrator**, check that `EnableLUA` and `PromptOnSecureDesktop` are both `1`. Record the original `ConsentPromptBehaviorAdmin` value and keep this window open for rollback:

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' | Select-Object EnableLUA,PromptOnSecureDesktop,ConsentPromptBehaviorAdmin
```

Set `ConsentPromptBehaviorAdmin` to `1` (prompt for credentials on the secure desktop):

```powershell
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name ConsentPromptBehaviorAdmin -Type DWord -Value 1
```

From a **separate, non-elevated PowerShell** at the local console, trigger a test prompt:

```powershell
Start-Process "$env:SystemRoot\System32\cmd.exe" -Verb RunAs -ArgumentList '/d /c echo Elevation approved & pause'
```

With MFA enabled for the administrator and `ProtectCredUI` on, verify that Windows requests the account password and security key. Cancel once to confirm the command does not run, then retry and touch the key when prompted.

To restore the previous behavior, run this in the elevated window. Replace `5` (the Windows default) with the value you recorded if different. This does not disable MFA.

```powershell
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name ConsentPromptBehaviorAdmin -Type DWord -Value 5
```

## Managing keys

Open Manager normally as the local user whose keys you want to manage. Do not start it as another account. Policy changes require administrator approval. If Windows blocks direct USB access, Manager can also request approval for a single registration or test. The approval window shows the original account, SID and action even when another administrator supplies UAC credentials.

Select a record and click **Test selected key** to check that exact credential. During USB waits, **Refresh** becomes **Cancel**. If the key has already returned a new credential, Manager attempts to finish saving it. If the result is uncertain, refresh and check the key before retrying. An unknown MFA status is not a disabled policy. Before repair, upgrade or removal, disable MFA for all protected accounts and follow the [maintenance checks](doc/release.md#installer-identity-and-upgrades).

## Build

Requirements:

- Visual Studio 2022 with Desktop development with C++ and Windows 10/11 SDK
- v143 toolset and x64 target
- WiX Toolset 3.14.1 (the patched final WiX v3 maintenance release)
- vcpkg at commit `d015e31e90838a4c9dfa3eed45979bc70d9357fc` (CI bootstraps this exact revision)

For a verified local package, run:

```powershell
.\build.ps1 -Configuration Release -WixRoot C:\path\to\wix314
```

The script restores the pinned vcpkg graph, builds all projects with the static CRT and Control Flow Guard, runs verifier and source-contract tests, checks PE imports/ASLR/DEP/CFG, builds the MSI, audits its tables, and writes the MSI plus SHA-256 file to `dist`. A source-hash-pinned overlay builds libfido2 1.17.0 with Windows Hello, PC/SC, and NFC disabled; all runtime dependencies use `x64-windows-static`, so the Credential Provider, Broker, and Manager do not ship writable-directory dependency DLLs.

GitHub Actions runs the same path for pushes and pull requests. A tag such as `v1.1.4` must match `versioning/version.h`, `vcpkg.json`, `WiXSetup/Config.wxi`, and the Manager manifest. Tagged releases publish the tested MSI and checksum without requiring a signing certificate; the workflow also creates a GitHub artifact provenance attestation. See [release process](doc/release.md).

Current CI releases are not Authenticode-signed and Windows may show an unknown-publisher warning. Do not install them or enable enforced MFA on a real account until you have verified the checksum/provenance and the binaries pass the hardware and recovery tests in `doc/test-plan.md`. Enabling requires at least one registered USB key; the Manager shows an explicit lockout warning when only one key is present. There is deliberately no password-only fallback, recovery code, or emergency administrator path.

## Scope

The default policy covers local console logon, workstation unlock, host-side remote interactive logon/unlock and eligible Windows credential prompts. Validate each on the target Windows build. Safe Mode also depends on the installed Broker SafeBoot entry being honored.

Not supported: domain/Entra/MSA accounts, Windows Hello, synchronized passkeys, direct NFC integration, or passkey-only login.

Credential Provider filtering controls LogonUI tiles; it is not a custom LSA Authentication Package and is not a complete system authentication boundary.

## License

Apache License 2.0. This is a new product identity and is not a privacyIDEA product. See [NOTICE.md](NOTICE.md) for retained upstream attribution.
