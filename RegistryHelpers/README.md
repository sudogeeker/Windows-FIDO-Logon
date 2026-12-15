# Machine policy and deployment

No registry changes or templates are needed to turn on interactive remote and Windows credential prompt protection. Enable MFA for the intended local account in Manager. Until at least one account is enforced, Windows retains its native providers. With enforcement active, provider selection is machine-wide, but the Broker checks each account separately.

Administrators can copy `WindowsFidoLogon.admx` and `en-US\WindowsFidoLogon.adml` into the corresponding paths under `%SystemRoot%\PolicyDefinitions` or their Group Policy central store. Use **Computer Configuration → Administrative Templates → Windows FIDO Logon**. The settings are `REG_DWORD` values under the 64-bit `HKLM\SOFTWARE\Policies\WindowsFidoLogon` key.

| Value | Not configured | Effect when enabled (`1`) |
| --- | --- | --- |
| `ProtectRdp` | On | Protect host-side remote interactive logon and unlock when Windows invokes LogonUI. |
| `ProtectCredUI` | On | Protect UAC and secure-desktop Windows credential prompts that ask for credentials. |
| `UseHostUsbForRdp` | Off | Use a host-accessible USB key instead of Windows WebAuthn for remote logon/unlock only. |
| `RequireBackupKey` | Off | Require two registered credentials to enable and retain enforcement. |
| `RequireKeyForManagement` | Off | Require proof from an existing key for management changes when keys already exist. |

**Disabled** (`0`) excludes only that policy. For the first two policies, deleting a value restores protection; unreadable or malformed values do not disable it. These policies do not change NLA or enable redirection. Generic prompts, yes/no UAC consent, and ordinary desktop application prompts (such as Windows Hello PIN/biometric verification) are left to Windows.

Local secure-desktop UAC requires direct USB access and uses the original credential prompt for PIN entry. Protected remote secure-desktop credential prompts are denied. `UseHostUsbForRdp` applies only to remote interactive sign-in and unlock.

Run `.\RegistryHelpers\Test-Deployment.ps1` in 64-bit PowerShell on a test host to inspect registration, published MFA state, policy, NLA and WebAuthn prerequisites without changing them. The check reports configuration errors; it cannot confirm that the secure desktop can reach a key. Test the exact client/host, privilege level and recovery path before enabling MFA. See the [Windows acceptance matrix](../doc/test-plan.md#remote-desktop-and-windows-credential-prompts).

## Registration reference

The MSI is the supported registration path. It installs these x64 COM classes:

- Credential Provider: `{A95D1C6B-8D9C-4E0F-A60D-CA6B569E28AD}`
- Credential Provider Filter: `{54B25B17-C7AE-4C2B-B3C4-E3B29A73D9B1}`

It also registers the `WindowsFidoLogonBroker` LocalSystem auto-start service and adds that service to both SafeBoot `Minimal` and `Network` service lists. Manager starts as the current local user. Enabling enforcement requires that user's Windows password, administrator approval and at least one registered key. Manager warns before enabling with only one key.

For repair, upgrade or removal, disable MFA for every enforced account in Manager. An unknown or inconsistent policy blocks maintenance. Do not edit `enable_filter` or `EnforcedSids` by hand; follow the [recovery guidance](../doc/release.md#installer-identity-and-upgrades).

Do not use the obsolete privacyIDEA registration GUIDs or DLL names. Manual registration is intentionally not automated here because a partial provider/filter/service registration can lock users out.
