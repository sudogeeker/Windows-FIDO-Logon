# Build and release

## Local build

Install Visual Studio 2022 with the v143 x64 C++ toolset and a Windows 10/11 SDK. Obtain the official WiX 3.14.1 binary archive and verify its SHA-256 is `6AC824E1642D6F7277D0ED7EA09411A508F6116BA6FAE0AA5F2C7DAA2FF43D31`, then run:

```powershell
.\build.ps1 -Configuration Release -WixRoot C:\tools\wix314
```

`build.ps1` is the canonical build entry point used by CI. It restores `x64-windows-static` dependencies from the locked vcpkg baseline and hash-pinned libfido2 1.17.0 overlay, builds the runtime and test projects, runs tests, checks binary imports and mitigations, compiles/audits the MSI, and creates `dist\WindowsFidoLogon-<version>-x64.msi` with a SHA-256 sidecar. CI bootstraps vcpkg itself from the same pinned commit instead of relying on the moving hosted-runner checkout.

When updating the vcpkg baseline, update `VCPKG_COMMIT` in the workflow to match. The libcbor overlay keeps the pinned 0.13.0 source and hash but drops the unused `CMAKE_POLICY_DEFAULT_CMP0054` option. Remove the overlay when the upstream port no longer needs this fix.

## Installer identity and upgrades

The MSI product family uses the permanent UpgradeCode `842EA4D9-6E63-4D18-9217-A4DBD1ED8728`. Do not change it or existing component GUIDs for routine releases. ProductCode and PackageCode are generated for each build. `AllowSameVersionUpgrades="yes"` detects equal-version products, but does not guarantee replacement of equal-version files. Keep `VERSION_REVISION` at zero and increment the three-part version for every release. For 1.1.4 the four runtime files must report `1.1.4.0`.

Disable MFA in Manager for **every enforced local account** before maintenance. Since 1.1.0, repair, upgrade and uninstall reject enabled or unknown policy, including silent setup. The installer also revalidates the enforced-SID list and primary vault after the service stops. Only a fresh installation may lack policy. Upgrades preserve the RP ID and keys. These checks do not retroactively change an older cached MSI.

If an older version reports “account changed during approval” after UAC, and the protected account is itself a local administrator, close Manager and choose **Run as administrator** for Windows FIDO Logon. Complete UAC as that same account, confirm the account shown in Manager, then select **Disable MFA**. Starting Manager as a different administrator would manage that administrator's account instead.

Before re-enabling MFA, validate the [default remote and credential prompt policies](../RegistryHelpers/README.md) and the console recovery path. Unlike 1.0.5, enabling MFA now also affects host-side remote interactive sign-in and eligible Windows credential prompts without a separate opt-in. Do not disable NLA to accommodate a missing prompt or unavailable key.

If status is unknown, stop maintenance. Preserve the primary, backups and installer/service logs. If the primary is intact, restore Broker availability and refresh Manager so the Broker can reconcile policy. If the primary is damaged or missing, use the prepared offline recovery procedure and an independently verified **current** copy for that machine. Do not clear registry values, initialize a replacement vault or substitute an unverified `.bak` to get past setup.

In isolated VMs, upgrade tagged 1.0.5, 1.1.0, 1.1.1, 1.1.2 and 1.1.3 installations using the tested 1.1.4 MSI. Reboot if requested, then compare the installed files to the build and embedded payloads:

```powershell
.\Tests\verify-msi.ps1 -MsiPath .\dist\WindowsFidoLogon-1.1.4-x64.msi -WixRoot C:\tools\wix314 -BuildDirectory .\bin\x64\Release -InstalledDirectory "$env:ProgramFiles\Windows FIDO Logon"
```

Use the actual installation directory if customized. Check that exactly one product remains and that the RP ID and registered keys are unchanged. Record hashes and the results of the [Windows acceptance tests](test-plan.md) for that build.

## GitHub Actions

`.github/workflows/build-release.yml` runs on every push, pull request, manual dispatch, and `v*` tag. Action dependencies are pinned to immutable commits. The workflow downloads the official WiX archive and validates its hash before use.

The tag must exactly equal the three-part source version, for example `v1.1.4`. A tag build runs the same tests and audits as other builds, creates a GitHub artifact provenance attestation, and publishes the MSI and checksum with GitHub CLI. No signing secrets or Authenticode certificate are required.

All current CI artifacts, including tag releases, are unsigned. Windows can therefore display an unknown-publisher warning. Treat them as test artifacts until you have independently verified the published SHA-256 checksum and GitHub provenance, completed the hardware/recovery test plan, and accepted the unsigned-code deployment risk. The provenance attestation identifies the GitHub workflow build; it is not an Authenticode signature and does not make Windows trust the binaries.
