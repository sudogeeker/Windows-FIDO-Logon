$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$compiled = @(
    Join-Path $root 'CppClient\CppClient\CppClient.vcxproj'
    Join-Path $root 'CredentialProvider\CredentialProvider.vcxproj'
    Join-Path $root 'CredentialProviderFilter\CredentialProviderFilter.vcxproj'
    Join-Path $root 'BrokerService\BrokerService.vcxproj'
    Join-Path $root 'Manager\Manager.vcxproj'
    Join-Path $root 'Tests\BrokerProtocolTests.vcxproj'
    Join-Path $root 'Tests\ManagerUiTests.vcxproj'
    Join-Path $root 'Tests\CredentialUiTests.vcxproj'
    Join-Path $root 'Tests\FidoVerifierTests.vcxproj'
)

$projectText = ($compiled | ForEach-Object { Get-Content -LiteralPath $_ -Raw }) -join "`n"
$sharedProps = Get-Content -LiteralPath (Join-Path $root 'WindowsFidoLogon.props') -Raw
foreach ($project in $compiled) {
    if ((Get-Content -LiteralPath $project -Raw) -notmatch [regex]::Escape('$(SolutionDir)WindowsFidoLogon.props')) {
        throw "C++ project does not import the shared dependency paths: $project"
    }
}
foreach ($required in @('vcpkg_installed\$(VcpkgTriplet)', 'AdditionalIncludeDirectories', 'AdditionalLibraryDirectories', 'NOMINMAX')) {
    if ($sharedProps -notmatch [regex]::Escape($required)) { throw "Shared C++ build properties missing: $required" }
}
$forbiddenLibraries = @('winhttp.lib', 'wininet.lib', 'httpapi.lib', 'urlmon.lib', 'ws2_32.lib', 'wldap32.lib', 'winscard.lib')
foreach ($library in $forbiddenLibraries) {
    if ($projectText -match [regex]::Escape($library)) { throw "Forbidden network/NFC dependency present: $library" }
}
foreach ($legacyLibrary in @('CppClient.lib', 'fido2.lib', 'crypto.lib', 'zlib.lib')) {
    if ($projectText -match ('(?i)(?:>|;)' + [regex]::Escape($legacyLibrary) + '(?:;|<)')) {
        throw "Legacy or dynamic dependency name present: $legacyLibrary"
    }
}
foreach ($requiredLibrary in @('FidoCore.lib', 'fido2_static.lib', 'libcrypto.lib', 'zs.lib')) {
    if ($projectText -notmatch [regex]::Escape($requiredLibrary)) { throw "Pinned static dependency missing: $requiredLibrary" }
}

$runtimeRoots = @(
    'BrokerService',
    'CppClient',
    'CredentialProvider',
    'CredentialProviderFilter',
    'Manager',
    'RegistryHelpers',
    'Shared',
    'WiXSetup'
) | ForEach-Object { Join-Path $root $_ } | Where-Object { Test-Path -LiteralPath $_ }
$runtimeFiles = Get-ChildItem -LiteralPath $runtimeRoots -Recurse -File -Include *.cpp,*.h,*.vcxproj,*.wxs,*.wxi
$runtimeText = ($runtimeFiles | ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw }) -join "`n"
foreach ($symbol in @('WinHttpOpen', 'InternetOpen', 'HttpSendRequest', 'WSAStartup', 'fido_dev_set_pcsc')) {
    if ($runtimeText -match $symbol) { throw "Forbidden runtime networking/NFC symbol present: $symbol" }
}

$overlayRoot = Join-Path $root 'vcpkg-overlays\libfido2'
$overlayManifest = Get-Content -LiteralPath (Join-Path $overlayRoot 'vcpkg.json') -Raw | ConvertFrom-Json
if ($overlayManifest.version -ne '1.17.0') { throw 'The local-only libfido2 overlay must be pinned to 1.17.0' }
$overlayPort = Get-Content -LiteralPath (Join-Path $overlayRoot 'portfile.cmake') -Raw
foreach ($required in @('SHA512 f168f1bac0b4ebf64a285d6f7b748cc3572e3280e8795e775471ddec059c4b255a80d79e5d93592a9e2a296ec1d959124a3c097e38a9ff203a34a9ccfefc6b66', '-DUSE_WINHELLO=OFF', '-DUSE_PCSC=OFF', '-DNFC_LINUX=OFF', 'local-only-windows.diff')) {
    if ($overlayPort -notmatch [regex]::Escape($required)) { throw "libfido2 overlay contract missing: $required" }
}
$localOnlyPatch = Get-Content -LiteralPath (Join-Path $overlayRoot 'local-only-windows.diff') -Raw
foreach ($required in @('#include <windows.h>', '_byteswap_ushort', '_byteswap_ulong')) {
    if ($localOnlyPatch -notmatch [regex]::Escape($required)) { throw "libfido2 Windows compatibility patch missing: $required" }
}

$opensslOverlayRoot = Join-Path $root 'vcpkg-overlays\openssl'
$opensslOverlayManifest = Get-Content -LiteralPath (Join-Path $opensslOverlayRoot 'vcpkg.json') -Raw | ConvertFrom-Json
if ($opensslOverlayManifest.version -ne '3.6.2') { throw 'The local-only OpenSSL overlay must be pinned to 3.6.2' }
$opensslOverlayPort = Get-Content -LiteralPath (Join-Path $opensslOverlayRoot 'portfile.cmake') -Raw
foreach ($required in @('VCPKG_ROOT_DIR', 'no-sock', 'Pinned upstream OpenSSL port layout changed')) {
    if ($opensslOverlayPort -notmatch [regex]::Escape($required)) { throw "OpenSSL local-only overlay contract missing: $required" }
}

$broker = Get-Content -LiteralPath (Join-Path $root 'BrokerService\BrokerService.cpp') -Raw
$registrationStart = $broker.IndexOf('if (operation == "begin_registration")')
$registrationEnd = $broker.IndexOf('if (operation == "begin_remove")', $registrationStart)
$registrationFlow = $broker.Substring($registrationStart, $registrationEnd - $registrationStart)
foreach ($required in @('IsSameSid(caller.sid, sid)', 'ValidateLocalPassword', 'if (!passwordOk)', 'SessionKind::Registration', 'VerifyRegistration', 'kMaximumCredentialsPerAccount', '_store.Save(vault,')) {
    if (-not $registrationFlow.Contains($required)) { throw "Password-authorized registration contract missing: $required" }
}
foreach ($forbidden in @('RegistrationAuthorization', 'RegistrationProof', 'VerifyAssertion', 'CreateAuthChallenge', 'authorize_registration', 'finish_registration')) {
    if ($registrationFlow.Contains($forbidden)) { throw "Registration must not require an extra key assertion: $forbidden" }
}
foreach ($required in @('kSessionLifetime', 'kMaximumSessions', 'kMaximumSessionsPerCaller', 'kPipeIoTimeoutMs', 'TakeSession', 'ImpersonateNamedPipeClient', 'FILE_FLAG_FIRST_PIPE_INSTANCE', 'FILE_FLAG_OVERLAPPED', 'PIPE_REJECT_REMOTE_CLIENTS', 'SecureZeroMemory', 'begin_registration', 'commit_registration', 'begin_remove', 'remove_with_password', 'finish_remove', 'policy state is inconsistent', 'policy changes are limited to the current user')) {
    if ($broker -notmatch $required) { throw "Broker security contract missing: $required" }
}
if ($runtimeText -match 'WinVerifyTrust|WTHelper|(?i)wintrust\.lib') {
    throw 'Runtime Credential Provider Filter inspection must not perform Authenticode validation.'
}

$credentialUi = (Get-Content -LiteralPath (Join-Path $root 'CredentialProvider\core\CCredential.cpp') -Raw) +
    (Get-Content -LiteralPath (Join-Path $root 'CredentialProvider\scenario.h') -Raw) +
    (Get-Content -LiteralPath (Join-Path $root 'CredentialProvider\Localization.cpp') -Raw)
foreach ($forbidden in @('FID_DEVICE_SELECT', 'UiSecurityKeyDisplayName', 'GetManufacturer()', 'GetProduct()')) {
    if ($credentialUi -match [regex]::Escape($forbidden)) { throw "LogonUI must not expose device identity: $forbidden" }
}
$fidoDevice = Get-Content -LiteralPath (Join-Path $root 'CppClient\CppClient\FIDODevice.cpp') -Raw
foreach ($required in @('FIDODevice::SelectByTouch', 'fido_dev_get_touch_begin', 'fido_dev_get_touch_status', 'fido_dev_cancel')) {
    if ($fidoDevice -notmatch [regex]::Escape($required)) { throw "Touch-selection contract missing: $required" }
}
$credential = Get-Content -LiteralPath (Join-Path $root 'CredentialProvider\core\CCredential.cpp') -Raw
if ($credential -notmatch '(?s)SelectByTouch.*?_selectedDevice\s*=\s*selected.*?\.HasPin\(\).*?\.Sign\(') {
    throw 'LogonUI must select by touch before exposing PIN or signing with a device.'
}
if ($broker -notmatch 'localfido::IsWindowsGenericFilter') { throw 'Broker must use shared built-in Filter recognition.' }

$filter = (Get-Content -LiteralPath (Join-Path $root 'CredentialProviderFilter\CCredentialProviderFilter.cpp') -Raw) +
    (Get-Content -LiteralPath (Join-Path $root 'CredentialProviderFilter\FilterPolicy.h') -Raw)
foreach ($required in @('allowed[index] = FALSE', 'RegistryReader::FilterEnabled', 'readPolicy().value_or(true)', 'isOurProvider != useFidoProvider')) {
    if ($filter -notmatch [regex]::Escape($required)) { throw "Credential Provider enablement filter contract missing: $required" }
}
if ($filter -match 'allowed\[index\]\s*=\s*IsEqualGUID') { throw 'Credential Provider Filter must not overwrite shared allow decisions' }

$client = Get-Content -LiteralPath (Join-Path $root 'CppClient\CppClient\BrokerClient.cpp') -Raw
foreach ($required in @('GetNamedPipeServerProcessId', 'WinLocalSystemSid', 'IsRunningSystemBroker', 'SECURITY_IDENTIFICATION', 'QueryServiceStatusEx')) {
    if ($client -notmatch $required) { throw "Broker client trust contract missing: $required" }
}
if ($client -notmatch '(?s)SetEnforcement.*?"password".*?ClearJsonSecret\(request, "password"\)') {
    throw 'MFA policy requests must carry and clear the Windows password.'
}
if ($broker -notmatch '(?s)operation == "set_enforcement".*?ExtractPassword\(request\).*?ValidateLocalPassword') {
    throw 'Broker MFA policy changes must validate the current Windows password.'
}
$accounts = Get-Content -LiteralPath (Join-Path $root 'CppClient\CppClient\LocalAccount.cpp') -Raw
foreach ($required in @('SpecialAccounts\\UserList', 'UF_ACCOUNTDISABLE', 'UF_NORMAL_ACCOUNT')) {
    if ($accounts -notmatch [regex]::Escape($required)) { throw "Local account visibility contract missing: $required" }
}
$security = Get-Content -LiteralPath (Join-Path $root 'CppClient\CppClient\BrokerSecurity.cpp') -Raw
foreach ($required in @('O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FR;;;BA)', 'OWNER_SECURITY_INFORMATION', 'O:SYG:SYD:P(A;;FA;;;SY)(A;;FR;;;BA)',
        'LogonUserW', 'LOGON32_LOGON_NETWORK', 'GetTokenInformation(token, TokenUser', 'EqualSid(expected')) {
    if ($security -notmatch [regex]::Escape($required)) { throw "Broker OS security contract missing: $required" }
}
$manager = Get-Content -LiteralPath (Join-Path $root 'Manager\main.cpp') -Raw
foreach ($required in @('BeginDeferWindowPos', 'SWP_NOCOPYBITS', 'RDW_ALLCHILDREN', 'RDW_UPDATENOW')) {
    if ($manager -notmatch [regex]::Escape($required)) { throw "Manager resize-paint contract missing: $required" }
}

$verifier = Get-Content -LiteralPath (Join-Path $root 'CppClient\CppClient\FidoVerifier.cpp') -Raw
foreach ($required in @('fido_assert_set_count(assertionHandle, 1)', 'fido_assert_set_authdata_raw')) {
    if ($verifier -notmatch [regex]::Escape($required)) { throw "libfido2 1.17 assertion API contract missing: $required" }
}
if ($verifier -match '\bfido_assert_set_id\s*\(') { throw 'Non-public libfido2 API fido_assert_set_id must not be used' }

$workflow = Get-Content -LiteralPath (Join-Path $root '.github\workflows\build-release.yml') -Raw
$actionUses = [regex]::Matches($workflow, '(?m)^\s*uses:\s*[^@\s]+@([^\s#]+)')
if ($actionUses.Count -eq 0) { throw 'No GitHub Actions dependencies were found' }
foreach ($use in $actionUses) {
    if ($use.Groups[1].Value -notmatch '^[0-9a-f]{40}$') { throw "GitHub Action is not pinned to a commit: $($use.Value.Trim())" }
}
foreach ($required in @('attestations: write', 'actions/attest@', 'gh release create', 'not Authenticode-signed')) {
    if ($workflow -notmatch [regex]::Escape($required)) { throw "Release workflow contract missing: $required" }
}
foreach ($forbidden in @('WINDOWS_SIGNING_CERTIFICATE_BASE64', 'WINDOWS_SIGNING_CERTIFICATE_PASSWORD', 'RequireSignature')) {
    if ($workflow -match [regex]::Escape($forbidden)) { throw "Unsigned release workflow still requires signing material: $forbidden" }
}
$buildScript = Get-Content -LiteralPath (Join-Path $root 'build.ps1') -Raw
foreach ($required in @('BuildProjectReferences=false', '-BuildDirectory $buildDirectory', 'verify-binaries.ps1', 'verify-msi.ps1', 'fido2_static.lib', 'libcrypto.lib', 'zs.lib', 'OPENSSL_NO_SOCK')) {
    if ($buildScript -notmatch [regex]::Escape($required)) { throw "Build verification contract missing: $required" }
}

$installer = Get-Content -LiteralPath (Join-Path $root 'WiXSetup\Product.wxs') -Raw
foreach ($required in @('Schedule="afterInstallExecute"', 'AllowSameVersionUpgrades="yes"', 'NeverOverwrite="yes"', 'ARPPRODUCTICON', 'ARPNOREPAIR', 'WindowsFidoLogonBroker', 'SafeBoot\Minimal', 'MFAFILTERENABLED', 'Secure="yes"', 'MFAFILTERENABLED = &quot;#0&quot;', 'BlockMfaEnabledMaintenance', 'Before="InstallValidate"', 'ValidateMaintenance', '--validate-maintenance', 'After="StopServices"', 'PermissionEx Sddl=', 'FirstFailureActionType="restart"', 'ForceDeleteOnUninstall="yes"')) {
    if ($installer -notmatch [regex]::Escape($required)) { throw "Installer safety contract missing: $required" }
}

function Read-CompiledGuid([string]$header, [string]$symbol) {
    $content = Get-Content -LiteralPath (Join-Path $root $header) -Raw
    $declarations = [regex]::Matches($content, "DEFINE_GUID\(\s*$symbol\s*,([^)]+)\)")
    if ($declarations.Count -ne 1) { throw "Missing or duplicate $symbol in $header" }
    $parts = @([regex]::Matches($declarations[0].Groups[1].Value, '0x[0-9a-fA-F]+') |
        ForEach-Object { [Convert]::ToUInt32($_.Value.Substring(2), 16) })
    if ($parts.Count -ne 11) { throw "Invalid GUID for $symbol in $header" }
    return [guid]::ParseExact(('{0:X8}{1:X4}{2:X4}{3:X2}{4:X2}{5:X2}{6:X2}{7:X2}{8:X2}{9:X2}{10:X2}' -f $parts), 'N')
}
$providerGuid = Read-CompiledGuid 'CredentialProvider\guid.h' 'CLSID_CSample'
$filterGuid = Read-CompiledGuid 'CredentialProviderFilter\guid.h' 'CLSID_CSample'
if ($providerGuid -eq $filterGuid) { throw 'Provider and Filter GUIDs must differ' }
if ($providerGuid -ne (Read-CompiledGuid 'CredentialProviderFilter\guid.h' 'CLSID_WINDOWS_FIDO_LOGON')) {
    throw 'The Filter targets the wrong Credential Provider.'
}
$config = Get-Content -LiteralPath (Join-Path $root 'WiXSetup\Config.wxi') -Raw
foreach ($entry in @{ ProviderRegistryGUID = $providerGuid; ProviderFilterRegistryGUID = $filterGuid }.GetEnumerator()) {
    $definition = [regex]::Match($config, ('define\s+' + $entry.Key + '\s*=\s*"([^"]+)"'))
    if (-not $definition.Success -or [guid]$definition.Groups[1].Value -ne $entry.Value -or
        -not $installer.Contains('$(var.' + $entry.Key + ')')) { throw "Installer CLSID mismatch for $($entry.Key)" }
}
foreach ($component in @($manager, $broker)) {
    if ($component -notmatch [regex]::Escape($filterGuid.ToString('B'))) { throw 'Filter conflict detection uses the wrong CLSID.' }
}
$managerManifest = Get-Content -LiteralPath (Join-Path $root 'Manager\app.manifest') -Raw
if ($managerManifest -notmatch 'requestedExecutionLevel level="asInvoker"' -or
    $manager -notmatch 'ShellExecuteExW' -or $manager -notmatch 'DescribeApproval') { throw 'Manager must preserve the original account across elevation.' }
foreach ($required in @('SessionKind::Approval', 'if (!caller.isElevatedAdmin)', 'pending->second.desktopSession != caller.desktopSession',
    'session.selectedCredential != assertion.assertions.front().credentialid', 'session.expiresAtMs', 'if (ready) ready()')) {
    if (-not $broker.Contains($required)) { throw "Broker session contract missing: $required" }
}
if ($broker -notmatch '(?s)RefreshLocalAccounts\(&startupError\).*?CreateNamedPipeW\(.*?if \(pipe == INVALID_HANDLE_VALUE\).*?if \(ready\) ready\(\)') {
    throw 'Broker must not signal readiness before the vault and pipe are ready.'
}

Write-Host 'Security contract checks passed.' -ForegroundColor Green
