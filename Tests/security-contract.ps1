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
    [xml]$projectXml = Get-Content -LiteralPath $project -Raw
    if ($projectXml.Project.Import.Project -notcontains '$(SolutionDir)WindowsFidoLogon.props') {
        throw "C++ project does not import the shared dependency paths: $project"
    }
    foreach ($item in $projectXml.SelectNodes("//*[local-name()='ItemGroup']/*[@Include]")) {
        if ($item.LocalName -notin 'ClCompile','ClInclude','ResourceCompile','ProjectReference') { continue }
        $path = Join-Path (Split-Path -Parent $project) $item.Include
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing $($item.LocalName) in ${project}: $path" }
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

if ($runtimeText -match 'WinVerifyTrust|WTHelper|(?i)wintrust\.lib') {
    throw 'Runtime Credential Provider Filter inspection must not perform Authenticode validation.'
}

$security = Get-Content -LiteralPath (Join-Path $root 'CppClient\CppClient\BrokerSecurity.cpp') -Raw
foreach ($required in @('O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FR;;;BA)', 'OWNER_SECURITY_INFORMATION', 'O:SYG:SYD:P(A;;FA;;;SY)(A;;FR;;;BA)')) {
    if ($security -notmatch [regex]::Escape($required)) { throw "Broker OS security contract missing: $required" }
}

$workflow = Get-Content -LiteralPath (Join-Path $root '.github\workflows\build-release.yml') -Raw
$manifest = Get-Content -LiteralPath (Join-Path $root 'vcpkg.json') -Raw | ConvertFrom-Json
$registry = Get-Content -LiteralPath (Join-Path $root 'vcpkg-configuration.json') -Raw | ConvertFrom-Json
$checkout = [regex]::Match($workflow, '(?m)^\s*VCPKG_COMMIT:\s*([0-9a-f]{40})\s*$')
if (-not $checkout.Success -or $checkout.Groups[1].Value -ne $manifest.'builtin-baseline' -or
    $registry.PSObject.Properties['default-registry']) {
    throw 'Use one builtin vcpkg baseline matching the pinned CI checkout.'
}
if ($registry.'overlay-ports' -notcontains './vcpkg-overlays') { throw 'The pinned vcpkg overlays must be enabled.' }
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
$filters = Get-Content -LiteralPath (Join-Path $root 'CppClient\CppClient\CredentialProviderFilters.h') -Raw
if ($filters -notmatch [regex]::Escape($filterGuid.ToString('B'))) { throw 'Filter conflict detection uses the wrong CLSID.' }
$managerManifest = Get-Content -LiteralPath (Join-Path $root 'Manager\app.manifest') -Raw
if ($managerManifest -notmatch 'requestedExecutionLevel level="asInvoker"') { throw 'Manager must start as the original account.' }

[xml]$template = Get-Content -LiteralPath (Join-Path $root 'RegistryHelpers\WindowsFidoLogon.admx') -Raw
[xml]$labels = Get-Content -LiteralPath (Join-Path $root 'RegistryHelpers\en-US\WindowsFidoLogon.adml') -Raw
$definitions = @($template.policyDefinitions.policies.policy)
$expected = 'ProtectRdp', 'ProtectCredUI', 'UseHostUsbForRdp', 'RequireBackupKey', 'RequireKeyForManagement'
if (Compare-Object $expected $definitions.valueName) { throw 'Unexpected machine policy names.' }
foreach ($setting in $definitions) {
    if ($setting.class -ne 'Machine' -or $setting.key -ne 'SOFTWARE\Policies\WindowsFidoLogon' -or
        $setting.enabledValue.decimal.value -ne '1' -or $setting.disabledValue.decimal.value -ne '0') {
        throw "Invalid registry mapping for $($setting.name)."
    }
}
$strings = $labels.policyDefinitionResources.resources.stringTable.string.id
foreach ($reference in [regex]::Matches($template.OuterXml, '\$\(string\.([^)]+)\)')) {
    if ($strings -cnotcontains $reference.Groups[1].Value) { throw "Missing ADML resource: $reference" }
}

Write-Host 'Security contract checks passed.' -ForegroundColor Green
