param(
    [Parameter(Mandatory = $true)][string]$BuildDirectory,
    [Parameter(Mandatory = $true)][string]$DumpbinPath
)

$ErrorActionPreference = 'Stop'
$version = (& (Join-Path $PSScriptRoot 'validate-version.ps1') | Select-Object -Last 1).Trim()
$targets = @(
    'WindowsFidoLogonCredentialProvider.dll',
    'WindowsFidoLogonFilter.dll',
    'WindowsFidoLogonBroker.exe',
    'WindowsFidoLogonManager.exe'
)
$forbiddenImports = @(
    'winhttp.dll', 'wininet.dll', 'httpapi.dll', 'urlmon.dll', 'ws2_32.dll', 'wintrust.dll',
    'wldap32.dll', 'winscard.dll', 'fido2.dll', 'cbor.dll', 'crypto-*.dll',
    'libcrypto-*.dll', 'zlib*.dll', 'vcruntime*.dll', 'msvcp*.dll'
)

foreach ($name in $targets) {
    $path = Join-Path $BuildDirectory $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing runtime binary: $path" }
    $info = [Diagnostics.FileVersionInfo]::GetVersionInfo((Resolve-Path -LiteralPath $path).Path)
    $fileVersion = '{0}.{1}.{2}.{3}' -f $info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart
    $productVersion = '{0}.{1}.{2}.{3}' -f $info.ProductMajorPart, $info.ProductMinorPart, $info.ProductBuildPart, $info.ProductPrivatePart
    if ($fileVersion -ne "$version.0" -or $productVersion -ne "$version.0") {
        throw "Expected $version.0 for ${name}; file version $fileVersion, product version $productVersion."
    }

    $imports = (& $DumpbinPath /nologo /imports $path 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) { throw "dumpbin /imports failed for $name" }
    $requiredImports = switch ($name) {
        'WindowsFidoLogonBroker.exe' { 'LogonUserW','EqualSid','SetFileSecurityW','ReportEventW','ImpersonateNamedPipeClient','RevertToSelf' }
        'WindowsFidoLogonCredentialProvider.dll' { 'CredPackAuthenticationBufferW','CredProtectW','LsaLookupAuthenticationPackage','GetNamedPipeServerProcessId','QueryServiceStatusEx' }
        'WindowsFidoLogonFilter.dll' { 'LsaLookupAuthenticationPackage','WTSQuerySessionInformationW' }
        'WindowsFidoLogonManager.exe' { 'ShellExecuteExW','GetNamedPipeServerProcessId','QueryServiceStatusEx' }
    }
    foreach ($required in $requiredImports) {
        if ($imports -notmatch "\b$required\b") { throw "$name is missing Windows security import $required." }
    }
    if ($imports -match '\b(RegOverridePredefKey|CredUnprotectW|CredUnPackAuthenticationBufferW)\b') { throw "$name contains a test or password-unpacking API." }
    foreach ($pattern in $forbiddenImports) {
        if ($imports -match ('(?im)^\s*' + [regex]::Escape($pattern).Replace('\*', '.*') + '\s*$')) {
            throw "Forbidden dynamic import in ${name}: $pattern"
        }
    }

    $headers = (& $DumpbinPath /nologo /headers $path 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) { throw "dumpbin /headers failed for $name" }
    foreach ($required in @('Dynamic base', 'NX compatible', 'Control Flow Guard')) {
        if ($headers -notmatch [regex]::Escape($required)) { throw "$name is missing PE hardening flag: $required" }
    }

}

Write-Host 'Runtime binary version, import and hardening checks passed.' -ForegroundColor Green
