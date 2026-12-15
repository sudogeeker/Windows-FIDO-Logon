[CmdletBinding()]
param([string]$InstallationDirectory = "$env:ProgramFiles\Windows FIDO Logon")

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitProcess) {
    throw 'Run this check in 64-bit Windows PowerShell or PowerShell 7 on the target host.'
}

function Check([string]$Name, [bool]$Condition, [string]$Guidance) {
    [pscustomobject]@{ Check = $Name; Passed = $Condition; Guidance = if ($Condition) { '' } else { $Guidance } }
}

function Read-Switch([string]$Path, [string]$Name) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $key = Get-Item -LiteralPath $Path
    try {
        if ($key.GetValueNames() -notcontains $Name) { return $null }
        if ($key.GetValueKind($Name) -ne 'DWord' -or $key.GetValue($Name) -notin 0, 1) {
            throw "Invalid policy: $Path\$Name must be a DWORD 0 or 1."
        }
        return $key.GetValue($Name)
    }
    finally { $key.Close() }
}

$policies = 'HKLM:\SOFTWARE\Policies\WindowsFidoLogon'
$config = 'HKLM:\SOFTWARE\WindowsFidoLogon'
$terminal = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
$installation = $InstallationDirectory
$components = @{
    'Credential Providers' = @('{A95D1C6B-8D9C-4E0F-A60D-CA6B569E28AD}', 'WindowsFidoLogonCredentialProvider.dll')
    'Credential Provider Filters' = @('{54B25B17-C7AE-4C2B-B3C4-E3B29A73D9B1}', 'WindowsFidoLogonFilter.dll')
}
$checks = @(
    $service = Get-CimInstance Win32_Service -Filter "Name='WindowsFidoLogonBroker'"
    Check 'Broker service' ($service.State -eq 'Running' -and $service.StartMode -eq 'Auto' -and
        $service.StartName -eq 'LocalSystem' -and $service.PathName.Trim('"') -eq (Join-Path $installation 'WindowsFidoLogonBroker.exe')) `
        'Verify the installed service path, account, startup mode and status.'
    foreach ($entry in $components.GetEnumerator()) {
        $id, $file = $entry.Value
        $key = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\$($entry.Key)\$id"
        $server = [Microsoft.Win32.Registry]::GetValue("HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\$id\InprocServer32", '', '')
        $expected = Join-Path $installation $file
        Check $file ((Test-Path -LiteralPath $key) -and $server -eq $expected -and (Test-Path -LiteralPath $expected -PathType Leaf)) `
            'Check MSI installation and the 64-bit COM registration.'
    }
    $filter = Read-Switch $config 'enable_filter'
    $state = Get-Item -LiteralPath $config -ErrorAction SilentlyContinue
    $known = $state -and $state.GetValueNames() -contains 'EnforcedSids' -and $state.GetValueKind('EnforcedSids') -eq 'MultiString'
    $sids = if ($known) { $state.GetValue('EnforcedSids') | Where-Object { $_ } }
    if ($state) { $state.Close() }
    $consistent = $known -and $null -ne $filter -and [bool]$filter -eq [bool]$sids
    Check 'Published MFA policy' $consistent `
        'Missing or inconsistent policy. Inspect Broker events and refresh Manager; do not edit the published values.'
    $rdp = (Read-Switch $policies 'ProtectRdp') -ne 0
    $hostUsb = (Read-Switch $policies 'UseHostUsbForRdp') -eq 1
    $credUi = (Read-Switch $policies 'ProtectCredUI') -ne 0
    $management = (Read-Switch $policies 'RequireKeyForManagement') -eq 1
    $backup = (Read-Switch $policies 'RequireBackupKey') -eq 1
    if ($rdp) {
        $nla = Read-Switch $terminal 'UserAuthentication'
        if ($null -eq $nla) { $nla = Read-Switch 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication' }
        Check 'Network Level Authentication' ($nla -eq 1) 'Keep NLA enabled. Use separate gateway MFA for network admission.'
        if (-not $hostUsb) {
            Check 'WebAuthn redirection policy' ((Read-Switch $terminal 'fDisableWebAuthn') -ne 1) `
                'Redirection is blocked by host policy. Verify client and desktop support separately.'
        }
    }
    if (($rdp -and -not $hostUsb) -or $credUi -or $management) {
        Check 'Windows WebAuthn library' (Test-Path -LiteralPath "$env:SystemRoot\System32\webauthn.dll" -PathType Leaf) `
            'Use a supported Windows version. A DLL alone does not establish key availability.'
    }
    $enforcement = if (-not $consistent) { 'unknown' } elseif ($filter) { 'enabled' } else { 'disabled (native Windows providers)' }
    Write-Host "Published MFA: $enforcement. When enabled: remote interactive logon/unlock: $rdp; Windows credential prompts: $credUi."
    Write-Host "Host USB for remote logon: $hostUsb; management key: $management; backup policy: $backup."
)
$checks
if ($checks.Passed -contains $false) { throw 'One or more deployment checks failed.' }
Write-Warning 'This is a read-only configuration check, not a sign-in test. Test two keys, remote admission, the secure desktop and recovery separately.'
