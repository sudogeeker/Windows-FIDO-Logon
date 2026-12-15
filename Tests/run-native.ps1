[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [string]$ResultsDirectory = (Join-Path $BuildDirectory 'TestResults'),
    [ValidateRange(1, 1800)][int]$TimeoutSeconds = 180
)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $ResultsDirectory | Out-Null
$suites = 'FidoVerifierTests', 'BrokerProtocolTests', 'ManagerUiTests', 'CredentialUiTests'
$results = foreach ($suite in $suites) {
    $stdout = Join-Path $ResultsDirectory "$suite.stdout.log"
    $stderr = Join-Path $ResultsDirectory "$suite.stderr.log"
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $failure = ''
    $process = $null
    try {
        $process = Start-Process -FilePath (Join-Path $BuildDirectory "$suite.exe") -PassThru -NoNewWindow `
            -RedirectStandardOutput $stdout -RedirectStandardError $stderr
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            $process.Kill()
            $failure = "Timeout after $TimeoutSeconds seconds"
        }
        $process.WaitForExit()
        if (-not $failure -and $process.ExitCode -ne 0) { $failure = "Exit code $($process.ExitCode)" }
    }
    catch { $failure = $_.Exception.Message }
    finally { if ($process) { $process.Dispose() } }
    $watch.Stop()
    foreach ($log in $stdout, $stderr) {
        if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log | ForEach-Object { Write-Host "[$suite] $_" } }
    }
    $seconds = [Math]::Round($watch.Elapsed.TotalSeconds, 3)
    if ($failure) { Write-Warning "${suite}: $failure" }
    else { Write-Host "$suite passed in $seconds seconds" }
    [pscustomobject]@{ suite = $suite; seconds = $seconds; failure = $failure }
}
$results | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $ResultsDirectory 'summary.json') -Encoding UTF8
$failed = @($results | Where-Object failure)
if ($failed.Count) { throw "Native tests failed: $($failed.suite -join ', '). Logs: $ResultsDirectory" }
