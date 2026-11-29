param([ValidateSet("status","start","stop")] [string]$Action = "status")
$ErrorActionPreference = "Stop"
$connector = (Resolve-Path (Join-Path $PSScriptRoot "connect.py")).Path
# Match this specific launcher, then act only on its OpenSSH children.
$escaped = [regex]::Escape($connector)
function Get-TrialBridge {
    @(Get-CimInstance Win32_Process -Filter "Name = 'python.exe' OR Name = 'pythonw.exe'" |
        Where-Object { $_.CommandLine -match ($escaped + '"?\s+bridge\s*$') })
}
$bridges = @(Get-TrialBridge)
if ($Action -eq "status") {
    if ($bridges.Count) { $bridges | Select-Object ProcessId, CreationDate } else { "Bridge stopped" }
} elseif ($Action -eq "start") {
    if (-not $bridges.Count) {
        Start-Process -FilePath (Get-Command python.exe).Source -ArgumentList @("-u",('"' + $connector + '"'),"bridge") -WindowStyle Hidden
    }
} else {
    foreach ($bridge in $bridges) {
        $children = @(Get-CimInstance Win32_Process -Filter "ParentProcessId = $($bridge.ProcessId) AND Name = 'ssh.exe'")
        Stop-Process -Id $bridge.ProcessId
        foreach ($child in $children) {
            $live = Get-CimInstance Win32_Process -Filter "ProcessId = $($child.ProcessId)"
            if ($live -and $live.ParentProcessId -eq $bridge.ProcessId -and $live.CreationDate -eq $child.CreationDate) {
                Stop-Process -Id $child.ProcessId
            }
        }
    }
}
