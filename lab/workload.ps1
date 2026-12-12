<#
.SYNOPSIS
  RuleGate benign workload (docs/BENIGN_PROTOCOL.md, section 3).

.DESCRIPTION
  One run is one cycle of ordinary activity, in random order with pauses:
    - Task Manager, and Process Explorer when -ProcExpPath is given (both open LSASS
      legitimately: the positive control of protocol 6.2);
    - administration queries (process list with owners, WMI, services, event log);
    - a document edited in Notepad, browsing in Edge;
    - a backup copy with robocopy.
  Every -HeavyEveryHours hours the cycle also runs a Defender quick scan, a Windows
  Update search and gpupdate.

  -Install registers the cycle as an hourly scheduled task for the current user
  (interactive, highest privileges) and a daily reboot at -RebootAt. -Uninstall removes
  both. -DryRun prints the plan and changes nothing.

  Each action is logged with UTC times to <WorkDir>\activity\activity-<date>.log, which
  helps the contamination review (protocol 6.4). Nothing here reads LSASS memory or uses
  offensive tooling. RDP administration sessions are done by hand (lab/README.md).

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File C:\RuleGate\lab\workload.ps1 -Install -ProcExpPath C:\Tools\procexp64.exe
#>
[CmdletBinding()]
param(
    [switch]$Install,
    [switch]$Uninstall,
    [switch]$DryRun,
    [string]$WorkDir = "C:\RuleGate",
    [string]$ProcExpPath = "",
    [int]$HeavyEveryHours = 6,
    [string]$RebootAt = "03:30",
    [string[]]$Urls = @("https://learn.microsoft.com/windows/", "https://www.wikipedia.org/",
                        "https://www.python.org/", "https://github.com/SigmaHQ/sigma")
)

$ErrorActionPreference = "Stop"
$ScriptVersion = "rulegate-workload/1"
$TaskPath = "\RuleGate\"
$Utf8 = New-Object System.Text.UTF8Encoding($false)
$LogDir = Join-Path $WorkDir "activity"
$DocDir = Join-Path $WorkDir "documents"
$StateFile = Join-Path $WorkDir "workload-heavy.ticks"

function Write-Activity([string]$Kind, [string]$Name, [string]$Detail = "") {
    $now = [DateTime]::UtcNow
    $line = "{0}`t{1}`t{2}`t{3}" -f $now.ToString("yyyy-MM-ddTHH:mm:ss.fffZ"), $Kind, $Name, $Detail
    if ($DryRun) { Write-Host $line; return }
    if (-not (Test-Path -LiteralPath $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
    $file = Join-Path $LogDir ("activity-{0}.log" -f $now.ToString("yyyyMMdd"))
    [System.IO.File]::AppendAllText($file, $line + "`r`n", $Utf8)
}

function Stop-Named([string[]]$Names) {
    foreach ($n in $Names) { Get-Process -Name $n -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue }
}

function Wait-Random([int]$Min, [int]$Max) {
    if (-not $DryRun) { Start-Sleep -Seconds (Get-Random -Minimum $Min -Maximum $Max) }
}

# --- install / uninstall -------------------------------------------------------------
if ($Uninstall) {
    foreach ($task in @("Workload", "DailyReboot")) {
        Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    }
    Write-Activity "uninstall" "workload" $ScriptVersion
    exit 0
}

if ($Install) {
    if ($PSCommandPath.StartsWith("\\")) {
        throw "copy the lab folder to a local disk first (for example C:\RuleGate\lab): a shared folder may be missing when the task runs"
    }
    $taskArgs = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSCommandPath`" -WorkDir `"$WorkDir`" -HeavyEveryHours $HeavyEveryHours"
    if ($ProcExpPath) { $taskArgs += " -ProcExpPath `"$ProcExpPath`"" }
    if ($DryRun) { Write-Host "would register $TaskPath`Workload (hourly) and $TaskPath`DailyReboot ($RebootAt): powershell.exe $taskArgs"; exit 0 }
    $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $taskArgs
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Hours 1) `
                                        -RepetitionDuration (New-TimeSpan -Days 365)
    $principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) `
                                            -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
                                             -ExecutionTimeLimit (New-TimeSpan -Minutes 50) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskPath $TaskPath -TaskName "Workload" -Action $action -Trigger $trigger `
                           -Principal $principal -Settings $settings -Force | Out-Null
    $rebootAction = New-ScheduledTaskAction -Execute "shutdown.exe" -Argument "/r /t 120 /c `"RuleGate daily reboot`""
    $rebootTrigger = New-ScheduledTaskTrigger -Daily -At $RebootAt
    $rebootPrincipal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskPath $TaskPath -TaskName "DailyReboot" -Action $rebootAction -Trigger $rebootTrigger `
                           -Principal $rebootPrincipal -Force | Out-Null
    Write-Activity "install" "workload" "$ScriptVersion hourly; daily reboot at $RebootAt"
    Write-Host "Registered $TaskPath`Workload (hourly, first run in 2 minutes) and $TaskPath`DailyReboot ($RebootAt)."
    exit 0
}

# --- activities ------------------------------------------------------------------------------
$activities = [ordered]@{
    "task-manager" = {
        Start-Process -FilePath "taskmgr.exe"
        Wait-Random 30 90
        Stop-Named @("Taskmgr")
    }
    "process-explorer" = {
        if (-not $ProcExpPath) { return "skipped: no -ProcExpPath" }
        if (-not (Test-Path -LiteralPath $ProcExpPath)) { return "skipped: $ProcExpPath not found" }
        Start-Process -FilePath $ProcExpPath -ArgumentList "-accepteula"
        Wait-Random 30 90
        Stop-Named @("procexp", "procexp64", "procexp64a")
    }
    "admin-queries" = {
        Get-Process -IncludeUserName | Out-Null
        Get-CimInstance -ClassName Win32_Process | Out-Null
        Get-Service | Out-Null
        & tasklist.exe /v | Out-Null
        & whoami.exe /all | Out-Null
        & klist.exe | Out-Null
        Get-WinEvent -LogName System -MaxEvents 50 | Out-Null
    }
    "document" = {
        if (-not (Test-Path -LiteralPath $DocDir)) { New-Item -ItemType Directory -Path $DocDir -Force | Out-Null }
        $doc = Join-Path $DocDir ("notes-{0}.txt" -f [DateTime]::UtcNow.ToString("yyyyMMdd"))
        [System.IO.File]::AppendAllText($doc, "Notes " + [DateTime]::UtcNow.ToString("u") + "`r`n", $Utf8)
        Start-Process -FilePath "notepad.exe" -ArgumentList "`"$doc`""
        Wait-Random 20 60
        Stop-Named @("notepad")
    }
    "browse" = {
        $edge = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe" -ErrorAction SilentlyContinue).'(default)'
        if (-not $edge) { return "skipped: Edge not found" }
        $url = Get-Random -InputObject $Urls
        Start-Process -FilePath $edge -ArgumentList $url
        Wait-Random 60 180
        Stop-Named @("msedge")
        return $url
    }
    "backup" = {
        if (-not (Test-Path -LiteralPath $DocDir)) { return "skipped: nothing to back up yet" }
        & robocopy.exe $DocDir (Join-Path $WorkDir "backup") /MIR /R:1 /W:1 /NFL /NDL /NJH /NJS | Out-Null
        return "robocopy exit $LASTEXITCODE"
    }
}

$heavy = [ordered]@{
    "defender-quick-scan" = {
        if (-not (Get-Command Start-MpScan -ErrorAction SilentlyContinue)) { return "skipped: Defender cmdlets not available" }
        Start-MpScan -ScanType QuickScan
    }
    "windows-update-search" = {
        $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $result = $searcher.Search("IsInstalled=0 and Type='Software'")
        return "$($result.Updates.Count) update(s) available"
    }
    "gpupdate" = {
        & gpupdate.exe /target:computer /wait:120 | Out-Null
        return "gpupdate exit $LASTEXITCODE"
    }
}

function Invoke-Activity([string]$Name, [scriptblock]$Body) {
    if ($DryRun) { Write-Activity "plan" $Name; return }
    Write-Activity "start" $Name
    try {
        $detail = @(& $Body) -join " "
        Write-Activity "end" $Name $detail
    } catch {
        Write-Activity "error" $Name $_.Exception.Message
    }
}

# --- one cycle -------------------------------------------------------------------------------
Write-Activity "cycle" "begin" $ScriptVersion
$names = @($activities.Keys)
foreach ($name in (Get-Random -InputObject $names -Count $names.Count)) {
    Invoke-Activity $name $activities[$name]
    Wait-Random 10 90
}

$lastHeavy = [DateTime]::MinValue
if (Test-Path -LiteralPath $StateFile) {
    try { $lastHeavy = New-Object DateTime -ArgumentList ([long](Get-Content -LiteralPath $StateFile -TotalCount 1)), ([DateTimeKind]::Utc) } catch { }
}
if (([DateTime]::UtcNow - $lastHeavy).TotalHours -ge $HeavyEveryHours) {
    foreach ($name in @($heavy.Keys)) { Invoke-Activity $name $heavy[$name] }
    if (-not $DryRun) { [System.IO.File]::WriteAllText($StateFile, [string][DateTime]::UtcNow.Ticks, $Utf8) }
}
Write-Activity "cycle" "end" $ScriptVersion
exit 0
