<#
.SYNOPSIS
  RuleGate collection: export the Sysmon log for an exact UTC window (docs/BENIGN_PROTOCOL.md 6.1, 6.4, 8).

.DESCRIPTION
  Writes <COMPUTERNAME>-sysmon-<start>-<end>.xml in -OutDir: every event of the log whose
  TimeCreated is in [StartUtc, EndUtc), oldest first, UTF-8 without BOM, one <Events> root.
  Events are read with Get-WinEvent and written by .NET, so no console code page can
  alter the text (redirecting wevtutil with ">" writes UTF-16 in Windows PowerShell 5.1).

  A .collect.json sidecar records the SHA-256 of the XML, event counts per event ID, the
  first and last event times, EventRecordID continuity, whether the log still reaches back
  to StartUtc (otherwise older events were overwritten: the log is too small), Sysmon
  configuration changes (event 16) inside the window and the Sysmon version.

  Exit code 1 means the export is incomplete for the window (events overwritten or record
  ids missing). Changes nothing on the host. The XML holds real names: pseudonymise it
  with "python -m rulegate export" before anything else.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File C:\RuleGate\lab\collect.ps1 -StartUtc 2027-01-04T08:00:00Z -EndUtc 2027-01-05T08:00:00Z -OutDir C:\RuleGate\out

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File C:\RuleGate\lab\collect.ps1 -LastHours 24 -OutDir C:\RuleGate\out
#>
[CmdletBinding(DefaultParameterSetName = "Window")]
param(
    [Parameter(ParameterSetName = "Window", Mandatory = $true)][string]$StartUtc,
    [Parameter(ParameterSetName = "Window", Mandatory = $true)][string]$EndUtc,
    [Parameter(ParameterSetName = "Last", Mandatory = $true)][double]$LastHours,
    [string]$OutDir = ".",
    [string]$LogName = "Microsoft-Windows-Sysmon/Operational"
)

$ErrorActionPreference = "Stop"
$ScriptVersion = "rulegate-collect/1"
$Utf8 = New-Object System.Text.UTF8Encoding($false)
$Invariant = [System.Globalization.CultureInfo]::InvariantCulture

function ConvertTo-UtcTime([string]$Text) {
    $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
    return [DateTime]::Parse($Text, $Invariant, $styles)
}

function Format-UtcTime([DateTime]$Time) {
    return $Time.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", $Invariant)
}

# --- window -------------------------------------------------------------------------
$now = [DateTime]::UtcNow
if ($PSCmdlet.ParameterSetName -eq "Last") {
    $end = New-Object DateTime -ArgumentList $now.Year, $now.Month, $now.Day, $now.Hour, $now.Minute, 0, ([DateTimeKind]::Utc)
    $start = $end.AddHours(-$LastHours)
} else {
    $start = ConvertTo-UtcTime $StartUtc
    $end = ConvertTo-UtcTime $EndUtc
}
if ($end -le $start) { throw "the window must end after it starts" }
if ($end -gt $now) { throw "the window ends in the future ($(Format-UtcTime $end)); collect once it is over" }

if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$OutDir = (Resolve-Path -LiteralPath $OutDir).Path
$base = "{0}-sysmon-{1}-{2}" -f $env:COMPUTERNAME, $start.ToString("yyyyMMdd'T'HHmmss'Z'", $Invariant),
                                $end.ToString("yyyyMMdd'T'HHmmss'Z'", $Invariant)
$xmlPath = Join-Path $OutDir ($base + ".xml")
$sidecarPath = Join-Path $OutDir ($base + ".collect.json")
foreach ($p in @($xmlPath, $sidecarPath)) { if (Test-Path -LiteralPath $p) { throw "$p already exists" } }

# --- does the log still reach back to the start of the window? ----------------------
$oldest = $null
try {
    $first = Get-WinEvent -LogName $LogName -MaxEvents 1 -Oldest -ErrorAction Stop
    $oldest = $first.TimeCreated.ToUniversalTime()
} catch { }
$retained = ($null -ne $oldest) -and ($oldest -le $start)

# --- export -------------------------------------------------------------------------------
$xpath = "*[System[TimeCreated[@SystemTime>='{0}' and @SystemTime<'{1}']]]" -f (Format-UtcTime $start), (Format-UtcTime $end)
$tmp = $xmlPath + ".part"
$count = 0
$byId = @{}
$firstEvent = $null
$lastEvent = $null
$ids = New-Object 'System.Collections.Generic.List[long]'
$configChanges = New-Object System.Collections.Generic.List[object]
$writer = New-Object System.IO.StreamWriter($tmp, $false, $Utf8)
try {
    $writer.Write("<Events>`n")
    try {
        Get-WinEvent -LogName $LogName -FilterXPath $xpath -Oldest -ErrorAction Stop | ForEach-Object {
            $xml = $_.ToXml()
            $writer.Write($xml)
            $writer.Write("`n")
            $count++
            $id = [string]$_.Id
            if ($byId.ContainsKey($id)) { $byId[$id]++ } else { $byId[$id] = 1 }
            $t = $_.TimeCreated.ToUniversalTime()
            if (($null -eq $firstEvent) -or ($t -lt $firstEvent)) { $firstEvent = $t }
            if (($null -eq $lastEvent) -or ($t -gt $lastEvent)) { $lastEvent = $t }
            $ids.Add([long]$_.RecordId)
            if (($_.Id -eq 16) -and ($xml -match "Name='ConfigurationFileHash'>([^<]*)<")) {
                $configChanges.Add([pscustomobject][ordered]@{ utc = (Format-UtcTime $t); hash = $Matches[1] })
            }
        }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike "NoMatchingEventsFound*") { throw }
    }
    $writer.Write("</Events>`n")
} finally {
    $writer.Dispose()
}
Move-Item -LiteralPath $tmp -Destination $xmlPath
$sha256 = (Get-FileHash -LiteralPath $xmlPath -Algorithm SHA256).Hash.ToLowerInvariant()

# --- integrity of the window -------------------------------------------------------------
$missing = 0
$firstId = $null
$lastId = $null
if ($ids.Count -gt 0) {
    $ids.Sort()
    $firstId = $ids[0]
    $lastId = $ids[$ids.Count - 1]
    $missing = ($lastId - $firstId + 1) - $ids.Count
}

$sysmonVersion = $null
$service = Get-CimInstance -ClassName Win32_Service | Where-Object { $_.PathName -match '(?i)\\sysmon\w*\.exe' } |
           Select-Object -First 1
if ($null -ne $service) {
    $bin = $service.PathName.Trim()
    if ($bin.StartsWith('"')) { $bin = $bin.Substring(1, $bin.IndexOf('"', 1) - 1) } else { $bin = ($bin -split '\s+')[0] }
    if (Test-Path -LiteralPath $bin) { $sysmonVersion = (Get-Item -LiteralPath $bin).VersionInfo.FileVersion }
}

$sidecar = [ordered]@{
    record                   = "rulegate-collect"
    version                  = 1
    script                   = $ScriptVersion
    collected_utc            = Format-UtcTime ([DateTime]::UtcNow)
    computer                 = $env:COMPUTERNAME
    log                      = $LogName
    window                   = [ordered]@{ start = (Format-UtcTime $start); end = (Format-UtcTime $end)
                                           hours = ($end - $start).TotalHours }
    file                     = Split-Path -Leaf $xmlPath
    sha256                   = $sha256
    events                   = $count
    events_by_id             = $byId
    first_event_utc          = $(if ($null -ne $firstEvent) { Format-UtcTime $firstEvent } else { $null })
    last_event_utc           = $(if ($null -ne $lastEvent) { Format-UtcTime $lastEvent } else { $null })
    record_ids               = [ordered]@{ first = $firstId; last = $lastId; missing = $missing }
    log_oldest_utc           = $(if ($null -ne $oldest) { Format-UtcTime $oldest } else { $null })
    window_fully_retained    = $retained
    config_changes_in_window = $configChanges.ToArray()
    sysmon_version           = $sysmonVersion
}
[System.IO.File]::WriteAllText($sidecarPath, ($sidecar | ConvertTo-Json -Depth 5), $Utf8)

Write-Host ("Exported {0} events ({1} -> {2}, {3} h) to {4}" -f $count, (Format-UtcTime $start), (Format-UtcTime $end),
            ($end - $start).TotalHours.ToString("0.00", $Invariant), $xmlPath)
Write-Host "  sha256  $sha256"
Write-Host ("  by id   " + ((@($byId.Keys) | Sort-Object { [int]$_ } | ForEach-Object { "EID $_ = $($byId[$_])" }) -join ", "))
$incomplete = $false
if (-not $retained) {
    $incomplete = $true
    Write-Host "  WARNING the log does not reach back to the window start (oldest event: $(if ($oldest) { Format-UtcTime $oldest } else { 'none' })): older events were overwritten or the log was cleared"
}
if ($missing -gt 0) {
    $incomplete = $true
    Write-Host "  WARNING $missing EventRecordID value(s) missing between $firstId and $lastId"
}
if ($configChanges.Count -gt 0) {
    Write-Host "  NOTE    $($configChanges.Count) Sysmon configuration change(s) inside the window: check they kept the pinned configuration"
}
if ($byId.ContainsKey("255")) { Write-Host "  NOTE    Sysmon reported $($byId['255']) error event(s) (EID 255)" }
if ($count -eq 0) { Write-Host "  NOTE    no event in the window" }
if ($incomplete) { exit 1 }
exit 0
