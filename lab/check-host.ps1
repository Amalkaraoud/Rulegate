<#
.SYNOPSIS
  RuleGate P0 host check (docs/BENIGN_PROTOCOL.md, section 3). Changes nothing on the host.

.DESCRIPTION
  Records what the protocol pins on a lab host, checks it, and writes
  <COMPUTERNAME>.host.json in -OutDir for "python -m rulegate lab-check":
    - the dev/test split chosen for this host (fixed before the pilot);
    - Sysmon service state, version and binary SHA-256;
    - the active Sysmon rules (dumped with "sysmon -c") and their fingerprint;
    - the SHA-256 of the lab configuration file (lab/sysmon/rulegate-lsass.xml);
    - size and retention of the Sysmon log;
    - OS build, security products, Defender versions.
  Run it from an elevated Windows PowerShell: dumping the Sysmon rules and reading
  the Sysmon log need administrator rights.

  The record holds the real host name and machine SID. Keep it under data/ on the
  analysis machine (ignored by Git); lab-check prints keyed tokens instead.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File C:\RuleGate\lab\check-host.ps1 -Split dev -OutDir C:\RuleGate\out
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateSet("dev", "test")][string]$Split,
    [string]$ConfigFile = "",       # default: sysmon\rulegate-lsass.xml next to this script
    [string]$OutDir = ".",
    [long]$MinLogBytes = 1073741824,
    [string[]]$ExtraProducts = @(),
    [string]$LogName = "Microsoft-Windows-Sysmon/Operational"
)

$ErrorActionPreference = "Stop"
$ScriptVersion = "rulegate-check-host/1"
# $PSScriptRoot is empty in param() defaults in Windows PowerShell 5.1: resolve the default here.
if (-not $ConfigFile) { $ConfigFile = Join-Path $PSScriptRoot "sysmon\rulegate-lsass.xml" }
$Utf8 = New-Object System.Text.UTF8Encoding($false)
$Checks = New-Object System.Collections.Generic.List[object]

function Add-Check([string]$Name, [string]$Status, [string]$Detail) {
    $Checks.Add([pscustomobject][ordered]@{ name = $Name; status = $Status; detail = $Detail })
}

function Get-Sha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-TextSha256([string]$Text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $sha.ComputeHash($Utf8.GetBytes($Text))
        return (($bytes | ForEach-Object { $_.ToString("x2") }) -join "")
    } finally { $sha.Dispose() }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) { Add-Check "elevated" "pass" "running as administrator" }
else { Add-Check "elevated" "fail" "run from an elevated PowerShell: the Sysmon rules and log need administrator rights" }

# --- Sysmon service, binary and driver -------------------------------------------
$sysmon = [ordered]@{ service = $null; state = $null; binary = $null; version = $null; binary_sha256 = $null
                      driver = $null; schema = $null; config_hash_reported = $null; rules_sha256 = $null
                      config_dump = @() }
$service = Get-CimInstance -ClassName Win32_Service | Where-Object { $_.PathName -match '(?i)\\sysmon\w*\.exe' } |
           Select-Object -First 1
if ($null -eq $service) {
    Add-Check "sysmon-service" "fail" "no Sysmon service found: install it with Sysmon64.exe -accepteula -i <config>"
} else {
    $bin = $service.PathName.Trim()
    if ($bin.StartsWith('"')) { $bin = $bin.Substring(1, $bin.IndexOf('"', 1) - 1) } else { $bin = ($bin -split '\s+')[0] }
    $sysmon.service = $service.Name
    $sysmon.state = $service.State
    $sysmon.binary = Split-Path -Leaf $bin
    if (Test-Path -LiteralPath $bin) {
        $sysmon.version = (Get-Item -LiteralPath $bin).VersionInfo.FileVersion
        $sysmon.binary_sha256 = Get-Sha256 $bin
    }
    $driver = Get-CimInstance -ClassName Win32_SystemDriver | Where-Object { $_.Name -match '(?i)sysmon' } |
              Select-Object -First 1
    if ($null -ne $driver) { $sysmon.driver = "$($driver.Name) ($($driver.State))" }
    if ($service.State -eq "Running") { Add-Check "sysmon-service" "pass" "$($service.Name) running, version $($sysmon.version)" }
    else { Add-Check "sysmon-service" "fail" "$($service.Name) is $($service.State)" }

    # Active rules: "sysmon -c" without a file dumps the current configuration.
    if ($isAdmin -and (Test-Path -LiteralPath $bin)) {
        $dump = @(& $bin -c 2>&1 | ForEach-Object { "$_" })
        $sysmon.config_dump = $dump
        foreach ($line in $dump) {
            if ($line -match '(?i)config\s*hash\s*:\s*(\S+)') { $sysmon.config_hash_reported = $Matches[1] }
            if ($line -match '(?i)rule configuration\s*\(version\s*([\d.]+)\)') { $sysmon.schema = $Matches[1] }
        }
        $start = -1
        for ($i = 0; $i -lt $dump.Count; $i++) { if ($dump[$i] -match '(?i)^\s*rule configuration') { $start = $i; break } }
        if ($start -lt 0) {
            Add-Check "sysmon-rules" "warn" "rule section not found in 'sysmon -c' output; compare the dumps in the records by hand"
        } else {
            $rules = @($dump[$start..($dump.Count - 1)] | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
            $rulesText = $rules -join "`n"
            $sysmon.rules_sha256 = Get-TextSha256 $rulesText
            if ($rulesText -match '(?i)GrantedAccess') {
                Add-Check "sysmon-rules" "fail" "a GrantedAccess condition filters event 10: the protocol forbids it"
            } elseif (($rulesText -notmatch '(?i)ProcessAccess') -or ($rulesText -notmatch '(?i)lsass\.exe')) {
                Add-Check "sysmon-rules" "fail" "no ProcessAccess rule on lsass.exe: apply lab\sysmon\rulegate-lsass.xml"
            } elseif ($rulesText -match '(?i)onmatch:\s*exclude') {
                Add-Check "sysmon-rules" "warn" "an event type logs everything except its exclusions (more data than the protocol needs)"
            } else {
                Add-Check "sysmon-rules" "pass" "ProcessAccess on lsass.exe, no GrantedAccess filter"
            }
        }
    }
}

# --- configuration file ------------------------------------------------------------
$configRecord = [ordered]@{ name = $null; sha256 = $null }
if (Test-Path -LiteralPath $ConfigFile) {
    $configRecord.name = Split-Path -Leaf $ConfigFile
    $configRecord.sha256 = Get-Sha256 $ConfigFile
    $reported = "$($sysmon.config_hash_reported)"
    if ($reported -match '(?i)^SHA256=([0-9a-f]{64})$') {
        if ($Matches[1].ToLowerInvariant() -eq $configRecord.sha256) {
            Add-Check "sysmon-config" "pass" "active configuration hash equals $($configRecord.name)"
        } else {
            # How Sysmon computes this hash is not documented: a difference is a warning, and
            # lab-check compares the active rule fingerprints of all hosts.
            Add-Check "sysmon-config" "warn" "Sysmon reports $reported, not the SHA-256 of $($configRecord.name): re-apply it with Sysmon64.exe -c $ConfigFile"
        }
    } else {
        Add-Check "sysmon-config" "warn" "Sysmon reported no SHA256 configuration hash ('$reported'); lab-check compares the rule fingerprints"
    }
} else {
    Add-Check "sysmon-config" "fail" "configuration file not found: $ConfigFile (pass -ConfigFile)"
}

# --- Sysmon log ------------------------------------------------------------------------
$logRecord = [ordered]@{ name = $LogName; enabled = $null; mode = $null; max_bytes = $null; file_bytes = $null
                         records = $null; oldest_utc = $null }
try {
    $log = Get-WinEvent -ListLog $LogName -ErrorAction Stop
    $logRecord.enabled = [bool]$log.IsEnabled
    $logRecord.mode = "$($log.LogMode)"
    $logRecord.max_bytes = [long]$log.MaximumSizeInBytes
    $logRecord.file_bytes = [long]$log.FileSize
    $logRecord.records = [long]$log.RecordCount
    try {
        $oldest = Get-WinEvent -LogName $LogName -MaxEvents 1 -Oldest -ErrorAction Stop
        $logRecord.oldest_utc = $oldest.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
    } catch { }
    if (-not $log.IsEnabled) { Add-Check "sysmon-log" "fail" "$LogName is disabled" }
    elseif ($log.MaximumSizeInBytes -lt $MinLogBytes) {
        Add-Check "sysmon-log" "fail" ("maximum size {0} MiB < {1} MiB: run wevtutil sl {2} /ms:{3}" -f `
            [math]::Floor($log.MaximumSizeInBytes / 1MB), [math]::Floor($MinLogBytes / 1MB), $LogName, $MinLogBytes)
    } else {
        Add-Check "sysmon-log" "pass" ("maximum size {0} MiB, {1} records" -f [math]::Floor($log.MaximumSizeInBytes / 1MB), $log.RecordCount)
    }
} catch {
    Add-Check "sysmon-log" "fail" "cannot read $LogName ($($_.Exception.Message))"
}

# --- OS, identity, security products ------------------------------------------------
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$cv = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
$osRecord = [ordered]@{ caption = $os.Caption; build = "$($os.BuildNumber).$($cv.UBR)"; edition = $cv.EditionID
                        display_version = $cv.DisplayVersion }
$machineSid = $null
try { $machineSid = (Get-LocalUser | Select-Object -First 1).SID.AccountDomainSid.Value } catch { }
$partOfDomain = $null
try { $partOfDomain = [bool](Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain } catch { }

$products = New-Object System.Collections.Generic.List[object]
try {
    Get-CimInstance -Namespace "root/SecurityCenter2" -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object {
        $products.Add([pscustomobject][ordered]@{ name = $_.displayName; source = "SecurityCenter2"
                                                  state = ('0x{0:x6}' -f [int]$_.productState) })
    }
} catch { }
foreach ($name in $ExtraProducts) {
    $products.Add([pscustomobject][ordered]@{ name = $name; source = "declared"; state = $null })
}
$defender = $null
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    $defender = [ordered]@{ product_version = $mp.AMProductVersion; engine_version = $mp.AMEngineVersion
                            signature_version = $mp.AntivirusSignatureVersion; realtime = [bool]$mp.RealTimeProtectionEnabled }
} catch { }
if ($products.Count -gt 0) { Add-Check "security-products" "pass" (($products | ForEach-Object { $_.name }) -join ", ") }
else { Add-Check "security-products" "warn" "none found; declare EDR agents with -ExtraProducts" }

# --- record -------------------------------------------------------------------------------
$record = [ordered]@{
    record            = "rulegate-host-check"
    version           = 1
    script            = $ScriptVersion
    checked_utc       = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
    computer          = $env:COMPUTERNAME
    machine_sid       = $machineSid
    part_of_domain    = $partOfDomain
    split             = $Split
    os                = $osRecord
    sysmon            = $sysmon
    config_file       = $configRecord
    log               = $logRecord
    security_products = $products.ToArray()
    defender          = $defender
    checks            = $Checks.ToArray()
}
if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$outPath = Join-Path (Resolve-Path -LiteralPath $OutDir).Path ("{0}.host.json" -f $env:COMPUTERNAME)
[System.IO.File]::WriteAllText($outPath, ($record | ConvertTo-Json -Depth 6), $Utf8)

$Checks | Format-Table -AutoSize -Wrap | Out-String -Width 160 | Write-Host
Write-Host "Host record written to $outPath (split: $Split)"
$failed = @($Checks | Where-Object { $_.status -eq "fail" }).Count
if ($failed -gt 0) { Write-Host "$failed check(s) failed: fix them before the pilot."; exit 1 }
exit 0
