<#
.SYNOPSIS
  Read-only triage for NemesIIS (CVE-2026-142748) and IIS2Bleed (CVE-2026-145705) on a Windows IIS server.

.DESCRIPTION
  Answers two questions about one server, quickly and without changing anything on it:
    A. Is it patched?          (.NET System.Web.dll build, OS build, pending restart)
    B. Was it attacked, and is there any sign an attack worked?
                               (IIS / HTTP.sys logs, dropped files, changed site code,
                                new accounts, services, scheduled tasks, process events, Defender)

  READ-ONLY: the script only reads files, logs, the registry and event logs.
  The one thing it writes is its own report (see -ReportFolder; use -NoReport to skip it).

  It is a first-pass triage, not a forensic investigation. A clean result means
  "no indicators found by these checks", not "proven clean". See README.md.

.PARAMETER Since
  Start of the window to search. Default 2026-12-08 (the day the fixes were released).

.PARAMETER ReportFolder
  Folder for the text report. Default C:\Temp. Created if missing.

.PARAMETER NoReport
  Do not write a report file (console output only).

.PARAMETER PassThru
  Also output one summary object (for collecting results from many servers).
  This happens automatically when the script runs through Invoke-Command.

.EXAMPLE
  # On one server, in an elevated PowerShell window:
  powershell -ExecutionPolicy Bypass -File .\NemesIIS-Triage.ps1

.EXAMPLE
  # Against several servers from one machine, collecting a table of results:
  $r = Invoke-Command -ComputerName WEB01,WEB02 -FilePath .\NemesIIS-Triage.ps1
  $r | Select-Object ComputerName, Verdict, NeedsPatching, ExploitRequests, CompromiseIndicators | Format-Table
  # Each server also keeps its full report in C:\Temp.

.EXAMPLE
  # From an RMM tool (NinjaOne, Datto, ConnectWise etc.): run as SYSTEM and use the exit code.

.OUTPUTS
  Console output, a text report, and (with -PassThru) a summary object.

  Exit codes:
    0  IIS not installed, or patched with no indicators found
    1  Patching or a restart needed; no compromise indicators found
    2  Possible compromise indicators found - investigate this server
    3  Could not run (not elevated)

.NOTES
  Version : 1.1 (2026-12-10)
  Author  : Anthony Fontivero
  Licence : MIT - see README.md. Provided as-is, without warranty of any kind.
  Requires: Windows Server 2012 R2 or later, Windows PowerShell 4.0 or later, local administrator rights.
  Tested  : Windows Server 2022 and Windows Server 2012 R2 (English).
  Limits  : Event-log text matching assumes an English OS. Fixed OS builds are listed for
            Server 2019, 2022 and 2025 only. Indicators come from public reporting as of
            10 December 2026 and will age - check for newer guidance.

  Changelog
    1.1  Admin check (no silent false all-clears); IIS-not-installed check; separates
         "needs patching" from "possible compromise"; exit codes; -PassThru and -NoReport;
         usage notes and licence.
    1.0  First version.
#>
[CmdletBinding()]
param(
    [datetime]$Since = '2026-12-08',
    [string]$ReportFolder = 'C:\Temp',
    [switch]$NoReport,
    [switch]$PassThru
)

$version = '1.1'
if ($PSSenderInfo) { $PassThru = $true }   # running remotely via Invoke-Command: return the summary object
$out       = New-Object System.Collections.Generic.List[string]
$patchList = New-Object System.Collections.Generic.List[string]   # A. patching problems
$iocList   = New-Object System.Collections.Generic.List[string]   # B. possible compromise indicators
function Say ($t)       { $out.Add($t); Write-Host $t }
function PatchFlag ($t) { $patchList.Add($t); $out.Add("  [PATCH] $t"); Write-Host "  [PATCH] $t" -ForegroundColor Yellow }
function IocFlag ($t)   { $iocList.Add($t);   $out.Add("  [!] $t");     Write-Host "  [!] $t" -ForegroundColor Red }
function Ok ($t)        { $out.Add("  [ok] $t"); Write-Host "  [ok] $t" -ForegroundColor Green }
function Info ($t)      { $out.Add("  $t"); Write-Host "  $t" }

$sinceText = $Since.ToString('yyyy-MM-dd')
Say "NemesIIS / IIS2Bleed triage v$version - $env:COMPUTERNAME - $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
Say "Looking at activity since $sinceText"

# ---------------------------------------------------------------- Pre-flight
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host ''
    Write-Host 'This script must run as Administrator (or SYSTEM). Without it, it cannot read the' -ForegroundColor Red
    Write-Host 'Security event log or some folders, and would give a false all-clear. Nothing was checked.' -ForegroundColor Red
    exit 3
}

if (-not (Get-Service W3SVC -ErrorAction SilentlyContinue)) {
    Say ''
    Say 'IIS (W3SVC) is not installed on this server, so it is not exposed to these vulnerabilities.'
    if ($PassThru) {
        [pscustomobject]@{ ComputerName = $env:COMPUTERNAME; Verdict = 'IIS not installed'; NeedsPatching = $false
                           ExploitRequests = 0; CompromiseIndicators = 0; Version = $version }
    }
    exit 0
}

# Hide routine "not found" noise from here on; real access problems are prevented by the admin check above.
$ErrorActionPreference = 'SilentlyContinue'
$netPatched = $false

# ---------------------------------------------------------------- 1. System and patches
Say ''
Say '== 1. System and patches =='
$os    = Get-CimInstance Win32_OperatingSystem
$boot  = $os.LastBootUpTime
$ubr   = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
$build = [int]$os.BuildNumber
Info "$($os.Caption) - build $build.$ubr"
Info "Last boot: $boot"

# OS cumulative update (IIS2Bleed) - December 2026 fixed builds
$osFixed = @{ 17763 = 9623; 20348 = 6016; 26100 = 34029 }   # Server 2019 / 2022 / 2025
if ($build -le 9600) {
    PatchFlag 'Windows Server 2012 / 2012 R2 or older: Microsoft has released no fix for NemesIIS. Isolate, shield or migrate this server.'
} elseif ($osFixed.ContainsKey($build)) {
    if ($ubr -ge $osFixed[$build]) { Ok "OS build $build.$ubr has the December 2026 cumulative update (IIS2Bleed fixed)." }
    else { PatchFlag "OS build $build.$ubr is older than $build.$($osFixed[$build]) - December 2026 cumulative update (IIS2Bleed) not installed." }
} else {
    Info "No fixed OS build on record in this script for build $build - check the December 2026 cumulative update manually."
}

# .NET Framework / System.Web.dll (NemesIIS)
$ndp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
Info ".NET Framework 4.x registry version: $($ndp.Version) (this does not change with security updates)"
$sw = Get-Item "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
if (-not $sw) { $sw = Get-Item "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\System.Web.dll" }
if ($sw) {
    $vi = $sw.VersionInfo
    $v  = New-Object Version $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart
    if     ($v.Minor -eq 8 -and $v.Build -ge 9000) { $fixed = [version]'4.8.9366.0' }   # 4.8.1
    elseif ($v.Minor -eq 8)                       { $fixed = [version]'4.8.4813.0' }   # 4.8
    else                                          { $fixed = [version]'4.7.4152.0' }   # 4.6.2 - 4.7.2
    if ($v -ge $fixed) { $netPatched = $true; Ok "System.Web.dll $v (fixed from $fixed) - NemesIIS patch is on disk." }
    else { PatchFlag "System.Web.dll $v is below fixed build $fixed - NemesIIS NOT patched." }
} else {
    $netPatched = $true
    Info 'System.Web.dll not found - classic ASP.NET on .NET Framework is not installed, so NemesIIS does not apply.'
}

# December KBs as reported by Get-HotFix (dates are day-only)
$kbs = 'KB5137287','KB5137284','KB5139776','KB5133464','KB5134640','KB5134635'
$hf = Get-HotFix | Where-Object { $kbs -contains $_.HotFixID }
if ($hf) { foreach ($h in $hf) { Info "$($h.HotFixID) installed on $($h.InstalledOn)" } }
else     { Info 'None of the December 2026 KBs listed by Get-HotFix (not conclusive - the build checks above are what count).' }

# Pending restart
$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
           (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
if ($pending) { PatchFlag 'A restart is pending - patched files are not active until the server restarts.' }
else          { Ok 'No restart pending.' }

# ---------------------------------------------------------------- 2. Logs
Say ''
Say '== 2. IIS and HTTP.sys logs =='
$pattern     = 'NEMESIIS|WinSxS|HttpContext|%E2%80%9[CD]|%E2%80%A8|\(X\(|/\.\.\./|\\\.\.\\'
$execPattern = '\bcmd(\.exe)?\b|powershell|certutil|whoami|Diagnostics\.Process|Process\.Start|WebClient|DownloadString|DownloadFile|File\.Write|File\.Read|bitsadmin|rundll32|mshta|FromBase64String'

Import-Module WebAdministration
$sites = @(Get-Website)
$logRoots = @("$env:SystemDrive\inetpub\logs\LogFiles")
foreach ($s in $sites) {
    $d = [Environment]::ExpandEnvironmentVariables([string]$s.logFile.directory)
    if ($d) { $logRoots += $d }
}
$logRoots = @($logRoots | Select-Object -Unique | Where-Object { Test-Path $_ })
$logFiles = @(Get-ChildItem $logRoots -Recurse -Filter *.log | Where-Object LastWriteTime -ge $Since)
Info "IIS log folders: $($logRoots -join ', ')"
Info "Log files written since ${sinceText}: $($logFiles.Count)"
if ($logFiles.Count -eq 0) { Info 'No recent IIS logs found - if logging is off or logs are elsewhere, this section proves nothing.' }

$hits = @()
if ($logFiles.Count) {
    # Locate c-ip and sc-status from each file's #Fields header, counted from the end of the line
    $fieldMap = @{}
    foreach ($f in $logFiles) {
        $hdr = Select-String -Path $f.FullName -Pattern '^#Fields:' | Select-Object -Last 1
        if ($hdr) {
            $names = $hdr.Line.Substring(9).Trim() -split '\s+'
            $fieldMap[$f.FullName] = @{
                N      = $names.Count
                CIp    = [array]::IndexOf($names, 'c-ip')
                Status = [array]::IndexOf($names, 'sc-status')
            }
        }
    }
    $raw = Select-String -Path ($logFiles | ForEach-Object FullName) -Pattern $pattern |
           Where-Object { $_.Line -notlike '#*' -and $_.Line.Length -ge 10 -and $_.Line.Substring(0,10) -ge $sinceText }
    foreach ($m in $raw) {
        $p  = $m.Line -split '\s+'
        $fm = $fieldMap[$m.Path]
        $ip = 'unknown'; $st = '?'
        if ($fm -and $fm.CIp -ge 0)    { $ip = $p[$p.Count - ($fm.N - $fm.CIp)] }
        if ($fm -and $fm.Status -ge 0) { $st = $p[$p.Count - ($fm.N - $fm.Status)] }
        $t = $null
        try { $t = [datetime]::SpecifyKind([datetime]::ParseExact("$($p[0]) $($p[1])", 'yyyy-MM-dd HH:mm:ss', $null), 'Utc').ToLocalTime() } catch {}
        $hits += [pscustomobject]@{ Time = $t; IP = $ip; Status = $st; Exec = ($m.Line -match $execPattern); File = $m.Path; Line = $m.Line }
    }
}

if ($hits.Count -eq 0) {
    Ok "No exploit-pattern requests in IIS logs since $sinceText."
} else {
    Info "$($hits.Count) exploit-pattern requests in IIS logs since $sinceText, by source IP:"
    $hits | Group-Object IP | Sort-Object Count -Descending | ForEach-Object {
        $sorted = @($_.Group | Where-Object Time | Sort-Object Time)
        $first  = if ($sorted.Count) { $sorted[0].Time } else { '?' }
        $last   = if ($sorted.Count) { $sorted[-1].Time } else { '?' }
        $codes  = ($_.Group | Group-Object Status | ForEach-Object { "$($_.Name)x$($_.Count)" }) -join ' '
        Info ("  {0,-40} {1,5} requests  first {2}  last {3}  status {4}" -f $_.Name, $_.Count, $first, $last, $codes)
    }
    Info 'Note: HTTP status codes do not show whether an attempt worked.'

    $beforeBoot = @($hits | Where-Object { $_.Time -and $_.Time -lt $boot })
    if (-not $netPatched -or $pending) {
        IocFlag "Server is not running the NemesIIS fix (unpatched or restart pending), so all $($hits.Count) requests reached a vulnerable server. Review sections 3 and 4 closely."
    } elseif ($beforeBoot.Count) {
        IocFlag "$($beforeBoot.Count) requests arrived before the last restart ($boot), possibly while unpatched. Review sections 3 and 4 closely."
    } else {
        Ok 'All of these arrived after the last restart. If the patch was installed before that restart, they hit a patched server.'
    }

    $exec = @($hits | Where-Object Exec)
    if ($exec.Count) {
        IocFlag "$($exec.Count) requests carry command, file-access or download code (more than a harmless probe). Examples:"
        $exec | Select-Object -First 5 | ForEach-Object { Info ("    {0} {1} {2}" -f $_.Time, $_.IP, $_.Line.Substring(0, [Math]::Min(300, $_.Line.Length))) }
    } else {
        Ok 'No request carried command, file-access or download code (probes only).'
    }
}

$httpErrDir = "$env:WINDIR\System32\LogFiles\HTTPERR"
$herr = @(Get-ChildItem $httpErrDir -Filter *.log | Where-Object LastWriteTime -ge $Since)
$herrHits = @()
if ($herr.Count) { $herrHits = @(Select-String -Path ($herr | ForEach-Object FullName) -Pattern $pattern) }
if ($herrHits.Count) { Info "$($herrHits.Count) exploit-pattern entries in HTTPERR logs ($httpErrDir) - rejected by HTTP.sys before reaching IIS." }
else { Ok 'No exploit-pattern entries in HTTPERR logs.' }

# ---------------------------------------------------------------- 3. Files
Say ''
Say '== 3. Files =='
$tempDirs = @("$env:WINDIR\Temp")
$known = @(Get-ChildItem $tempDirs -Recurse -File -Force -Include 'o_*.txt','gp.exe')
if ($known.Count) {
    IocFlag 'Known NemesIIS post-exploitation files found:'
    $known | ForEach-Object { Info "    $($_.FullName)  $($_.LastWriteTime)" }
} else { Ok 'No o_*.txt or gp.exe in Windows\Temp.' }

$newExec = @(Get-ChildItem $tempDirs -Recurse -File -Force -Include *.exe,*.dll,*.ps1,*.bat,*.cmd,*.vbs,*.hta |
             Where-Object LastWriteTime -ge $Since)
if ($newExec.Count) {
    IocFlag "$($newExec.Count) new executable/script files in Windows\Temp since ${sinceText} (updates can cause some - review):"
    $newExec | Sort-Object LastWriteTime | Select-Object -First 20 | ForEach-Object { Info "    $($_.LastWriteTime)  $($_.FullName)" }
} else { Ok 'No new executables or scripts in Windows\Temp.' }

$codeExt = '*.aspx','*.ashx','*.asmx','*.asp','*.cshtml','*.config','*.dll','*.exe','*.ps1'
foreach ($s in $sites) {
    $root = [Environment]::ExpandEnvironmentVariables([string]$s.physicalPath)
    if (-not (Test-Path $root)) { continue }
    $changed = @(Get-ChildItem $root -Recurse -File -Force -Include $codeExt | Where-Object LastWriteTime -ge $Since)
    if ($changed.Count) {
        IocFlag "Site '$($s.name)': $($changed.Count) code/config files changed since $sinceText in $root (deployments and app restarts can cause this - review):"
        $changed | Sort-Object LastWriteTime | Select-Object -First 20 | ForEach-Object { Info "    $($_.LastWriteTime)  $($_.FullName)" }
    } else { Ok "Site '$($s.name)': no code/config files changed since $sinceText." }
}

$tmpAsp = @(Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework*\v4.0.30319\Temporary ASP.NET Files" -Recurse -File -Force |
            Where-Object LastWriteTime -ge $Since)
Info "Temporary ASP.NET Files changed since ${sinceText}: $($tmpAsp.Count) (normal after patching and restarting - only meaningful alongside other flags)"

# ---------------------------------------------------------------- 4. Accounts, services, tasks, processes
Say ''
Say '== 4. Accounts, services, tasks, processes =='
Info 'Local Administrators group:'
(net localgroup administrators) | Where-Object { $_ -and $_ -notmatch '^(Alias name|Comment|Members|-{5,}|The command completed)' } |
    ForEach-Object { Info "    $_" }

$acct = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720, 4732, 4728, 4756; StartTime = $Since })
if ($acct.Count) {
    IocFlag "$($acct.Count) account-created / added-to-group events since ${sinceText}:"
    $acct | Select-Object -First 10 | ForEach-Object { Info "    $($_.TimeCreated)  ID $($_.Id)  $(($_.Message -split "`n")[0])" }
} else { Ok 'No new local accounts or group membership changes logged.' }

$svc = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $Since })
if ($svc.Count) {
    IocFlag "$($svc.Count) new services installed since ${sinceText} (updates and agents can add some - review):"
    $svc | Select-Object -First 10 | ForEach-Object {
        $name = ($_.Message -split "`n" | Where-Object { $_ -match 'Service Name|Service File Name' }) -join ' | '
        Info "    $($_.TimeCreated)  $name"
    }
} else { Ok 'No new services installed.' }

$tasks = @(Get-ChildItem "$env:WINDIR\System32\Tasks" -Recurse -File -Force |
           Where-Object { $_.LastWriteTime -ge $Since -and $_.FullName -notlike "*\Tasks\Microsoft\*" })
if ($tasks.Count) {
    IocFlag "$($tasks.Count) non-Microsoft scheduled tasks created or changed since ${sinceText} (agents can do this - review):"
    $tasks | ForEach-Object { Info "    $($_.LastWriteTime)  $($_.FullName)" }
} else { Ok 'No new or changed non-Microsoft scheduled tasks.' }

$auditOn = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $Since } -MaxEvents 1).Count -gt 0
if ($auditOn) {
    $proc = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $Since } -MaxEvents 200000 |
              Where-Object { $_.Message -match 'w3wp\.exe' -and $_.Message -match 'New Process Name:.*\\(cmd|powershell|certutil|whoami|vbc|csc|rundll32|mshta|bitsadmin)\.exe' })
    if ($proc.Count) {
        IocFlag "$($proc.Count) processes started by IIS (w3wp.exe) that look like shells or tools:"
        $proc | Select-Object -First 10 | ForEach-Object {
            $np = ($_.Message -split "`n" | Where-Object { $_ -match 'New Process Name' } | Select-Object -First 1).Trim()
            Info "    $($_.TimeCreated)  $np"
        }
    } else { Ok 'Process-creation auditing is on: no shells or tools started by IIS (w3wp.exe).' }
} else {
    Info 'Process-creation auditing (event 4688) is off, so this script cannot see which programs ran. Check your EDR/antivirus console instead.'
}

if (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue) {
    $det = @(Get-MpThreatDetection | Where-Object InitialDetectionTime -ge $Since)
    if ($det.Count) {
        IocFlag "$($det.Count) Microsoft Defender detections since ${sinceText}:"
        $det | Select-Object -First 10 | ForEach-Object { Info "    $($_.InitialDetectionTime)  $($_.Resources -join ', ')" }
    } else { Ok 'No Microsoft Defender detections.' }
} else { Info 'Microsoft Defender cmdlets not available - check your antivirus/EDR console, and that its licence is active.' }

# ---------------------------------------------------------------- Summary
Say ''
Say '== Summary =='
if ($iocList.Count) {
    $verdict = 'INVESTIGATE'; $exitCode = 2
    Say "  VERDICT: INVESTIGATE - $($iocList.Count) possible compromise indicator(s). Isolate if in doubt, preserve logs, and review each item:"
    $iocList | ForEach-Object { Say "   - $_" }
} elseif ($patchList.Count) {
    $verdict = 'PATCH'; $exitCode = 1
    Say '  VERDICT: PATCH - no compromise indicators found, but the server needs patching or a restart.'
} else {
    $verdict = 'OK'; $exitCode = 0
    Say '  VERDICT: OK - patched, and no indicators found by these checks (not proof the server is clean).'
}
if ($patchList.Count) {
    Say '  Patching:'
    $patchList | ForEach-Object { Say "   - $_" }
}

if (-not $NoReport) {
    if (-not (Test-Path $ReportFolder)) { New-Item -ItemType Directory -Path $ReportFolder | Out-Null }
    $report = Join-Path $ReportFolder "NemesIIS-Triage-$env:COMPUTERNAME.txt"
    $out | Out-File -FilePath $report -Encoding UTF8
    Write-Host ''
    Write-Host "Report saved to $report"
}

if ($PassThru) {
    [pscustomobject]@{
        ComputerName         = $env:COMPUTERNAME
        Verdict              = $verdict
        NeedsPatching        = [bool]$patchList.Count
        ExploitRequests      = $hits.Count
        CompromiseIndicators = $iocList.Count
        OSBuild              = "$build.$ubr"
        SystemWeb            = if ($sw) { "$v" } else { 'not installed' }
        RestartPending       = [bool]$pending
        Version              = $version
    }
}
exit $exitCode
