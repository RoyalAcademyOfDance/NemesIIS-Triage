# NemesIIS-Triage

A read-only PowerShell check for Windows IIS servers affected by **NemesIIS (CVE-2026-142748)** and **IIS2Bleed (CVE-2026-145705)**, both fixed by Microsoft on 8 December 2026.

It answers two questions about a server in a minute or two:

1. **Is it patched?** It checks the System.Web.dll build, the OS build and whether a restart is pending.
2. **Was it attacked, and is there any sign an attack worked?** It checks the IIS and HTTP.sys logs, dropped files, changed site code, new accounts, services and scheduled tasks, process events and Defender detections.

It changes nothing on the server. The only file it writes is its own report.

## Requirements

- Windows Server 2012 R2 or later, with Windows PowerShell 4.0 or later
- Run **as Administrator** (or SYSTEM). The script refuses to run otherwise. Without admin rights it can't read the Security log, and it would give a false all-clear.

## Usage

On one server, in an elevated PowerShell window:

```powershell
powershell -ExecutionPolicy Bypass -File .\NemesIIS-Triage.ps1
```

Across several servers, collecting a summary table:

```powershell
$r = Invoke-Command -ComputerName WEB01,WEB02,WEB03 -FilePath .\NemesIIS-Triage.ps1
$r | Select-Object ComputerName, Verdict, NeedsPatching, ExploitRequests, CompromiseIndicators | Format-Table
```

From an RMM tool (NinjaOne, Datto, ConnectWise and so on): run it as SYSTEM and use the exit code.

| Parameter | Default | Purpose |
|---|---|---|
| `-Since` | `2026-12-08` | Start of the search window |
| `-ReportFolder` | `C:\Temp` | Where the text report is saved (`NemesIIS-Triage-<server>.txt`) |
| `-NoReport` | off | Console output only |
| `-PassThru` | off (on automatically with Invoke-Command) | Also output a summary object |

## Reading the result

| Verdict | Exit code | Meaning | What to do |
|---|---|---|---|
| OK | 0 | Patched, with no indicators found; or IIS isn't installed | Nothing. Keep it patched |
| PATCH | 1 | Needs a patch or a restart; no sign of compromise | Install the updates and restart, then run again |
| INVESTIGATE | 2 | Possible compromise indicators found | Read each `[!]` line (below) |
| – | 3 | Not run as Administrator | Run again elevated |

**Some `[!]` lines are often harmless:**

- **Changed `.config` files:** some applications (Umbraco, for example) rewrite their config files when they restart.
- **New services, tasks or executables:** Windows updates and management agents add these.
- **Exploit requests that only carry a probe:** mass scanners test almost every public IIS server. If the script says "probes only", nothing tried to run commands.

**These lines need action straight away:**

- "requests carry command, file-access or download code"
- `o_*.txt` or `gp.exe` in `Windows\Temp`
- new `.aspx` files in a site folder
- new local admin accounts
- shells started by `w3wp.exe`
- Defender detections

If you see any of these, isolate the server (keep it powered on), preserve its logs, and treat it as compromised. Rotate the ASP.NET machine key and every credential the server holds, even after patching.

## Limits

- This is a first-pass triage, not a forensic investigation. A clean result means "no indicators found by these checks", not "proven clean".
- If process-creation auditing (event 4688) is off and there's no working EDR, nobody can tell which programs ran. Check your EDR or antivirus console, and that its licence is active.
- HTTP status codes don't show whether an attempt worked.
- Event-log text matching assumes an English OS.
- Fixed OS builds are listed for Server 2019, 2022 and 2025. For other versions, check the December 2026 cumulative update manually.
- **Server 2012 and 2012 R2 have no fix.** Isolate, shield (WAF plus a firewall allow-list) or migrate them.
- ASP.NET Core and .NET 5 and later aren't affected by NemesIIS.
- The indicators come from public reporting as of 10 December 2026. Check for newer guidance.

## References

- [NemesIIS (CVE-2026-142748): Patch Your IIS Servers Now – PatchMon](https://patchmon.net/blog/nemesiis-cve-2026-142748-iis-aspnet-rce-patch)
- [NemesIIS: fixed builds, patch checker, detection – nemesiis.org](https://nemesiis.org/)
- [Critical Microsoft 'NemesIIS' flaw exploited broadly hours after patch – CSO Online](https://www.csoonline.com/article/4258791/critical-microsoft-nemesiis-flaw-exploited-broadly-hours-after-patch.html)

## Licence

MIT. Copyright (c) 2026 Anthony Fontivero.

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
