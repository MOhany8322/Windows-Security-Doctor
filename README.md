# Windows Security Doctor

A clean, self-contained PowerShell security posture auditor, heuristic scorer, persistence triage tool, and interactive remediation utility for Windows.

`Windows-Security-Doctor.ps1` is the **primary tool** in this repository. It runs an **11-step read-only audit** first—making zero system changes—and computes a **0–100 heuristic security score**. When run as **Administrator**, it offers explicit `[Y/N]` confirmation prompts to remediate common misconfigurations and exports a full UTF-8 (with BOM) report to your Desktop (`SecurityDoctor_Report.txt`).

> **Legacy Script:** The original batch implementation is preserved at [`legacy/security check.bat`](legacy/security%20check.bat) for historical reference only. New checks, scoring fixes, and improvements are maintained exclusively in `Windows-Security-Doctor.ps1`.

---

## Features

- **11-Step Read-Only Security Audit** with color-coded console tags (`[OK]`, `[WARN]`, `[ALERT]`, `[INFO]`)
- **Heuristic Security Scoring (0–100)** with a 20-segment visual score bar before and after remediation
- **Third-Party AV Awareness**: Avoids penalizing Windows Defender real-time or AM service status when an active third-party antivirus is managing protection
- **Edition-Aware BitLocker Check**: Evaluates Drive `C:` encryption without penalizing Windows `Core`/`Home` editions
- **Network & Persistence Triage**:
  - Top 15 unique wildcard listening TCP ports (`0.0.0.0` / `::`) with owning processes
  - Top 5 processes by active established TCP connections
  - Startup entries (`Run` / `RunOnce` + Startup folders)
  - Scheduled Tasks & Services referencing `AppData`, `Temp`, or `Users\Public`
  - Recent Microsoft Defender detections/events (`1116`, `1117`, `1006`–`1008`, `1015`, `5001`, `5007`) and failed logon events (`4625`)
- **Explicit `[Y/N]` Remediation**: Every automated fix requires confirmation and displays before/after values; non-automatable findings provide clear manual advisories
- **UTF-8 Desktop Report**: Automatically resolves `[Environment]::GetFolderPath('Desktop')`, ensures the folder exists, and saves `SecurityDoctor_Report.txt`

---

## Requirements

- **OS**: Windows 10, Windows 11, or Windows Server
- **PowerShell**: Windows PowerShell 5.1+ or PowerShell 7+
- **Privileges**:
  - **Standard User**: Full read-only audit, scoring, and report generation (remediation skipped; Security Event `4625` may require elevation)
  - **Administrator**: Full audit + Security Event log inspection + interactive `[Y/N]` remediation

---

## Quick Start

1. Open PowerShell (run as **Administrator** if you want to inspect Security Event `4625` and apply interactive fixes).
2. If script execution is restricted in your session, allow it for the current process only:
   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   ```
3. Run the script:
   ```powershell
   .\Windows-Security-Doctor.ps1
   ```

### Optional Parameters

```powershell
# Run read-only audit without interactive remediation prompts
.\Windows-Security-Doctor.ps1 -AuditOnly

# Run silently without waiting for "Press Enter to exit" (e.g., automation)
.\Windows-Security-Doctor.ps1 -AuditOnly -NoPause

# Export the UTF-8 report to a custom path
.\Windows-Security-Doctor.ps1 -ReportPath "C:\Logs\SecurityReport.txt"
```

---

## Audit Checks & Heuristic Scoring

> **Scoring Note:** The `0–100` score is a **heuristic guide** for quick local posture triage—it is **not** a formal CIS Benchmark, NIST framework assessment, or compliance audit.

Starting from **100**, deductions are applied for detected risks (clamped at `0`):

| Section | Check | Deduction | Interactive Fix Available |
| :--- | :--- | :--- | :--- |
| `[1/11]` | Defender / AV Real-Time Protection OFF (when no active 3rd-party AV) | `-30` | Yes (`Set-MpPreference`) |
| `[1/11]` | Defender Signature Age > 7 days (when active) | `-10` | Manual advisory |
| `[2/11]` | Windows Firewall Profile OFF (`Domain`, `Private`, `Public`) | `-10` per profile | Yes (`Set-NetFirewallProfile`) |
| `[3/11]` | Remote Desktop (`fDenyTSConnections = 0`) | `-15` | Yes (Registry update) |
| `[3/11]` | Legacy SMBv1 Server Protocol Enabled | `-15` | Yes (`Set-SmbServerConfiguration`) |
| `[4/11]` | User Account Control (UAC `EnableLUA = 0`) | `-20` | Manual advisory |
| `[4/11]` | Built-in Guest Account (`*-501`) Enabled | `-5` | Yes (`Disable-LocalUser`) |
| `[4/11]` | Local Administrators (`S-1-5-32-544`) > 2 members | `-5` | Manual review advisory |
| `[5/11]` | Latest Installed Windows Update > 60 days old | `-15` | Launches Windows Update UI (`Y/N`) |
| `[6/11]` | Drive `C:` BitLocker Unencrypted / Suspended (non-Core/Home) | `-10` | Manual advisory |
| `[7/11]` | `NoDriveTypeAutoRun` (HKLM) not set to `255` (`0xFF`) | `-5` | Yes (Registry `DWord = 255`) |
| `[7/11]` | WinRM Service Running or Ports `5985`/`5986` Listening | `-10` | Yes (`Stop-Service` + `Disabled`) |
| `[8/11]` | Top 15 Wildcard Listening TCP Ports | Informational | — |
| `[9/11]` | Top 5 Processes by Established TCP Connections | Informational | — |
| `[10/11]` | Persistence & Event Triage (`Run`, Tasks/Services, Defender, `4625`) | Triage warning | Manual review |
| `[11/11]` | Findings Summary, Before/After Score Bars & Report Export | Summary | — |

### Technical Notes

- **Windows Updates (`Get-HotFix` vs. Cumulative Updates):** Check `[5/11]` uses `Get-HotFix` (`Win32_QuickFixEngineering`) to inspect the most recent installed hotfix date. Because Windows servicing does not always surface every feature update, servicing stack update, or out-of-band cumulative update uniformly via `Get-HotFix`, a `> 60 days` warning should be cross-checked in **Settings → Windows Update** before treating the host as unpatched.

---

## Disclaimer

This tool is provided for local security visibility and system hygiene. All audit checks (`[1/11]`–`[11/11]`) are read-only, and automated remediation actions are **only** applied when running as **Administrator** and after **explicit `[Y/N]` user confirmation** for each item. Any configuration, registry, firewall, or service changes applied during remediation are performed at the user's own responsibility—always review each prompt carefully (for example, disabling RDP or WinRM if you rely on remote management, and backing up BitLocker recovery keys before enabling encryption).

---

## License

Released under the [MIT License](https://opensource.org/licenses/MIT). Use responsibly and always review changes before applying them to production systems.
