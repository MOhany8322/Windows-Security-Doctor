# Windows Security Doctor (v2.1.0)

A clean, self-contained PowerShell security posture auditor, heuristic scorer, persistence triage tool, and interactive remediation utility for Windows.

`Windows-Security-Doctor.ps1` runs an **11-step read-only audit** first—making zero system changes—and computes a **0–100 heuristic security score**. When run as **Administrator**, it offers explicit `[Y/N]` confirmation prompts to remediate common misconfigurations and exports a full UTF-8 (with BOM) report to your Desktop (`SecurityDoctor_Report.txt`).

---

## Features

- **11-Step Read-Only Security Audit** with color-coded console tags (`[OK]`, `[WARN]`, `[ALERT]`, `[INFO]`)
- **Heuristic Security Scoring (0–100)** with a 20-segment visual score bar before and after remediation
- **Third-Party AV Awareness**: Avoids penalizing Windows Defender real-time or AM service status when an active third-party antivirus is managing protection
- **Multi-Source Windows Update Detection**: Combines `Get-HotFix` (QFE), Component Based Servicing (`CBS\Packages` `Package_for_RollupFix` / `ServicingStack`), Windows Update registry (`LastSuccessTime`), and `WindowsUpdateClient/Operational` Event `19` alongside OS Build/UBR reporting
- **Edition-Aware BitLocker Check**: Evaluates Drive `C:` encryption without penalizing Windows `Core`/`Home` editions
- **Deep Host Hardening Checks**:
  - AutoRun/AutoPlay policy (`NoDriveTypeAutoRun`) and WinRM exposure (`5985`/`5986`)
  - **LSA Protection (`RunAsPPL`)** status (with/without UEFI lock)
  - **PowerShell Script Block Logging** (`EnableScriptBlockLogging`)
  - **LLMNR / NetBIOS Name Resolution Hardening** (`EnableMulticast` DNS Client policy and `NetBT` interface `NetbiosOptions`)
- **Network & Persistence Triage**:
  - Top 15 unique wildcard listening TCP ports (`0.0.0.0` / `::`) with owning processes (using cached PID lookup)
  - Top 5 processes by active established TCP connections
  - Startup entries (`Run` / `RunOnce` + Startup folders)
  - Scheduled Tasks & Services referencing `AppData`, `Temp`, or `Users\Public`
  - Recent Microsoft Defender detections/events (`1116`, `1117`, `1006`–`1008`, `1015`, `5001`, `5007`) and failed logon events (`4625`)
- **Explicit `[Y/N]` Remediation**: Every automated fix requires confirmation and displays before/after values; non-automatable findings provide clear manual advisories
- **UTF-8 Desktop Report**: Automatically resolves `[Environment]::GetFolderPath('Desktop')`, ensures the folder exists, and saves `SecurityDoctor_Report.txt` with UTF-8 BOM encoding

---

## Requirements

- **OS**: Windows 10, Windows 11, or Windows Server
- **PowerShell**: Windows PowerShell 5.1+ or PowerShell 7+
- **Privileges**:
  - **Standard User**: Full read-only audit, scoring, and report generation (remediation skipped; Security Event `4625` and some CIM/WMI queries may require elevation)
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
| `[7/11]` | LSA Protection (`RunAsPPL`) disabled or not configured | `-5` | Manual advisory (requires reboot) |
| `[7/11]` | PowerShell Script Block Logging disabled or not configured | `-5` | Yes (Registry `DWord = 1`) |
| `[7/11]` | LLMNR enabled (`EnableMulticast` not set to `0`) | `-5` | Yes (Registry `DWord = 0`) |
| `[7/11]` | NetBIOS over TCP/IP explicitly enabled (`NetbiosOptions = 1`) | `-5` | Manual adapter advisory |
| `[8/11]` | Top 15 Wildcard Listening TCP Ports | Informational | — |
| `[9/11]` | Top 5 Processes by Established TCP Connections | Informational | — |
| `[10/11]` | Persistence & Event Triage (`Run`, Tasks/Services, Defender, `4625`) | Triage warning | Manual review |
| `[11/11]` | Findings Summary, Before/After Score Bars & Report Export | Summary | — |

---

## Sample Output

```text
==========================================================================
  🛡️  WINDOWS SECURITY DOCTOR                  [STEP 1: READ-ONLY AUDIT]
  ----------------------------------------------------------------------
  Nothing will be changed during this step
  11-Point Local Security Audit, Scoring & Triage (v2.1.0)
==========================================================================

[5/11] Windows Updates
--------------------------------------------------------------------------
  [INFO]  OS Build / UBR            : 26300.10251 (26H2)
  [OK]    Latest Installed Update   : Package_for_RollupFix 26100.10251.1.1 on 2026-12-13 (2 day(s) ago via CBS Servicing)

[7/11] Hardening - Policy, LSA, Logging & Name Resolution
--------------------------------------------------------------------------
  [OK]    NoDriveTypeAutoRun (HKLM) : 255 (0xFF)
  [OK]    LSA Protection (RunAsPPL) : Enabled without UEFI lock (RunAsPPL=2)
  [WARN]  PS Script Block Logging   : Disabled or not configured
  [WARN]  LLMNR (EnableMulticast)   : Enabled / not disabled by policy
  [INFO]  NetBIOS over TCP/IP       : Default/DHCP on 11/11 interface(s) (set 2 to disable)

[11/11] Security Analysis, Findings & Score
--------------------------------------------------------------------------
  [WARN]  PowerShell Script Block Logging is disabled or not configured. Source: PowerShell Policy.
  [WARN]  LLMNR is enabled (EnableMulticast not set to 0). Source: DNS Client Policy.

  Security Score (Before):     [##################--]  90 / 100

==========================================================================
  🛡️  WINDOWS SECURITY DOCTOR                            [FINAL SUMMARY]
  ----------------------------------------------------------------------
  Audit and remediation pass complete
  Review your before/after security scores below
==========================================================================

  Security Score (Before):     [##################--]  90 / 100
  Security Score (After) :     [####################] 100 / 100

  [OK]    Final Status              : Issue detected and repaired (Fixed=2, Pending=0)
  [INFO]  Report saved (UTF-8) to   : C:\Users\<user>\Desktop\SecurityDoctor_Report.txt
```

---

## Technical Notes & Known Limitations

- **Windows Updates (`Get-HotFix` vs. Cumulative Updates):** `Get-HotFix` (`Win32_QuickFixEngineering`) does not always list every recent cumulative rollup, servicing stack update, or feature update. To reduce false `> 60 days` warnings, check `[5/11]` evaluates `Get-HotFix`, CBS servicing records (`Package_for_RollupFix` / `ServicingStack`), Windows Update `LastSuccessTime`, and `WindowsUpdateClient/Operational` Event `19`, using the most recent valid date found. Always cross-check **Settings → Windows Update** if a warning appears.
- **Standard User vs. Administrator Visibility:** When run without elevation (or in constrained sessions), queries such as Security Event `4625`, `SecurityCenter2`, `Get-NetFirewallProfile`, `Get-SmbServerConfiguration`, and `Get-NetTCPConnection` may return `unavailable`. Unavailable checks are logged as `[INFO]` and do not trigger false score penalties.
- **NetBIOS over TCP/IP (`0` vs. `1` vs. `2`):** Interfaces configured with `NetbiosOptions = 0` (Default/DHCP) are reported as `[INFO]` rather than penalized, avoiding false positives across virtual/VPN adapters; only interfaces explicitly forced to `1` (Enabled) trigger a `-5` deduction.
- **Heuristic Scope:** The `0–100` score is a lightweight baseline triage metric and does not replace enterprise policy baselines (CIS, Microsoft Security Baselines, or Intune/GPO compliance).

---

## Disclaimer

This tool is provided for local security visibility and system hygiene. All audit checks (`[1/11]`–`[11/11]`) are strictly read-only, and automated remediation actions are **only** applied when running as **Administrator** and after **explicit `[Y/N]` user confirmation** for each item. Any configuration, registry, firewall, or service changes applied during remediation are performed at the user's own responsibility—always review each prompt carefully (for example, disabling RDP, WinRM, or LLMNR if your environment depends on them, and backing up BitLocker recovery keys before enabling encryption).

---

## License

Released under the [MIT License](https://opensource.org/licenses/MIT). Use responsibly and always review changes before applying them to production systems.
