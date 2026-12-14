<#
.SYNOPSIS
    Windows Security Doctor - Read-only security audit, heuristic scoring, triage, and interactive remediation.

.DESCRIPTION
    Performs an 11-part read-only security posture audit on Windows 10/11 and Windows Server systems,
    calculates a heuristic security score (0-100), checks persistence & event triage indicators,
    offers interactive [Y/N] remediation when running as Administrator, and exports a structured
    UTF-8 report to the user's Desktop (SecurityDoctor_Report.txt).

.PARAMETER ReportPath
    Optional path for the output report file. Defaults to SecurityDoctor_Report.txt on the current user's Desktop.

.PARAMETER AuditOnly
    Runs the full 11-step audit, scoring, and report generation without prompting for interactive remediation.

.PARAMETER NoPause
    Skips the final "Press Enter to exit" prompt, useful for automated or scheduled runs.

.EXAMPLE
    .\Windows-Security-Doctor.ps1
    Runs the full interactive audit and remediation workflow.

.EXAMPLE
    .\Windows-Security-Doctor.ps1 -AuditOnly -NoPause
    Runs a non-interactive read-only audit and saves the report to the Desktop.

.NOTES
    Project : Windows Security Doctor
    Version : 2.1.0
    License : MIT
    Requires: Windows PowerShell 5.1+ or PowerShell 7+ on Windows
#>

[CmdletBinding()]
param(
    [Parameter()]
    [string]$ReportPath,

    [Parameter()]
    [switch]$AuditOnly,

    [Parameter()]
    [switch]$NoPause
)

#region Console & Report Helpers

$script:ReportLines = [System.Collections.Generic.List[string]]::new()
$script:DividerWidth = 74

function Test-IsAdministrator {
    <#
    .SYNOPSIS
        Returns $true if the current PowerShell process has Administrator privileges.
    #>
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}

function Resolve-ReportFilePath {
    <#
    .SYNOPSIS
        Resolves and ensures the parent directory exists for the output report file.
    #>
    param(
        [string]$CustomPath
    )

    if (-not [string]::IsNullOrWhiteSpace($CustomPath)) {
        $targetPath = $CustomPath
    }
    else {
        $desktopDir = [Environment]::GetFolderPath('Desktop')
        if ([string]::IsNullOrWhiteSpace($desktopDir)) {
            $desktopDir = Join-Path -Path $env:USERPROFILE -ChildPath 'Desktop'
        }
        $targetPath = Join-Path -Path $desktopDir -ChildPath 'SecurityDoctor_Report.txt'
    }

    $parentDir = Split-Path -Path $targetPath -Parent
    if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir)) {
        New-Item -Path $parentDir -ItemType Directory -Force | Out-Null
    }

    return $targetPath
}

function Save-Report {
    <#
    .SYNOPSIS
        Writes all buffered report lines to disk using UTF-8 with BOM encoding.
    #>
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    $utf8WithBom = [System.Text.UTF8Encoding]::new($true)
    [System.IO.File]::WriteAllLines($Path, $script:ReportLines, $utf8WithBom)
}

function Add-ReportLine {
    <#
    .SYNOPSIS
        Appends a single line to the report buffer without printing to the console.
    #>
    param(
        [AllowEmptyString()]
        [string]$Text = ''
    )

    $script:ReportLines.Add($Text)
}

function Write-Banner {
    <#
    .SYNOPSIS
        Displays a framed banner with the shield emoji in the console and logs it to the UTF-8 report.
    #>
    param(
        [Parameter(Mandatory)]
        [string]$Title,

        [string]$Badge = '',

        [string]$Subtitle = '',

        [string]$Details = '',

        [ConsoleColor]$BorderColor = [ConsoleColor]::Cyan,

        [ConsoleColor]$BadgeColor = [ConsoleColor]::Yellow
    )

    # Ensure UTF-8 console output so the shield emoji renders cleanly across hosts
    try {
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
        $global:OutputEncoding = [System.Text.Encoding]::UTF8
    }
    catch {
        # Ignore in restricted hosts where OutputEncoding cannot be changed
    }

    $shieldEmoji = [char]::ConvertFromUtf32(0x1F6E1) + [char]0xFE0F

    $outerRule = '=' * $script:DividerWidth
    $innerWidth = $script:DividerWidth - 4
    $innerRule = '-' * $innerWidth

    # 2-column emoji + 2 trailing spaces = 4-column prefix before the title inside the 70-char inner rule
    $prefixCellWidth = 4
    $titleAreaWidth = $innerWidth - $prefixCellWidth

    $cleanTitle = $Title
    $cleanBadge = $Badge
    if ([string]::IsNullOrWhiteSpace($cleanBadge)) {
        $gap = ''
    }
    else {
        $gapLen = $titleAreaWidth - $cleanTitle.Length - $cleanBadge.Length
        if ($gapLen -lt 2) { $gapLen = 2 }
        $gap = ' ' * $gapLen
    }

    Write-Host ''
    Write-Host $outerRule -ForegroundColor $BorderColor

    Write-Host '  ' -NoNewline
    Write-Host ($shieldEmoji + '  ') -NoNewline
    Write-Host $cleanTitle -NoNewline -ForegroundColor White
    if (-not [string]::IsNullOrWhiteSpace($cleanBadge)) {
        Write-Host $gap -NoNewline
        Write-Host $cleanBadge -ForegroundColor $BadgeColor
    }
    else {
        Write-Host ''
    }

    Write-Host ('  ' + $innerRule) -ForegroundColor DarkGray

    if (-not [string]::IsNullOrWhiteSpace($Subtitle)) {
        Write-Host ('  ' + $Subtitle) -ForegroundColor Gray
    }
    if (-not [string]::IsNullOrWhiteSpace($Details)) {
        Write-Host ('  ' + $Details) -ForegroundColor DarkGray
    }

    Write-Host $outerRule -ForegroundColor $BorderColor
    Write-Host ''

    # Mirror banner into the UTF-8 report buffer
    Add-ReportLine $outerRule
    if (-not [string]::IsNullOrWhiteSpace($cleanBadge)) {
        Add-ReportLine ('  {0}  {1}{2}{3}' -f $shieldEmoji, $cleanTitle, $gap, $cleanBadge)
    }
    else {
        Add-ReportLine ('  {0}  {1}' -f $shieldEmoji, $cleanTitle)
    }
    Add-ReportLine ('  ' + $innerRule)
    if (-not [string]::IsNullOrWhiteSpace($Subtitle)) {
        Add-ReportLine ('  ' + $Subtitle)
    }
    if (-not [string]::IsNullOrWhiteSpace($Details)) {
        Add-ReportLine ('  ' + $Details)
    }
    Add-ReportLine $outerRule
    Add-ReportLine ''
}

function Write-SectionHeader {
    <#
    .SYNOPSIS
        Displays a numbered section header ([X/11]) with a horizontal divider.
    #>
    param(
        [Parameter(Mandatory)]
        [int]$Index,

        [Parameter(Mandatory)]
        [int]$Total,

        [Parameter(Mandatory)]
        [string]$Title
    )

    $header = ('[{0}/{1}] {2}' -f $Index, $Total, $Title)
    $divider = '-' * $script:DividerWidth

    Write-Host ''
    Write-Host $header -ForegroundColor White
    Write-Host $divider -ForegroundColor DarkGray

    Add-ReportLine ''
    Add-ReportLine $header
    Add-ReportLine $divider
}

function Write-SubHeader {
    <#
    .SYNOPSIS
        Displays an indented subsection header for triage and multi-part checks.
    #>
    param(
        [Parameter(Mandatory)]
        [string]$Title
    )

    $line = '  -- ' + $Title
    Write-Host $line -ForegroundColor DarkCyan
    Add-ReportLine $line
}

function Write-StatusLine {
    <#
    .SYNOPSIS
        Writes a color-coded status line ([OK], [WARN], [ALERT], [INFO]) to console and report.
    #>
    param(
        [Parameter(Mandatory)]
        [ValidateSet('OK', 'WARN', 'ALERT', 'INFO')]
        [string]$Level,

        [Parameter(Mandatory)]
        [string]$Message,

        [int]$Indent = 2
    )

    $tagColors = @{
        OK    = [ConsoleColor]::Green
        WARN  = [ConsoleColor]::Yellow
        ALERT = [ConsoleColor]::Red
        INFO  = [ConsoleColor]::Cyan
    }

    $tagText = ('[{0}]' -f $Level).PadRight(7)
    $prefix = ' ' * $Indent

    Write-Host $prefix -NoNewline
    Write-Host $tagText -ForegroundColor $tagColors[$Level] -NoNewline
    Write-Host (' ' + $Message)

    Add-ReportLine ('{0}{1} {2}' -f $prefix, $tagText, $Message)
}

function Write-PlainLine {
    <#
    .SYNOPSIS
        Writes a plain indented line to both console and report.
    #>
    param(
        [AllowEmptyString()]
        [string]$Text = '',

        [ConsoleColor]$Color = [ConsoleColor]::Gray
    )

    if ([string]::IsNullOrEmpty($Text)) {
        Write-Host ''
        Add-ReportLine ''
    }
    else {
        Write-Host $Text -ForegroundColor $Color
        Add-ReportLine $Text
    }
}

function Get-ScoreColor {
    <#
    .SYNOPSIS
        Maps a 0-100 score to Green (>=85), Yellow (60-84), or Red (<60).
    #>
    param(
        [int]$Score
    )

    if ($Score -ge 85) { return [ConsoleColor]::Green }
    if ($Score -ge 60) { return [ConsoleColor]::Yellow }
    return [ConsoleColor]::Red
}

function Write-ScoreBar {
    <#
    .SYNOPSIS
        Renders a 20-segment visual score bar and logs the numeric score to the report.
    #>
    param(
        [Parameter(Mandatory)]
        [string]$Label,

        [Parameter(Mandatory)]
        [int]$Score
    )

    $clamped = [Math]::Max(0, [Math]::Min(100, $Score))
    $filled = [int][Math]::Round(($clamped / 100.0) * 20, [MidpointRounding]::AwayFromZero)
    $empty = 20 - $filled
    $bar = ('[' + ('#' * $filled) + ('-' * $empty) + ']')
    $color = Get-ScoreColor -Score $clamped

    Write-Host ('  {0,-28} ' -f $Label) -NoNewline -ForegroundColor White
    Write-Host $bar -NoNewline -ForegroundColor $color
    Write-Host (' {0,3} / 100' -f $clamped) -ForegroundColor $color

    Add-ReportLine ('  {0,-28} {1} {2,3} / 100' -f $Label, $bar, $clamped)
}

function Read-YesNo {
    <#
    .SYNOPSIS
        Prompts the user for a clear Y/N confirmation and returns $true for Yes, $false for No.
    #>
    param(
        [Parameter(Mandatory)]
        [string]$Prompt,

        [string]$Note = ''
    )

    if (-not [string]::IsNullOrWhiteSpace($Note)) {
        Write-Host ('  [INFO]  {0}' -f $Note) -ForegroundColor Cyan
    }

    while ($true) {
        Write-Host ('  [?]     {0} [Y/N]: ' -f $Prompt) -NoNewline -ForegroundColor Yellow
        $raw = Read-Host
        if ($null -eq $raw) {
            return $false
        }
        $trimmed = $raw.Trim().ToUpperInvariant()
        if ($trimmed -in @('Y', 'YES')) { return $true }
        if ($trimmed -in @('N', 'NO')) { return $false }
        Write-Host '          Please enter Y (Yes) or N (No).' -ForegroundColor DarkYellow
    }
}

function Get-ProcessNameMap {
    <#
    .SYNOPSIS
        Builds a PID-to-ProcessName hashtable once so network checks avoid repeated Get-Process calls.
    #>
    $map = @{}
    try {
        foreach ($proc in Get-Process -ErrorAction SilentlyContinue) {
            $map[$proc.Id] = $proc.ProcessName
        }
    }
    catch {
        # Return partial or empty map if process enumeration is restricted
    }
    return $map
}

#endregion

#region Audit Checks [1/11] - [10/11]

function Test-AntivirusStatus {
    <#
    .SYNOPSIS
        [1/11] Checks SecurityCenter2 AntiVirusProduct entries and Microsoft Defender status.
    #>
    Write-SectionHeader -Index 1 -Total 11 -Title 'Antivirus & Threat Protection'

    $avCount = 0
    $tpAvActive = $false
    $rtp = -1
    $sigAge = -1
    $ams = -1

    try {
        $avs = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName 'AntiVirusProduct' -ErrorAction Stop)
        $avCount = $avs.Count
        if ($avCount -eq 0) {
            Write-StatusLine -Level 'WARN' -Message 'SecurityCenter2 Product   : (none reported)'
        }
        else {
            foreach ($av in $avs) {
                # Bit 0x1000 in SecurityCenter2 productState indicates an active/enabled AV product
                $isEnabled = (($av.productState -band 0x1000) -ne 0)
                $stateText = if ($isEnabled) { 'Enabled' } else { 'Disabled/Passive' }
                $level = if ($isEnabled) { 'OK' } else { 'INFO' }
                Write-StatusLine -Level $level -Message ('Registered Antivirus      : {0} [{1}]' -f $av.displayName, $stateText)

                # Track non-Defender enabled AV so Defender's passive state is not flagged as a risk
                if ($isEnabled -and ($av.displayName -notmatch 'Windows Defender|Microsoft Defender')) {
                    $tpAvActive = $true
                }
            }
        }
    }
    catch {
        Write-StatusLine -Level 'INFO' -Message 'Registered Antivirus      : SecurityCenter2 unavailable'
    }

    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        if ($null -ne $mp) {
            $rtp = [int][bool]$mp.RealTimeProtectionEnabled
            $sigAge = [int]$mp.AntivirusSignatureAge
            $ams = [int][bool]$mp.AMServiceEnabled
        }
    }
    catch {
        # Leave defaults (-1) when Defender status cannot be queried
    }

    $rtpLabel = switch ($rtp) { 1 { 'ON' } 0 { 'OFF' } default { 'Unknown' } }
    $rtpLevel = if ($rtp -eq 1) { 'OK' } elseif ($rtp -eq 0 -and $tpAvActive) { 'INFO' } elseif ($rtp -eq 0) { 'ALERT' } else { 'INFO' }
    Write-StatusLine -Level $rtpLevel -Message ('Defender Real-Time        : {0} (raw={1})' -f $rtpLabel, $rtp)

    $sigText = if ($sigAge -ge 0) { '{0} day(s)' -f $sigAge } else { 'Unknown' }
    $sigLevel = if ($sigAge -ge 0 -and $sigAge -le 7) { 'OK' } elseif ($sigAge -gt 7 -and -not ($tpAvActive -and ($rtp -eq 0 -or $ams -eq 0))) { 'WARN' } else { 'INFO' }
    Write-StatusLine -Level $sigLevel -Message ('Defender Signature Age    : {0}' -f $sigText)

    $amsLabel = switch ($ams) { 1 { 'Enabled' } 0 { 'Disabled' } default { 'Unknown' } }
    $amsLevel = if ($ams -eq 1) { 'OK' } elseif ($ams -eq 0 -and $tpAvActive) { 'INFO' } elseif ($ams -eq 0) { 'WARN' } else { 'INFO' }
    Write-StatusLine -Level $amsLevel -Message ('Defender AM Service       : {0} (raw={1})' -f $amsLabel, $ams)

    if ($tpAvActive) {
        Write-StatusLine -Level 'INFO' -Message ('Third-party AV active     : Yes ({0} registered product(s))' -f $avCount)
    }

    return [pscustomobject]@{
        AvCount          = $avCount
        ThirdPartyActive = $tpAvActive
        RealTimeEnabled  = $rtp
        SignatureAgeDays = $sigAge
        AmServiceEnabled = $ams
    }
}

function Test-FirewallStatus {
    <#
    .SYNOPSIS
        [2/11] Checks Domain, Private, and Public Windows Firewall profiles.
    #>
    Write-SectionHeader -Index 2 -Total 11 -Title 'Windows Firewall Profiles'

    $fwOff = 0
    try {
        $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
        foreach ($prof in $profiles) {
            $enabled = ([string]$prof.Enabled -ne 'False')
            if (-not $enabled) {
                $fwOff++
                Write-StatusLine -Level 'ALERT' -Message ('Profile {0,-10}        : OFF' -f $prof.Name)
            }
            else {
                Write-StatusLine -Level 'OK' -Message ('Profile {0,-10}        : ON' -f $prof.Name)
            }
        }
    }
    catch {
        Write-StatusLine -Level 'INFO' -Message 'Firewall profile query unavailable'
    }

    return [pscustomobject]@{
        DisabledProfileCount = $fwOff
    }
}

function Test-RemoteAccessAndSmb {
    <#
    .SYNOPSIS
        [3/11] Checks Remote Desktop (fDenyTSConnections) and SMBv1 server protocol status.
    #>
    Write-SectionHeader -Index 3 -Total 11 -Title 'Remote Access & Legacy Protocols'

    $rdpDeny = 1
    try {
        $ts = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop
        if ($null -ne $ts.fDenyTSConnections) {
            $rdpDeny = [int]$ts.fDenyTSConnections
        }
    }
    catch {
        $rdpDeny = 1
    }

    if ($rdpDeny -eq 0) {
        Write-StatusLine -Level 'WARN' -Message 'Remote Desktop (RDP)      : ENABLED (fDenyTSConnections=0)'
    }
    else {
        Write-StatusLine -Level 'OK' -Message ('Remote Desktop (RDP)      : Disabled (fDenyTSConnections={0})' -f $rdpDeny)
    }

    $smb1 = -1
    try {
        $smbCfg = Get-SmbServerConfiguration -ErrorAction Stop
        $smb1 = [int][bool]$smbCfg.EnableSMB1Protocol
    }
    catch {
        $smb1 = -1
    }

    switch ($smb1) {
        1 { Write-StatusLine -Level 'ALERT' -Message 'SMBv1 Server Protocol     : ENABLED (legacy/insecure)' }
        0 { Write-StatusLine -Level 'OK' -Message 'SMBv1 Server Protocol     : Disabled' }
        default { Write-StatusLine -Level 'INFO' -Message 'SMBv1 Server Protocol     : Unknown / unavailable' }
    }

    return [pscustomobject]@{
        RdpDeny = $rdpDeny
        Smb1    = $smb1
    }
}

function Test-UacAndAccounts {
    <#
    .SYNOPSIS
        [4/11] Checks UAC (EnableLUA), built-in Guest account (*-501), and Administrators group (S-1-5-32-544).
    #>
    Write-SectionHeader -Index 4 -Total 11 -Title 'UAC & Local Accounts'

    $uac = 1
    try {
        $sysPol = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop
        if ($null -ne $sysPol.EnableLUA) {
            $uac = [int]$sysPol.EnableLUA
        }
    }
    catch {
        $uac = 1
    }

    if ($uac -eq 0) {
        Write-StatusLine -Level 'ALERT' -Message 'User Account Control (UAC): OFF (EnableLUA=0)'
    }
    else {
        Write-StatusLine -Level 'OK' -Message ('User Account Control (UAC): ON (EnableLUA={0})' -f $uac)
    }

    $guestEnabled = 0
    $guestQueried = $false
    try {
        $guestUser = Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1
        $guestQueried = $true
        if ($null -ne $guestUser) {
            $guestEnabled = [int][bool]$guestUser.Enabled
        }
    }
    catch {
        $guestEnabled = 0
        $guestQueried = $false
    }

    if (-not $guestQueried) {
        Write-StatusLine -Level 'INFO' -Message 'Guest Account (*-501)     : Query unavailable'
    }
    elseif ($guestEnabled -eq 1) {
        Write-StatusLine -Level 'WARN' -Message 'Guest Account (*-501)     : ENABLED'
    }
    else {
        Write-StatusLine -Level 'OK' -Message 'Guest Account (*-501)     : Disabled'
    }

    $adminCount = 0
    $adminMembers = @()
    try {
        $adminMembers = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)
        $adminCount = $adminMembers.Count
        if ($adminCount -eq 0) {
            Write-StatusLine -Level 'INFO' -Message 'Local Administrators      : (none)'
        }
        else {
            $countLevel = if ($adminCount -gt 2) { 'WARN' } else { 'OK' }
            Write-StatusLine -Level $countLevel -Message ('Local Administrators ({0})  : {1}' -f $adminCount, (($adminMembers | ForEach-Object { $_.Name }) -join ', '))
        }
    }
    catch {
        # Fallback to ADSI if Get-LocalGroupMember encounters an unresolvable SID in PowerShell 5.1
        try {
            $group = [ADSI]('WinNT://{0}/Administrators,group' -f $env:COMPUTERNAME)
            $names = @($group.Invoke('Members') | ForEach-Object {
                $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null)
            })
            $adminCount = $names.Count
            $countLevel = if ($adminCount -gt 2) { 'WARN' } else { 'OK' }
            Write-StatusLine -Level $countLevel -Message ('Local Administrators ({0})  : {1}' -f $adminCount, ($names -join ', '))
        }
        catch {
            Write-StatusLine -Level 'INFO' -Message 'Local Administrators      : Unable to enumerate'
        }
    }

    return [pscustomobject]@{
        UacEnabled   = $uac
        GuestEnabled = $guestEnabled
        AdminCount   = $adminCount
    }
}

function Test-WindowsUpdates {
    <#
    .SYNOPSIS
        [5/11] Checks the most recent installed Windows Update across Get-HotFix, CBS servicing records, Windows Update registry, and Event Log.
    #>
    Write-SectionHeader -Index 5 -Total 11 -Title 'Windows Updates'

    # Report OS build & UBR for patch-level context
    try {
        $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        if (-not [string]::IsNullOrWhiteSpace($cv.CurrentBuild)) {
            $ubrText = if ($null -ne $cv.UBR) { '.' + $cv.UBR } else { '' }
            $dispText = if (-not [string]::IsNullOrWhiteSpace($cv.DisplayVersion)) { ' ({0})' -f $cv.DisplayVersion } else { '' }
            Write-StatusLine -Level 'INFO' -Message ('OS Build / UBR            : {0}{1}{2}' -f $cv.CurrentBuild, $ubrText, $dispText)
        }
    }
    catch {
        # Ignore if CurrentVersion registry read is restricted
    }

    $candidates = [System.Collections.Generic.List[pscustomobject]]::new()
    $now = Get-Date
    $minValidDate = [datetime]'2000-01-01'

    # 1. Classic QFE records via Get-HotFix
    try {
        $latestQfe = Get-HotFix -ErrorAction Stop |
            Where-Object { $_.InstalledOn -and $_.InstalledOn -gt $minValidDate -and $_.InstalledOn -le $now.AddDays(1) } |
            Sort-Object -Property InstalledOn -Descending |
            Select-Object -First 1

        if ($null -ne $latestQfe) {
            $candidates.Add([pscustomobject]@{
                Date   = [datetime]$latestQfe.InstalledOn
                Label  = $latestQfe.HotFixID
                Source = 'Get-HotFix'
            })
        }
    }
    catch {
        # Fallback sources below handle environments where WMI/QFE is incomplete or unavailable
    }

    # 2. Component Based Servicing (CBS) installed RollupFix / ServicingStack packages
    try {
        $cbsPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
        if (Test-Path -LiteralPath $cbsPath) {
            $cbsPackages = Get-ChildItem -LiteralPath $cbsPath -ErrorAction Stop |
                Where-Object { $_.PSChildName -match '^Package_for_(RollupFix|ServicingStack)' }

            foreach ($pkg in $cbsPackages) {
                $props = Get-ItemProperty -LiteralPath $pkg.PSPath -ErrorAction SilentlyContinue
                if ($null -eq $props) { continue }
                # CurrentState 112 (0x70) = Installed
                if ([int]$props.CurrentState -ne 112) { continue }
                if ($null -ne $props.InstallTimeHigh -and $null -ne $props.InstallTimeLow) {
                    try {
                        $hi = [int64][uint32]$props.InstallTimeHigh
                        $lo = [int64][uint32]$props.InstallTimeLow
                        $ft = ($hi -shl 32) -bor $lo
                        if ($ft -gt 0) {
                            $dt = [datetime]::FromFileTime($ft)
                            if ($dt -gt $minValidDate -and $dt -le $now.AddDays(1)) {
                                $shortPkg = ($pkg.PSChildName -replace '~31bf3856ad364e35~[^~]+~~', ' ')
                                $candidates.Add([pscustomobject]@{
                                    Date   = $dt
                                    Label  = $shortPkg
                                    Source = 'CBS Servicing'
                                })
                            }
                        }
                    }
                    catch {
                        # Ignore malformed FILETIME entries
                    }
                }
            }
        }
    }
    catch {
        # Ignore if CBS registry hive is restricted
    }

    # 3. Windows Update Auto Update LastSuccessTime registry value
    try {
        $wuRegPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install'
        if (Test-Path -LiteralPath $wuRegPath) {
            $wuReg = Get-ItemProperty -LiteralPath $wuRegPath -ErrorAction Stop
            $parsedDt = [datetime]::MinValue
            if (-not [string]::IsNullOrWhiteSpace($wuReg.LastSuccessTime) -and [datetime]::TryParse($wuReg.LastSuccessTime, [ref]$parsedDt)) {
                if ($parsedDt -gt $minValidDate -and $parsedDt -le $now.AddDays(1)) {
                    $candidates.Add([pscustomobject]@{
                        Date   = $parsedDt
                        Label  = 'Windows Update Install'
                        Source = 'WU Registry'
                    })
                }
            }
        }
    }
    catch {
        # Ignore if WU registry key is unavailable
    }

    # 4. WindowsUpdateClient Operational Event Log (Event ID 19 = Installation Successful, excluding Defender definitions)
    try {
        $wuEvents = @(
            Get-WinEvent -FilterHashtable @{
                LogName = 'Microsoft-Windows-WindowsUpdateClient/Operational'
                Id      = 19
            } -MaxEvents 20 -ErrorAction Stop
        )
        foreach ($ev in $wuEvents) {
            if ($ev.Message -and $ev.Message -notmatch 'Security Intelligence Update|Definition Update|Windows Defender') {
                if ($ev.TimeCreated -gt $minValidDate -and $ev.TimeCreated -le $now.AddDays(1)) {
                    $candidates.Add([pscustomobject]@{
                        Date   = [datetime]$ev.TimeCreated
                        Label  = 'WU Client Event 19'
                        Source = 'Event Log'
                    })
                    break
                }
            }
        }
    }
    catch {
        # Ignore if WindowsUpdateClient log is unavailable or restricted
    }

    $updDays = -1
    if ($candidates.Count -gt 0) {
        $best = $candidates | Sort-Object -Property Date -Descending | Select-Object -First 1
        $updDays = [Math]::Max(0, [int]($now - $best.Date).TotalDays)
        $level = if ($updDays -gt 60) { 'WARN' } else { 'OK' }
        Write-StatusLine -Level $level -Message ('Latest Installed Update   : {0} on {1:yyyy-MM-dd} ({2} day(s) ago via {3})' -f $best.Label, $best.Date, $updDays, $best.Source)
    }
    else {
        Write-StatusLine -Level 'INFO' -Message 'Latest Installed Update   : Query unavailable across QFE/CBS/WU sources (days=-1)'
    }

    return [pscustomobject]@{
        DaysSinceLastUpdate = $updDays
    }
}

function Test-BitLockerStatus {
    <#
    .SYNOPSIS
        [6/11] Checks BitLocker / Drive Encryption status for Drive C:, accounting for Core/Home editions.
    #>
    Write-SectionHeader -Index 6 -Total 11 -Title 'Hardening - BitLocker / Drive Encryption (C:)'

    $edition = 'Unknown'
    try {
        $nt = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        if (-not [string]::IsNullOrWhiteSpace($nt.EditionID)) {
            $edition = $nt.EditionID -replace '\s', '_'
        }
    }
    catch {
        $edition = 'Unknown'
    }

    # Windows Core/Home editions do not include full BitLocker management; avoid penalizing them
    $supported = ($edition -notmatch '^(Core|Home)')
    $state = -1

    try {
        $bv = Get-BitLockerVolume -MountPoint 'C:' -ErrorAction Stop
        if ($bv.ProtectionStatus -eq 'On') {
            $state = 1
        }
        elseif ($bv.ProtectionStatus -eq 'Suspended') {
            $state = 2
        }
        elseif ($bv.VolumeStatus -eq 'FullyDecrypted' -or $bv.ProtectionStatus -eq 'Off') {
            $state = 0
        }
    }
    catch {
        # Fallback to Shell.Application extended property (1/3/6 = protected, 5 = suspended, 2 = unencrypted)
        try {
            $shell = New-Object -ComObject Shell.Application
            $sp = $shell.NameSpace('C:\').Self.ExtendedProperty('System.Volume.BitLockerProtection')
            if ($sp -in 1, 3, 6) { $state = 1 }
            elseif ($sp -eq 5) { $state = 2 }
            elseif ($sp -eq 2) { $state = 0 }
            else { $state = -1 }
        }
        catch {
            $state = -1
        }
    }

    switch ($state) {
        1 {
            Write-StatusLine -Level 'OK' -Message ('Drive C: Encryption       : Protected / Encrypted (Edition: {0})' -f $edition)
        }
        2 {
            $lvl = if ($supported) { 'WARN' } else { 'INFO' }
            Write-StatusLine -Level $lvl -Message ('Drive C: Encryption       : Protection Suspended (Edition: {0})' -f $edition)
        }
        0 {
            if ($supported) {
                Write-StatusLine -Level 'WARN' -Message ('Drive C: Encryption       : UNENCRYPTED (Edition: {0})' -f $edition)
            }
            else {
                Write-StatusLine -Level 'INFO' -Message ('Drive C: Encryption       : Unencrypted (BitLocker not supported on {0} edition)' -f $edition)
            }
        }
        default {
            Write-StatusLine -Level 'INFO' -Message ('Drive C: Encryption       : Unknown / Unavailable (Edition: {0})' -f $edition)
        }
    }

    return [pscustomobject]@{
        State     = $state
        Supported = $supported
        Edition   = $edition
    }
}

function Test-AutoRunAndWinRM {
    <#
    .SYNOPSIS
        [7/11] Checks AutoRun, WinRM, LSA Protection (RunAsPPL), PowerShell Script Block Logging, and LLMNR/NetBIOS hardening.
    #>
    Write-SectionHeader -Index 7 -Total 11 -Title 'Hardening - Policy, LSA, Logging & Name Resolution'

    $hklmVal = -1
    $hkcuVal = $null

    try {
        $pHklm = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -ErrorAction Stop
        if ($null -ne $pHklm.NoDriveTypeAutoRun) {
            $hklmVal = [int]$pHklm.NoDriveTypeAutoRun
        }
    }
    catch {
        $hklmVal = -1
    }

    try {
        $pHkcu = Get-ItemProperty -Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -ErrorAction Stop
        if ($null -ne $pHkcu.NoDriveTypeAutoRun) {
            $hkcuVal = [int]$pHkcu.NoDriveTypeAutoRun
        }
    }
    catch {
        $hkcuVal = $null
    }

    $hklmText = if ($hklmVal -ge 0) { '{0} (0x{0:X2})' -f $hklmVal } else { 'not set' }
    $hkcuText = if ($null -ne $hkcuVal) { '{0} (0x{0:X2})' -f $hkcuVal } else { 'not set' }

    $arLevel = if ($hklmVal -eq 255) { 'OK' } else { 'WARN' }
    Write-StatusLine -Level $arLevel -Message ('NoDriveTypeAutoRun (HKLM) : {0}' -f $hklmText)
    Write-StatusLine -Level 'INFO' -Message ('NoDriveTypeAutoRun (HKCU) : {0}' -f $hkcuText)

    $winrmActive = 0
    $svc = Get-Service -Name 'WinRM' -ErrorAction SilentlyContinue
    if ($null -ne $svc) {
        if ($svc.Status -eq 'Running') { $winrmActive = 1 }
        $svcLevel = if ($svc.Status -eq 'Running') { 'WARN' } else { 'OK' }
        Write-StatusLine -Level $svcLevel -Message ('WinRM Service             : Status={0}, StartType={1}' -f $svc.Status, $svc.StartType)
    }
    else {
        Write-StatusLine -Level 'INFO' -Message 'WinRM Service             : Unavailable or not installed'
    }

    $winrmPorts = @()
    try {
        $winrmPorts = @(
            Get-NetTCPConnection -State Listen -LocalPort 5985, 5986 -ErrorAction Stop |
                Select-Object -ExpandProperty LocalPort -Unique
        )
        if ($winrmPorts.Count -gt 0) {
            $winrmActive = 1
            Write-StatusLine -Level 'WARN' -Message ('WinRM Listening Ports     : {0}' -f ($winrmPorts -join ', '))
        }
        else {
            Write-StatusLine -Level 'OK' -Message 'WinRM Listening Ports     : None (5985/5986 closed)'
        }
    }
    catch {
        if ($_.CategoryInfo.Category -eq 'ObjectNotFound') {
            Write-StatusLine -Level 'OK' -Message 'WinRM Listening Ports     : None (5985/5986 closed)'
        }
        else {
            Write-StatusLine -Level 'INFO' -Message 'WinRM Listening Ports     : Query unavailable'
        }
    }

    # LSA Protection (RunAsPPL): 1 = Enabled (UEFI lock), 2 = Enabled (no UEFI lock), 0 = Disabled, -1 = Unavailable
    $lsaPpl = -1
    try {
        $lsaProps = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction Stop
        if ($null -ne $lsaProps.RunAsPPL) {
            $lsaPpl = [int]$lsaProps.RunAsPPL
        }
        elseif ($null -ne $lsaProps.RunAsPPLBoot) {
            $lsaPpl = [int]$lsaProps.RunAsPPLBoot
        }
        else {
            $lsaPpl = 0
        }
    }
    catch {
        $lsaPpl = -1
    }

    if ($lsaPpl -in @(1, 2)) {
        $modeText = if ($lsaPpl -eq 1) { 'Enabled with UEFI lock' } else { 'Enabled without UEFI lock' }
        Write-StatusLine -Level 'OK' -Message ('LSA Protection (RunAsPPL) : {0} (RunAsPPL={1})' -f $modeText, $lsaPpl)
    }
    elseif ($lsaPpl -eq 0) {
        Write-StatusLine -Level 'WARN' -Message 'LSA Protection (RunAsPPL) : Disabled or not configured'
    }
    else {
        Write-StatusLine -Level 'INFO' -Message 'LSA Protection (RunAsPPL) : Query unavailable'
    }

    # PowerShell Script Block Logging: 1 = Enabled, 0 = Disabled/not configured, -1 = Query unavailable
    $sblEnabled = -1
    try {
        $sblPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
        if (Test-Path -LiteralPath $sblPath -ErrorAction Stop) {
            $sblProps = Get-ItemProperty -LiteralPath $sblPath -ErrorAction Stop
            if ($null -ne $sblProps.EnableScriptBlockLogging) {
                $sblEnabled = [int]$sblProps.EnableScriptBlockLogging
            }
            else {
                $sblEnabled = 0
            }
        }
        else {
            # Verify parent policy hive is readable before treating absence as disabled
            Get-Item -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows' -ErrorAction Stop | Out-Null
            $sblEnabled = 0
        }
    }
    catch {
        $sblEnabled = -1
    }

    if ($sblEnabled -eq 1) {
        Write-StatusLine -Level 'OK' -Message 'PS Script Block Logging   : Enabled (EnableScriptBlockLogging=1)'
    }
    elseif ($sblEnabled -eq 0) {
        Write-StatusLine -Level 'WARN' -Message 'PS Script Block Logging   : Disabled or not configured'
    }
    else {
        Write-StatusLine -Level 'INFO' -Message 'PS Script Block Logging   : Query unavailable'
    }

    # LLMNR hardening: EnableMulticast=0 disables LLMNR; missing or 1 means LLMNR is enabled
    $llmnrMulticast = -1
    try {
        $dnsPolPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
        if (Test-Path -LiteralPath $dnsPolPath -ErrorAction Stop) {
            $dnsProps = Get-ItemProperty -LiteralPath $dnsPolPath -ErrorAction Stop
            if ($null -ne $dnsProps.EnableMulticast) {
                $llmnrMulticast = [int]$dnsProps.EnableMulticast
            }
            else {
                $llmnrMulticast = 1
            }
        }
        else {
            Get-Item -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT' -ErrorAction Stop | Out-Null
            $llmnrMulticast = 1
        }
    }
    catch {
        $llmnrMulticast = -1
    }

    if ($llmnrMulticast -eq 0) {
        Write-StatusLine -Level 'OK' -Message 'LLMNR (EnableMulticast)   : Disabled (hardened, EnableMulticast=0)'
    }
    elseif ($llmnrMulticast -ge 1) {
        Write-StatusLine -Level 'WARN' -Message 'LLMNR (EnableMulticast)   : Enabled / not disabled by policy'
    }
    else {
        Write-StatusLine -Level 'INFO' -Message 'LLMNR (EnableMulticast)   : Query unavailable'
    }

    # NetBIOS over TCP/IP (NBT-NS) interface inspection: 2 = Disabled, 0 = DHCP/Default, 1 = Explicitly Enabled
    $netbiosExplicitEnabled = 0
    $netbiosDhcpDefault = 0
    $netbiosTotal = 0
    try {
        $netbtPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'
        if (Test-Path -LiteralPath $netbtPath -ErrorAction Stop) {
            $ifaces = @(Get-ChildItem -LiteralPath $netbtPath -ErrorAction Stop)
            foreach ($iface in $ifaces) {
                $ip = Get-ItemProperty -LiteralPath $iface.PSPath -ErrorAction SilentlyContinue
                if ($null -ne $ip -and $null -ne $ip.NetbiosOptions) {
                    $netbiosTotal++
                    $opt = [int]$ip.NetbiosOptions
                    if ($opt -eq 1) { $netbiosExplicitEnabled++ }
                    elseif ($opt -eq 0) { $netbiosDhcpDefault++ }
                }
            }
        }
    }
    catch {
        $netbiosTotal = 0
    }

    if ($netbiosTotal -eq 0) {
        Write-StatusLine -Level 'INFO' -Message 'NetBIOS over TCP/IP       : Query unavailable'
    }
    elseif ($netbiosExplicitEnabled -gt 0) {
        Write-StatusLine -Level 'WARN' -Message ('NetBIOS over TCP/IP       : Explicitly enabled on {0}/{1} interface(s) (NetbiosOptions=1)' -f $netbiosExplicitEnabled, $netbiosTotal)
    }
    elseif ($netbiosDhcpDefault -gt 0) {
        Write-StatusLine -Level 'INFO' -Message ('NetBIOS over TCP/IP       : Default/DHCP on {0}/{1} interface(s) (set 2 to disable)' -f $netbiosDhcpDefault, $netbiosTotal)
    }
    else {
        Write-StatusLine -Level 'OK' -Message ('NetBIOS over TCP/IP       : Disabled on all {0} interface(s) (NetbiosOptions=2)' -f $netbiosTotal)
    }

    return [pscustomobject]@{
        AutoRunHklm            = $hklmVal
        WinRmActive            = $winrmActive
        LsaRunAsPpl            = $lsaPpl
        ScriptBlockLogging     = $sblEnabled
        LlmnrEnableMulticast   = $llmnrMulticast
        NetbiosExplicitEnabled = $netbiosExplicitEnabled
    }
}

function Get-ListeningPortsSummary {
    <#
    .SYNOPSIS
        [8/11] Lists up to 15 unique TCP ports listening on 0.0.0.0 or :: with owning process names.
    #>
    param(
        [hashtable]$ProcessMap
    )

    Write-SectionHeader -Index 8 -Total 11 -Title 'Network Exposure - Listening Ports (Top 15)'

    try {
        $conns = @(
            Get-NetTCPConnection -State Listen -ErrorAction Stop |
                Where-Object { $_.LocalAddress -eq '0.0.0.0' -or $_.LocalAddress -eq '::' } |
                Sort-Object -Property LocalPort -Unique |
                Select-Object -First 15
        )

        if ($conns.Count -eq 0) {
            Write-StatusLine -Level 'OK' -Message 'No TCP ports listening on wildcard addresses (0.0.0.0 / ::).'
            return
        }

        Write-PlainLine ('  {0,-10} {1}' -f 'Port', 'Process') -Color DarkGray
        Write-PlainLine ('  {0,-10} {1}' -f '--------', '------------------------') -Color DarkGray

        foreach ($c in $conns) {
            $procName = $ProcessMap[[int]$c.OwningProcess]
            if ([string]::IsNullOrWhiteSpace($procName)) {
                $procName = 'PID ' + $c.OwningProcess
            }
            Write-PlainLine ('  {0,-10} {1}' -f $c.LocalPort, $procName) -Color Gray
        }
    }
    catch {
        if ($_.CategoryInfo.Category -eq 'ObjectNotFound') {
            Write-StatusLine -Level 'OK' -Message 'No TCP ports listening on wildcard addresses (0.0.0.0 / ::).'
        }
        else {
            Write-StatusLine -Level 'INFO' -Message 'Unable to query listening TCP ports.'
        }
    }
}

function Get-EstablishedConnectionsSummary {
    <#
    .SYNOPSIS
        [9/11] Lists the top 5 processes by active Established TCP connection count.
    #>
    param(
        [hashtable]$ProcessMap
    )

    Write-SectionHeader -Index 9 -Total 11 -Title 'Active Network Connections (Top 5 Processes)'

    try {
        $groups = @(
            Get-NetTCPConnection -State Established -ErrorAction Stop |
                Group-Object -Property OwningProcess |
                Sort-Object -Property Count -Descending |
                Select-Object -First 5
        )

        if ($groups.Count -eq 0) {
            Write-StatusLine -Level 'INFO' -Message 'No active established TCP connections.'
            return
        }

        Write-PlainLine ('  {0,-28} {1}' -f 'Process', 'Established Connections') -Color DarkGray
        Write-PlainLine ('  {0,-28} {1}' -f '--------------------------', '-----------------------') -Color DarkGray

        foreach ($g in $groups) {
            $pidInt = [int]$g.Name
            $procName = $ProcessMap[$pidInt]
            if ([string]::IsNullOrWhiteSpace($procName)) {
                $procName = 'PID ' + $g.Name
            }
            Write-PlainLine ('  {0,-28} {1}' -f $procName, $g.Count) -Color Gray
        }
    }
    catch {
        if ($_.CategoryInfo.Category -eq 'ObjectNotFound') {
            Write-StatusLine -Level 'INFO' -Message 'No active established TCP connections.'
        }
        else {
            Write-StatusLine -Level 'INFO' -Message 'Unable to query established TCP connections.'
        }
    }
}

function Get-StartupPersistenceItems {
    <#
    .SYNOPSIS
        Lists Registry Run/RunOnce entries and Startup folder shortcuts (read-only).
    #>
    Write-SubHeader -Title 'Startup items (Registry Run/RunOnce + Startup folders)'
    $startupFound = $false
    $runKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    $skipProps = @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')

    foreach ($key in $runKeys) {
        if (Test-Path -LiteralPath $key) {
            $item = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
            if ($null -ne $item) {
                $shortKey = $key -replace '^HKLM:\\', 'HKLM\' -replace '^HKCU:\\', 'HKCU\'
                foreach ($prop in $item.PSObject.Properties) {
                    if ($skipProps -notcontains $prop.Name) {
                        $startupFound = $true
                        Write-StatusLine -Level 'INFO' -Message ('[{0}] {1} = {2}' -f $shortKey, $prop.Name, $prop.Value) -Indent 4
                    }
                }
            }
        }
    }

    $startupFolders = @(
        [Environment]::GetFolderPath('Startup'),
        [Environment]::GetFolderPath('CommonStartup')
    )
    foreach ($folder in $startupFolders) {
        if (-not [string]::IsNullOrWhiteSpace($folder) -and (Test-Path -LiteralPath $folder)) {
            $files = Get-ChildItem -LiteralPath $folder -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -ne 'desktop.ini' }
            foreach ($f in $files) {
                $startupFound = $true
                Write-StatusLine -Level 'INFO' -Message ('[StartupFolder] {0} -> {1}' -f $f.Name, $f.FullName) -Indent 4
            }
        }
    }

    if (-not $startupFound) {
        Write-StatusLine -Level 'OK' -Message '(none found)' -Indent 4
    }
}

function Get-SuspiciousTasksAndServices {
    <#
    .SYNOPSIS
        Flags Scheduled Tasks or Services executing from AppData, Temp, or Users\Public.
    #>
    Write-SubHeader -Title 'Suspicious Scheduled Tasks or Services (AppData / Temp / Users\Public)'
    $suspPattern = '(?i)(\\AppData\\|\\Temp\\|\\Users\\Public\\)'
    $suspCount = 0

    try {
        $tasks = @(Get-ScheduledTask -ErrorAction Stop)
        foreach ($task in $tasks) {
            foreach ($act in $task.Actions) {
                $cmd = ('{0} {1}' -f $act.Execute, $act.Arguments).Trim()
                if ($cmd -match $suspPattern) {
                    $suspCount++
                    Write-StatusLine -Level 'WARN' -Message ('Suspicious Task: {0}{1} ({2}) -> {3}' -f $task.TaskPath, $task.TaskName, $task.State, $cmd) -Indent 4
                }
            }
        }
    }
    catch {
        Write-StatusLine -Level 'INFO' -Message 'Scheduled Tasks query unavailable' -Indent 4
    }

    $svcQueried = $false
    try {
        $svcs = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)
        $svcQueried = $true
        foreach ($s in $svcs) {
            if ($s.PathName -and $s.PathName -match $suspPattern) {
                $suspCount++
                Write-StatusLine -Level 'WARN' -Message ('Suspicious Service: {0} ({1}/{2}) -> {3}' -f $s.Name, $s.State, $s.StartMode, $s.PathName) -Indent 4
            }
        }
    }
    catch {
        $svcQueried = $false
    }

    if (-not $svcQueried) {
        try {
            $regSvcs = @(Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\*' -ErrorAction SilentlyContinue)
            if ($regSvcs.Count -gt 0) {
                foreach ($rs in $regSvcs) {
                    if ($rs.ImagePath -and $rs.ImagePath -match $suspPattern) {
                        $suspCount++
                        Write-StatusLine -Level 'WARN' -Message ('Suspicious Service (Reg): {0} -> {1}' -f $rs.PSChildName, $rs.ImagePath) -Indent 4
                    }
                }
            }
            else {
                Write-StatusLine -Level 'INFO' -Message 'Services query unavailable' -Indent 4
            }
        }
        catch {
            Write-StatusLine -Level 'INFO' -Message 'Services query unavailable' -Indent 4
        }
    }

    if ($suspCount -eq 0) {
        Write-StatusLine -Level 'OK' -Message 'No tasks or services found running from AppData, Temp, or Users\Public.' -Indent 4
    }

    return $suspCount
}

function Get-RecentSecurityEvents {
    <#
    .SYNOPSIS
        Inspects recent Defender threat detections/operational events and Security Event 4625 failed logons.
    #>
    Write-SubHeader -Title 'Recent Defender detections/warnings and failed logons (Event 4625)'
    $defFound = $false

    try {
        $threats = @(
            Get-MpThreatDetection -ErrorAction Stop |
                Sort-Object -Property InitialDetectionTime -Descending |
                Select-Object -First 5
        )
        if ($threats.Count -gt 0) {
            $defFound = $true
            foreach ($t in $threats) {
                $res = if ($t.Resources) { $t.Resources -join '; ' } else { '(none)' }
                Write-StatusLine -Level 'ALERT' -Message ('Defender Detection: {0:yyyy-MM-dd HH:mm} ThreatID={1} Resources={2}' -f $t.InitialDetectionTime, $t.ThreatID, $res) -Indent 4
            }
        }
    }
    catch {
        # Ignore if Defender threat history is unavailable
    }

    try {
        $defEvents = @(
            Get-WinEvent -FilterHashtable @{
                LogName = 'Microsoft-Windows-Windows Defender/Operational'
                Id      = 1116, 1117, 1006, 1007, 1008, 1015, 5001, 5007
            } -MaxEvents 5 -ErrorAction Stop
        )
        if ($defEvents.Count -gt 0) {
            $defFound = $true
            foreach ($ev in $defEvents) {
                $firstLine = ($ev.Message -split '\r?\n')[0]
                $lvl = if ($ev.Id -eq 5007) { 'INFO' } else { 'WARN' }
                Write-StatusLine -Level $lvl -Message ('Defender Event {0}: {1:yyyy-MM-dd HH:mm} - {2}' -f $ev.Id, $ev.TimeCreated, $firstLine) -Indent 4
            }
        }
    }
    catch {
        # Ignore if Defender Operational log is unavailable
    }

    if (-not $defFound) {
        Write-StatusLine -Level 'OK' -Message 'Defender detections/warnings: none recent (or log unavailable).' -Indent 4
    }

    try {
        $failedLogons = @(
            Get-WinEvent -FilterHashtable @{
                LogName = 'Security'
                Id      = 4625
            } -MaxEvents 5 -ErrorAction Stop
        )
        if ($failedLogons.Count -gt 0) {
            foreach ($fl in $failedLogons) {
                $user = if ($fl.Properties.Count -gt 5) { $fl.Properties[5].Value } else { '?' }
                $lt = if ($fl.Properties.Count -gt 10) { $fl.Properties[10].Value } else { '?' }
                $ip = if ($fl.Properties.Count -gt 19) { $fl.Properties[19].Value } else { '?' }
                Write-StatusLine -Level 'WARN' -Message ('Failed Logon (4625): {0:yyyy-MM-dd HH:mm} User={1} LogonType={2} SourceIP={3}' -f $fl.TimeCreated, $user, $lt, $ip) -Indent 4
            }
        }
        else {
            Write-StatusLine -Level 'OK' -Message 'Failed logon events (4625): none recent.' -Indent 4
        }
    }
    catch {
        Write-StatusLine -Level 'INFO' -Message 'Failed logon events (4625): unavailable (requires Administrator privileges or no events).' -Indent 4
    }
}

function Get-SystemTriageSummary {
    <#
    .SYNOPSIS
        [10/11] Runs read-only persistence and event triage checks.
    #>
    Write-SectionHeader -Index 10 -Total 11 -Title 'Persistence & Event Triage (Read-Only)'

    Get-StartupPersistenceItems
    $suspCount = Get-SuspiciousTasksAndServices
    Get-RecentSecurityEvents

    return [pscustomobject]@{
        SuspiciousTriageCount = $suspCount
    }
}

#endregion

#region Analysis, Scoring & Remediation [11/11]

function Get-ComputedScore {
    <#
    .SYNOPSIS
        Computes the heuristic security score (0-100) from the deduction table.
    #>
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Deductions
    )

    $totalDeduction = 0
    foreach ($val in $Deductions.Values) {
        $totalDeduction += [int]$val
    }
    return [Math]::Max(0, 100 - $totalDeduction)
}

function Invoke-AnalysisAndScoring {
    <#
    .SYNOPSIS
        [11/11] Evaluates audit metrics, records findings, and returns deductions and issue counts.
    #>
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$Audit
    )

    Write-SectionHeader -Index 11 -Total 11 -Title 'Security Analysis, Findings & Score'

    $deductions = [ordered]@{
        D_AV    = 0
        D_SIG   = 0
        D_FW    = 0
        D_RDP   = 0
        D_SMB   = 0
        D_UAC   = 0
        D_GUEST = 0
        D_UPD   = 0
        D_ADM   = 0
        D_BL    = 0
        D_AR    = 0
        D_WINRM = 0
        D_LSA   = 0
        D_SBL   = 0
        D_LLMNR = 0
        D_NBT   = 0
    }

    # Track issues via an explicit local counter; helper returns 1 so callers increment $issues cleanly
    $issues = 0
    $addFinding = {
        param([string]$Level, [string]$Text)
        [void](Write-StatusLine -Level $Level -Message $Text)
        return 1
    }

    # Antivirus & signature evaluation (avoid penalizing Defender when active third-party AV manages protection)
    $av = $Audit.Antivirus
    if ($av.ThirdPartyActive) {
        if ($av.RealTimeEnabled -eq 0) {
            Write-StatusLine -Level 'INFO' -Message 'Windows Defender real-time protection is passive due to active third-party AV (no penalty).'
        }
        elseif ($av.AmServiceEnabled -eq 0) {
            Write-StatusLine -Level 'INFO' -Message 'Windows Defender AM service is passive due to active third-party AV (no penalty).'
        }
        elseif ($av.SignatureAgeDays -gt 7) {
            $issues += & $addFinding 'WARN' ("Antivirus signatures are {0} days old. Source: Windows Defender." -f $av.SignatureAgeDays)
            $deductions.D_SIG = 10
        }
    }
    elseif ($av.AvCount -gt 1) {
        if ($av.RealTimeEnabled -eq 0) {
            $issues += & $addFinding 'ALERT' 'Real-time protection appears OFF across installed antivirus products.'
            $deductions.D_AV = 30
        }
        elseif ($av.SignatureAgeDays -gt 7) {
            $issues += & $addFinding 'WARN' ("Antivirus signatures are {0} days old. Source: Windows Defender." -f $av.SignatureAgeDays)
            $deductions.D_SIG = 10
        }
    }
    else {
        if ($av.RealTimeEnabled -eq 0) {
            $issues += & $addFinding 'ALERT' 'Real-time protection is OFF. Source: Windows Defender.'
            $deductions.D_AV = 30
        }
        if ($av.SignatureAgeDays -gt 7) {
            $issues += & $addFinding 'WARN' ("Antivirus signatures are {0} days old. Source: Windows Defender." -f $av.SignatureAgeDays)
            $deductions.D_SIG = 10
        }
    }

    if ($Audit.Firewall.DisabledProfileCount -gt 0) {
        $cnt = $Audit.Firewall.DisabledProfileCount
        $issues += & $addFinding 'ALERT' ("Firewall is OFF on {0} profile(s). Source: Windows Firewall." -f $cnt)
        $deductions.D_FW = $cnt * 10
    }

    if ($Audit.RemoteAccess.RdpDeny -eq 0) {
        $issues += & $addFinding 'WARN' 'Remote Desktop is enabled. Source: Windows settings.'
        $deductions.D_RDP = 15
    }

    if ($Audit.RemoteAccess.Smb1 -eq 1) {
        $issues += & $addFinding 'ALERT' 'SMBv1 legacy protocol is enabled. Source: Windows features.'
        $deductions.D_SMB = 15
    }

    if ($Audit.Accounts.UacEnabled -eq 0) {
        $issues += & $addFinding 'ALERT' 'UAC is turned off. Source: Windows settings.'
        $deductions.D_UAC = 20
    }

    if ($Audit.Accounts.GuestEnabled -eq 1) {
        $issues += & $addFinding 'WARN' 'Guest account is enabled. Source: Accounts.'
        $deductions.D_GUEST = 5
    }

    if ($Audit.Updates.DaysSinceLastUpdate -gt 60) {
        $issues += & $addFinding 'WARN' ("No Windows update installed for {0} days. Source: Windows Update." -f $Audit.Updates.DaysSinceLastUpdate)
        $deductions.D_UPD = 15
    }

    if ($Audit.Accounts.AdminCount -gt 2) {
        $issues += & $addFinding 'WARN' ("More than 2 administrator accounts: {0}. Source: Accounts." -f $Audit.Accounts.AdminCount)
        $deductions.D_ADM = 5
    }

    if ($Audit.BitLocker.Supported) {
        if ($Audit.BitLocker.State -eq 0) {
            $issues += & $addFinding 'WARN' ("Drive C: is not BitLocker encrypted on supported edition ({0}). Source: BitLocker." -f $Audit.BitLocker.Edition)
            $deductions.D_BL = 10
        }
        elseif ($Audit.BitLocker.State -eq 2) {
            $issues += & $addFinding 'WARN' ("Drive C: BitLocker protection is suspended ({0}). Source: BitLocker." -f $Audit.BitLocker.Edition)
            $deductions.D_BL = 10
        }
    }

    if ($Audit.Hardening.AutoRunHklm -ne 255) {
        $issues += & $addFinding 'WARN' ("AutoRun/AutoPlay is not disabled for all drives (NoDriveTypeAutoRun={0}). Source: Explorer Policy." -f $Audit.Hardening.AutoRunHklm)
        $deductions.D_AR = 5
    }

    if ($Audit.Hardening.WinRmActive -eq 1) {
        $issues += & $addFinding 'WARN' 'WinRM is active or listening on ports 5985/5986. Source: WinRM.'
        $deductions.D_WINRM = 10
    }

    if ($Audit.Hardening.LsaRunAsPpl -eq 0) {
        $issues += & $addFinding 'WARN' 'LSA Protection (RunAsPPL) is disabled or not configured. Source: LSA.'
        $deductions.D_LSA = 5
    }

    if ($Audit.Hardening.ScriptBlockLogging -eq 0) {
        $issues += & $addFinding 'WARN' 'PowerShell Script Block Logging is disabled or not configured. Source: PowerShell Policy.'
        $deductions.D_SBL = 5
    }

    if ($Audit.Hardening.LlmnrEnableMulticast -ge 1) {
        $issues += & $addFinding 'WARN' 'LLMNR is enabled (EnableMulticast not set to 0). Source: DNS Client Policy.'
        $deductions.D_LLMNR = 5
    }

    if ($Audit.Hardening.NetbiosExplicitEnabled -gt 0) {
        $issues += & $addFinding 'WARN' ("NetBIOS over TCP/IP is explicitly enabled on {0} interface(s). Source: NetBT Interfaces." -f $Audit.Hardening.NetbiosExplicitEnabled)
        $deductions.D_NBT = 5
    }

    $scoreBefore = Get-ComputedScore -Deductions $deductions

    Write-PlainLine ''
    Write-ScoreBar -Label 'Security Score (Before):' -Score $scoreBefore

    return [pscustomobject]@{
        Deductions  = $deductions
        IssuesCount = $issues
        ScoreBefore = $scoreBefore
    }
}

function Invoke-Remediation {
    <#
    .SYNOPSIS
        Applies explicit [Y/N] fixes when running as Administrator and outputs manual advisories.
    #>
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Deductions,

        [Parameter(Mandatory)]
        [pscustomobject]$Audit,

        [Parameter(Mandatory)]
        [bool]$IsAdmin,

        [Parameter(Mandatory)]
        [int]$IssuesCount,

        [Parameter(Mandatory)]
        [bool]$SkipInteractive
    )

    $fixed = 0
    $pending = 0

    Write-PlainLine ''
    Write-StatusLine -Level 'INFO' -Message ('Found {0} security item(s). Nothing has been changed so far.' -f $IssuesCount)

    if ($Audit.Triage.SuspiciousTriageCount -gt 0) {
        Write-StatusLine -Level 'WARN' -Message ('Also flagged {0} persistence triage item(s) above for manual review.' -f $Audit.Triage.SuspiciousTriageCount)
    }

    if (-not $IsAdmin -or $SkipInteractive) {
        Write-PlainLine ''
        if (-not $IsAdmin) {
            Write-StatusLine -Level 'WARN' -Message 'Not running as Administrator. Automated remediation skipped; run PowerShell as Administrator to apply fixes.'
            Add-ReportLine 'Note: Not running as Administrator; no fixes could be applied.'
        }
        else {
            Write-StatusLine -Level 'INFO' -Message 'AuditOnly mode enabled; interactive remediation skipped.'
            Add-ReportLine 'Note: AuditOnly mode enabled; no fixes were applied.'
        }

        Write-Advisories -Deductions $Deductions -AllowLaunch:$false | Out-Null
        return [pscustomobject]@{
            FixedCount   = 0
            PendingCount = $IssuesCount
        }
    }

    Write-Banner -Title 'WINDOWS SECURITY DOCTOR' -Badge '[STEP 2: INTERACTIVE REMEDIATION]' -Subtitle 'Every change below requires explicit [Y/N] confirmation' -Details 'Elevated Administrator Remediation Mode' -BorderColor Yellow -BadgeColor Yellow

    # 1. Defender Real-Time Protection
    if ($Deductions.D_AV -gt 0) {
        if (Read-YesNo -Prompt 'Turn Defender real-time protection back ON?') {
            try {
                Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
                $mpAfter = Get-MpComputerStatus -ErrorAction SilentlyContinue
                $afterVal = if ($null -ne $mpAfter) { [int][bool]$mpAfter.RealTimeProtectionEnabled } else { -1 }
                Write-StatusLine -Level $(if ($afterVal -eq 1) { 'OK' } else { 'WARN' }) -Message ('[FIX] Defender real-time protection: Before=0 (OFF) -> After={0}' -f $afterVal)
                if ($afterVal -eq 1) {
                    $Deductions.D_AV = 0
                    $fixed++
                }
                else {
                    Write-StatusLine -Level 'WARN' -Message 'Could not confirm change. Open Windows Security and turn it on manually.'
                    $pending++
                }
            }
            catch {
                Write-StatusLine -Level 'WARN' -Message ('Failed to enable Defender real-time protection: {0}' -f $_.Exception.Message)
                $pending++
            }
        }
        else {
            $pending++
        }
    }

    # 2. Windows Firewall
    if ($Deductions.D_FW -gt 0) {
        $beforeOff = $Audit.Firewall.DisabledProfileCount
        if (Read-YesNo -Prompt 'Turn the Windows Firewall ON for all profiles (Domain, Private, Public)?') {
            try {
                Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -ErrorAction Stop
                $afterOff = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { [string]$_.Enabled -eq 'False' }).Count
                Write-StatusLine -Level $(if ($afterOff -eq 0) { 'OK' } else { 'WARN' }) -Message ('[FIX] Firewall disabled profiles: Before={0} -> After={1}' -f $beforeOff, $afterOff)
                if ($afterOff -eq 0) {
                    $Deductions.D_FW = 0
                    $fixed++
                }
                else {
                    $pending++
                }
            }
            catch {
                Write-StatusLine -Level 'WARN' -Message ('Failed to enable Firewall profiles: {0}' -f $_.Exception.Message)
                $pending++
            }
        }
        else {
            $pending++
        }
    }

    # 3. Remote Desktop
    if ($Deductions.D_RDP -gt 0) {
        if (Read-YesNo -Prompt 'Disable Remote Desktop (set fDenyTSConnections=1)?' -Note 'If you rely on Remote Desktop to reach this PC, answer N.') {
            try {
                $rdpPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
                Set-ItemProperty -Path $rdpPath -Name 'fDenyTSConnections' -Value 1 -ErrorAction Stop
                $afterRdp = [int](Get-ItemProperty -Path $rdpPath -ErrorAction Stop).fDenyTSConnections
                Write-StatusLine -Level $(if ($afterRdp -eq 1) { 'OK' } else { 'WARN' }) -Message ('[FIX] Remote Desktop (fDenyTSConnections): Before=0 (Enabled) -> After={0} (Disabled)' -f $afterRdp)
                if ($afterRdp -eq 1) {
                    $Deductions.D_RDP = 0
                    $fixed++
                }
                else {
                    $pending++
                }
            }
            catch {
                Write-StatusLine -Level 'WARN' -Message ('Failed to disable Remote Desktop: {0}' -f $_.Exception.Message)
                $pending++
            }
        }
        else {
            $pending++
        }
    }

    # 4. SMBv1
    if ($Deductions.D_SMB -gt 0) {
        if (Read-YesNo -Prompt 'Disable the legacy SMBv1 protocol?') {
            try {
                Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction Stop
                $afterSmb = [int][bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol
                Write-StatusLine -Level $(if ($afterSmb -eq 0) { 'OK' } else { 'WARN' }) -Message ('[FIX] SMBv1 (EnableSMB1Protocol): Before=1 -> After={0}' -f $afterSmb)
                if ($afterSmb -eq 0) {
                    $Deductions.D_SMB = 0
                    $fixed++
                }
                else {
                    $pending++
                }
            }
            catch {
                Write-StatusLine -Level 'WARN' -Message ('Failed to disable SMBv1: {0}' -f $_.Exception.Message)
                $pending++
            }
        }
        else {
            $pending++
        }
    }

    # 5. Guest Account
    if ($Deductions.D_GUEST -gt 0) {
        if (Read-YesNo -Prompt 'Disable the built-in Guest account?') {
            try {
                Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-501' } | Disable-LocalUser -ErrorAction Stop
                $afterGuest = [int][bool](Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1).Enabled
                Write-StatusLine -Level $(if ($afterGuest -eq 0) { 'OK' } else { 'WARN' }) -Message ('[FIX] Guest account enabled: Before=1 -> After={0}' -f $afterGuest)
                if ($afterGuest -eq 0) {
                    $Deductions.D_GUEST = 0
                    $fixed++
                }
                else {
                    $pending++
                }
            }
            catch {
                Write-StatusLine -Level 'WARN' -Message ('Failed to disable Guest account: {0}' -f $_.Exception.Message)
                $pending++
            }
        }
        else {
            $pending++
        }
    }

    # 6. AutoRun Policy
    if ($Deductions.D_AR -gt 0) {
        $beforeAr = $Audit.Hardening.AutoRunHklm
        if (Read-YesNo -Prompt 'Disable AutoRun for all drives (set NoDriveTypeAutoRun=255)?') {
            try {
                $polPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
                if (-not (Test-Path -LiteralPath $polPath)) {
                    New-Item -Path $polPath -Force | Out-Null
                }
                Set-ItemProperty -Path $polPath -Name 'NoDriveTypeAutoRun' -Value 255 -Type DWord -ErrorAction Stop
                $afterAr = [int](Get-ItemProperty -Path $polPath -ErrorAction Stop).NoDriveTypeAutoRun
                Write-StatusLine -Level $(if ($afterAr -eq 255) { 'OK' } else { 'WARN' }) -Message ('[FIX] NoDriveTypeAutoRun (HKLM): Before={0} -> After={1} (0x{1:X2})' -f $beforeAr, $afterAr)
                if ($afterAr -eq 255) {
                    $Deductions.D_AR = 0
                    $fixed++
                }
                else {
                    $pending++
                }
            }
            catch {
                Write-StatusLine -Level 'WARN' -Message ('Failed to update NoDriveTypeAutoRun: {0}' -f $_.Exception.Message)
                $pending++
            }
        }
        else {
            $pending++
        }
    }

    # 7. WinRM Service
    if ($Deductions.D_WINRM -gt 0) {
        if (Read-YesNo -Prompt 'Stop and disable the WinRM service?' -Note 'If you use PowerShell Remoting / WinRM to manage this PC, answer N.') {
            try {
                Stop-Service -Name 'WinRM' -Force -ErrorAction SilentlyContinue
                Set-Service -Name 'WinRM' -StartupType Disabled -ErrorAction Stop

                $afterActive = 0
                $svcAfter = Get-Service -Name 'WinRM' -ErrorAction SilentlyContinue
                if ($null -ne $svcAfter -and $svcAfter.Status -eq 'Running') { $afterActive = 1 }
                $portsAfter = @(Get-NetTCPConnection -State Listen -LocalPort 5985, 5986 -ErrorAction SilentlyContinue)
                if ($portsAfter.Count -gt 0) { $afterActive = 1 }

                Write-StatusLine -Level $(if ($afterActive -eq 0) { 'OK' } else { 'WARN' }) -Message ('[FIX] WinRM active (1=yes, 0=no): Before=1 -> After={0}' -f $afterActive)
                if ($afterActive -eq 0) {
                    $Deductions.D_WINRM = 0
                    $fixed++
                }
                else {
                    $pending++
                }
            }
            catch {
                Write-StatusLine -Level 'WARN' -Message ('Failed to stop/disable WinRM: {0}' -f $_.Exception.Message)
                $pending++
            }
        }
        else {
            $pending++
        }
    }

    # 8. PowerShell Script Block Logging
    if ($Deductions.D_SBL -gt 0) {
        if (Read-YesNo -Prompt 'Enable PowerShell Script Block Logging (EnableScriptBlockLogging=1)?') {
            try {
                $sblPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
                if (-not (Test-Path -LiteralPath $sblPath)) {
                    New-Item -Path $sblPath -Force | Out-Null
                }
                Set-ItemProperty -LiteralPath $sblPath -Name 'EnableScriptBlockLogging' -Value 1 -Type DWord -ErrorAction Stop
                $afterSbl = [int](Get-ItemProperty -LiteralPath $sblPath -ErrorAction Stop).EnableScriptBlockLogging
                Write-StatusLine -Level $(if ($afterSbl -eq 1) { 'OK' } else { 'WARN' }) -Message ('[FIX] EnableScriptBlockLogging: Before=0 -> After={0}' -f $afterSbl)
                if ($afterSbl -eq 1) {
                    $Deductions.D_SBL = 0
                    $fixed++
                }
                else {
                    $pending++
                }
            }
            catch {
                Write-StatusLine -Level 'WARN' -Message ('Failed to enable PowerShell Script Block Logging: {0}' -f $_.Exception.Message)
                $pending++
            }
        }
        else {
            $pending++
        }
    }

    # 9. LLMNR Hardening (Disable Multicast Name Resolution)
    if ($Deductions.D_LLMNR -gt 0) {
        if (Read-YesNo -Prompt 'Disable LLMNR via DNS Client policy (set EnableMulticast=0)?' -Note 'Recommended on untrusted networks to mitigate LLMNR spoofing.') {
            try {
                $dnsPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
                if (-not (Test-Path -LiteralPath $dnsPath)) {
                    New-Item -Path $dnsPath -Force | Out-Null
                }
                Set-ItemProperty -LiteralPath $dnsPath -Name 'EnableMulticast' -Value 0 -Type DWord -ErrorAction Stop
                $afterLlmnr = [int](Get-ItemProperty -LiteralPath $dnsPath -ErrorAction Stop).EnableMulticast
                Write-StatusLine -Level $(if ($afterLlmnr -eq 0) { 'OK' } else { 'WARN' }) -Message ('[FIX] LLMNR EnableMulticast: Before=1 -> After={0} (Disabled)' -f $afterLlmnr)
                if ($afterLlmnr -eq 0) {
                    $Deductions.D_LLMNR = 0
                    $fixed++
                }
                else {
                    $pending++
                }
            }
            catch {
                Write-StatusLine -Level 'WARN' -Message ('Failed to disable LLMNR: {0}' -f $_.Exception.Message)
                $pending++
            }
        }
        else {
            $pending++
        }
    }

    # Manual / UI Advisories
    $advisoryPending = Write-Advisories -Deductions $Deductions -AllowLaunch:$true
    $pending += $advisoryPending

    return [pscustomobject]@{
        FixedCount   = $fixed
        PendingCount = $pending
    }
}

function Write-Advisories {
    <#
    .SYNOPSIS
        Displays manual remediation advisories for findings that require user review or UI actions.
    #>
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Deductions,

        [Parameter(Mandatory)]
        [bool]$AllowLaunch
    )

    $advCount = 0

    if ($Deductions.D_UAC -gt 0) {
        Write-StatusLine -Level 'INFO' -Message 'Advisory: Turn UAC back ON via Control Panel -> User Accounts -> Change User Account Control settings.'
        $advCount++
    }
    if ($Deductions.D_ADM -gt 0) {
        Write-StatusLine -Level 'INFO' -Message 'Advisory: Review the local administrator accounts listed in [4/11] and remove any unrecognized accounts.'
        $advCount++
    }
    if ($Deductions.D_SIG -gt 0) {
        Write-StatusLine -Level 'INFO' -Message 'Advisory: Open Windows Security -> Virus & threat protection -> Protection updates -> Check for updates.'
        $advCount++
    }
    if ($Deductions.D_BL -gt 0) {
        Write-StatusLine -Level 'INFO' -Message 'Advisory: Enable BitLocker on Drive C: via Control Panel -> BitLocker Drive Encryption (back up your recovery key first).'
        $advCount++
    }
    if ($Deductions.D_LSA -gt 0) {
        Write-StatusLine -Level 'INFO' -Message 'Advisory: Enable LSA Protection (RunAsPPL) via Windows Security -> Device security -> Core isolation -> Local Security Authority protection (requires reboot).'
        $advCount++
    }
    if ($Deductions.D_NBT -gt 0) {
        Write-StatusLine -Level 'INFO' -Message 'Advisory: Disable NetBIOS over TCP/IP in Network Adapter -> IPv4 -> Advanced -> WINS for interfaces that do not require legacy NetBIOS.'
        $advCount++
    }
    if ($Deductions.D_UPD -gt 0) {
        Write-StatusLine -Level 'INFO' -Message 'Advisory: Open Windows Settings -> Windows Update to install pending cumulative and security updates.'
        if ($AllowLaunch -and (Read-YesNo -Prompt 'Open Windows Update settings page now?')) {
            try {
                Start-Process 'ms-settings:windowsupdate'
            }
            catch {
                Write-StatusLine -Level 'WARN' -Message 'Could not launch Windows Update settings automatically.'
            }
        }
        $advCount++
    }

    return $advCount
}

#endregion

#region Main Execution

function Invoke-WindowsSecurityDoctor {
    $previousProgress = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'

    try {
        try {
            $global:OutputEncoding = [System.Text.Encoding]::UTF8
            [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
            $Host.UI.RawUI.WindowTitle = 'Windows Security Doctor'
        }
        catch {
            # Ignore in non-interactive or restricted hosts
        }

        $isAdmin = Test-IsAdministrator
        $resolvedReport = Resolve-ReportFilePath -CustomPath $ReportPath
        $timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'

        Write-Banner -Title 'WINDOWS SECURITY DOCTOR' -Badge '[STEP 1: READ-ONLY AUDIT]' -Subtitle 'Nothing will be changed during this step' -Details '11-Point Local Security Audit, Scoring & Triage (v2.1.0)' -BorderColor Cyan -BadgeColor Yellow

        Write-StatusLine -Level 'INFO' -Message ('Generated Time            : {0}' -f $timestamp)
        Write-StatusLine -Level $(if ($isAdmin) { 'OK' } else { 'WARN' }) -Message ('Administrator Privileges  : {0}' -f $(if ($isAdmin) { 'Yes (Elevated)' } else { 'No (Standard User - read-only mode)' }))
        Write-StatusLine -Level 'INFO' -Message ('Report Destination        : {0}' -f $resolvedReport)

        # Build process lookup cache once for [8/11] and [9/11]
        $processMap = Get-ProcessNameMap

        # Execute all 10 audit & triage checks
        $avResult = Test-AntivirusStatus
        $fwResult = Test-FirewallStatus
        $raResult = Test-RemoteAccessAndSmb
        $accResult = Test-UacAndAccounts
        $updResult = Test-WindowsUpdates
        $blResult = Test-BitLockerStatus
        $hardResult = Test-AutoRunAndWinRM
        Get-ListeningPortsSummary -ProcessMap $processMap
        Get-EstablishedConnectionsSummary -ProcessMap $processMap
        $triageResult = Get-SystemTriageSummary

        $auditBundle = [pscustomobject]@{
            Antivirus    = $avResult
            Firewall     = $fwResult
            RemoteAccess = $raResult
            Accounts     = $accResult
            Updates      = $updResult
            BitLocker    = $blResult
            Hardening    = $hardResult
            Triage       = $triageResult
        }

        # Step 11: Analysis & scoring
        $analysis = Invoke-AnalysisAndScoring -Audit $auditBundle
        $scoreBefore = $analysis.ScoreBefore

        if ($analysis.IssuesCount -eq 0) {
            Write-PlainLine ''
            if ($triageResult.SuspiciousTriageCount -gt 0) {
                $msg = 'Result: Security score is 100/100, but {0} persistence triage warning(s) require manual review.' -f $triageResult.SuspiciousTriageCount
                Write-StatusLine -Level 'WARN' -Message $msg
                Add-ReportLine ''
                Add-ReportLine ('Status: Healthy (review {0} persistence triage warnings)' -f $triageResult.SuspiciousTriageCount)
            }
            else {
                Write-StatusLine -Level 'OK' -Message 'Result: No security issues found. No changes were made.'
                Add-ReportLine ''
                Add-ReportLine 'Status: Healthy'
            }
        }
        else {
            $remResult = Invoke-Remediation -Deductions $analysis.Deductions -Audit $auditBundle -IsAdmin $isAdmin -IssuesCount $analysis.IssuesCount -SkipInteractive:$AuditOnly.IsPresent
            $scoreAfter = Get-ComputedScore -Deductions $analysis.Deductions

            $scoreColor = Get-ScoreColor -Score $scoreAfter
            Write-Banner -Title 'WINDOWS SECURITY DOCTOR' -Badge '[FINAL SUMMARY]' -Subtitle 'Audit and remediation pass complete' -Details 'Review your before/after security scores below' -BorderColor $scoreColor -BadgeColor White
            Write-ScoreBar -Label 'Security Score (Before):' -Score $scoreBefore
            Write-ScoreBar -Label 'Security Score (After) :' -Score $scoreAfter
            Write-PlainLine ''

            $finalStatus = if ($remResult.PendingCount -gt 0) { 'Issue detected, approval required' } else { 'Issue detected and repaired' }
            $statusLvl = if ($remResult.PendingCount -gt 0) { 'WARN' } else { 'OK' }
            Write-StatusLine -Level $statusLvl -Message ('Final Status              : {0} (Fixed={1}, Pending={2})' -f $finalStatus, $remResult.FixedCount, $remResult.PendingCount)
            Add-ReportLine ('Final Status: {0} - score {1} to {2} out of 100' -f $finalStatus, $scoreBefore, $scoreAfter)
        }

        try {
            Save-Report -Path $resolvedReport
            Write-PlainLine ''
            Write-StatusLine -Level 'INFO' -Message ('Report saved (UTF-8) to   : {0}' -f $resolvedReport)
        }
        catch {
            Write-PlainLine ''
            Write-StatusLine -Level 'WARN' -Message ('Could not write report to {0}: {1}' -f $resolvedReport, $_.Exception.Message)
        }
    }
    finally {
        $ProgressPreference = $previousProgress
    }

    if (-not $NoPause) {
        Write-Host ''
        Read-Host -Prompt 'Press Enter to exit' | Out-Null
    }
}

# Guard entry point so automated tests can dot-source functions safely
if ($MyInvocation.InvocationName -ne '.') {
    Invoke-WindowsSecurityDoctor
}

#endregion
