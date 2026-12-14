@echo off
setlocal EnableExtensions
title Windows Security Doctor
color 0A
set "RPT=%USERPROFILE%\Desktop\SecurityDoctor_Report.txt"
set "RTP=-1"
set "SIGAGE=-1"
set "AMS=-1"
set "AVCNT=0"
set "TPAV_ACTIVE=0"
set "FWOFF=0"
set "RDPDENY=1"
set "SMB1=-1"
set "UAC=1"
set "GUEST=0"
set "UPDDAYS=-1"
set "ADM=0"
set "BL_STATE=-1"
set "BL_SUP=1"
set "BL_ED=Unknown"
set "AR_VAL=-1"
set "WINRM_ACTIVE=-1"
set "TRIAGE_SUSP=0"
set "D_AV=0"
set "D_SIG=0"
set "D_FW=0"
set "D_RDP=0"
set "D_SMB=0"
set "D_UAC=0"
set "D_GUEST=0"
set "D_UPD=0"
set "D_ADM=0"
set "D_BL=0"
set "D_AR=0"
set "D_WINRM=0"
set "ISSUES=0"
set "FIXED=0"
set "PENDING=0"
net session >nul 2>&1 && (set "ADMIN=1") || (set "ADMIN=0")

if not exist "%USERPROFILE%\Desktop" md "%USERPROFILE%\Desktop"

chcp 65001 >nul
cls
echo ==========================================================================
echo   🛡️  WINDOWS SECURITY DOCTOR                        [STEP 1 - READ-ONLY]
echo   ----------------------------------------------------------------------
echo   Nothing will be changed during this step
echo   11-Point Local Security Audit, Scoring ^& Triage
echo ==========================================================================
echo.
> "%RPT%" (
    echo ==========================================================================
    echo   🛡️  WINDOWS SECURITY DOCTOR                              [AUDIT REPORT]
    echo   ----------------------------------------------------------------------
    echo   Nothing will be changed during this step
    echo   11-Point Local Security Audit, Scoring ^& Triage
    echo ==========================================================================
    echo.
    echo   Generated: %date% %time%
    echo   Running as Administrator ^(1=yes, 0=no^): %ADMIN%
    echo.
)

call :log "[1/11] Antivirus:"
powershell -NoProfile -Command "$lines=@();try{$avs=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop);if($avs.Count -eq 0){$lines+='    Product: (none reported)'}else{foreach($a in $avs){$st=if(($a.productState -band 0x1000) -ne 0){'Enabled'}else{'Disabled/Passive'};$lines+='    Product: {0} [{1}]' -f $a.displayName,$st}}}catch{$lines+='    Product: (SecurityCenter2 unavailable)'};$lines | ForEach-Object{Write-Output $_};Add-Content -LiteralPath $env:RPT -Value $lines -Encoding Default"
for /f "usebackq tokens=1,2" %%a in (`powershell -NoProfile -Command "try{$avs=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop);$t=($avs | Where-Object {$_.displayName -notmatch 'Windows Defender|Microsoft Defender' -and (($_.productState -band 0x1000) -ne 0)} | Measure-Object).Count;'{0} {1}' -f $avs.Count,[int]($t -gt 0)}catch{'0 0'}"`) do (set "AVCNT=%%a" & set "TPAV_ACTIVE=%%b")
for /f "usebackq tokens=1,2,3" %%a in (`powershell -NoProfile -Command "$m=Get-MpComputerStatus -ErrorAction SilentlyContinue;if($m){'{0} {1} {2}' -f [int]$m.RealTimeProtectionEnabled,[int]$m.AntivirusSignatureAge,[int]$m.AMServiceEnabled}else{'-1 -1 -1'}"`) do (set "RTP=%%a" & set "SIGAGE=%%b" & set "AMS=%%c")
call :log "    Defender real-time protection (1=on, 0=off, -1=unknown): %RTP%"
call :log "    Defender signatures age in days: %SIGAGE%"
call :log "    Defender AM service enabled (1=on, 0=off, -1=unknown): %AMS%"
if %AVCNT% GTR 1 if %TPAV_ACTIVE% EQU 1 call :log "    Note: Third-party active antivirus detected (%AVCNT% products)."
call :log ""

call :log "[2/11] Firewall:"
powershell -NoProfile -Command "$lines=@();try{$lines=@(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {'    {0} = {1}' -f $_.Name,$_.Enabled})}catch{$lines=@('    Firewall profile query unavailable')};$lines | ForEach-Object{Write-Output $_};Add-Content -LiteralPath $env:RPT -Value $lines -Encoding Default"
for /f "usebackq delims=" %%a in (`powershell -NoProfile -Command "try{(Get-NetFirewallProfile -ErrorAction Stop | Where-Object {$_.Enabled -eq 'False'} | Measure-Object).Count}catch{0}"`) do set "FWOFF=%%a"
call :log ""

call :log "[3/11] Remote access and legacy protocols:"
for /f "usebackq delims=" %%a in (`powershell -NoProfile -Command "try{(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop).fDenyTSConnections}catch{1}"`) do set "RDPDENY=%%a"
if "%RDPDENY%"=="0" (call :log "    Remote Desktop: ENABLED") else (call :log "    Remote Desktop: disabled")
for /f "usebackq delims=" %%a in (`powershell -NoProfile -Command "try{[int](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol}catch{-1}"`) do set "SMB1=%%a"
call :log "    SMBv1 (1=on, 0=off, -1=unknown): %SMB1%"
call :log ""

call :log "[4/11] UAC and accounts:"
for /f "usebackq delims=" %%a in (`powershell -NoProfile -Command "try{(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop).EnableLUA}catch{1}"`) do set "UAC=%%a"
call :log "    UAC (1=on, 0=off): %UAC%"
for /f "usebackq delims=" %%a in (`powershell -NoProfile -Command "try{[int](Get-LocalUser -ErrorAction Stop | Where-Object {$_.SID.Value -like '*-501'}).Enabled}catch{0}"`) do set "GUEST=%%a"
call :log "    Guest account enabled (1=yes): %GUEST%"
powershell -NoProfile -Command "$lines=@();try{$adms=@(Get-LocalGroupMember -SID S-1-5-32-544 -ErrorAction Stop);foreach($m in $adms){$lines+='    Administrator: {0}' -f $m.Name};if($adms.Count -eq 0){$lines+='    Administrator: (none)'}}catch{$lines+='    Administrator: (unable to enumerate)'};$lines | ForEach-Object{Write-Output $_};Add-Content -LiteralPath $env:RPT -Value $lines -Encoding Default"
for /f "usebackq delims=" %%a in (`powershell -NoProfile -Command "try{(Get-LocalGroupMember -SID S-1-5-32-544 -ErrorAction Stop | Measure-Object).Count}catch{0}"`) do set "ADM=%%a"
call :log ""

call :log "[5/11] Windows updates:"
for /f "usebackq delims=" %%a in (`powershell -NoProfile -Command "try{$h=Get-HotFix -ErrorAction Stop | Where-Object {$_.InstalledOn} | Sort-Object InstalledOn -Descending | Select-Object -First 1;if($h){[int]((Get-Date)-$h.InstalledOn).TotalDays}else{-1}}catch{-1}"`) do set "UPDDAYS=%%a"
powershell -NoProfile -Command "$lines=@();try{$h=Get-HotFix -ErrorAction Stop | Where-Object {$_.InstalledOn} | Sort-Object InstalledOn -Descending | Select-Object -First 1;if($h){$d=[int]((Get-Date)-$h.InstalledOn).TotalDays;$lines+='    Latest update: {0} on {1:yyyy-MM-dd} ({2} days ago)' -f $h.HotFixID,$h.InstalledOn,$d}else{$lines+='    Days since last installed update: -1 (none found)'}}catch{$lines+='    Days since last installed update: -1 (query unavailable)'};$lines | ForEach-Object{Write-Output $_};Add-Content -LiteralPath $env:RPT -Value $lines -Encoding Default"
call :log ""

call :log "[6/11] Hardening - BitLocker / Drive Encryption (C:):"
for /f "usebackq tokens=1,2,3" %%a in (`powershell -NoProfile -Command "$nt=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue;$ed=if($nt.EditionID){$nt.EditionID -replace '\s','_'}else{'Unknown'};$sup=if($ed -match '^(Core|Home)'){0}else{1};$st=-1;try{$bv=Get-BitLockerVolume -MountPoint 'C:' -ErrorAction Stop;if($bv.ProtectionStatus -eq 'On'){$st=1}elseif($bv.ProtectionStatus -eq 'Suspended'){$st=2}elseif($bv.VolumeStatus -eq 'FullyDecrypted' -or $bv.ProtectionStatus -eq 'Off'){$st=0}}catch{try{$sp=(New-Object -ComObject Shell.Application).NameSpace('C:\').Self.ExtendedProperty('System.Volume.BitLockerProtection');if($sp -in 1,3,6){$st=1}elseif($sp -eq 5){$st=2}elseif($sp -eq 2){$st=0}else{$st=-1}}catch{$st=-1}};'{0} {1} {2}' -f $st,$sup,$ed"`) do (set "BL_STATE=%%a" & set "BL_SUP=%%b" & set "BL_ED=%%c")
if "%BL_STATE%"=="1" call :log "    Drive C: encryption status: Protected / Encrypted (Edition: %BL_ED%)"
if "%BL_STATE%"=="2" call :log "    Drive C: encryption status: Protection Suspended (Edition: %BL_ED%)"
if "%BL_STATE%"=="0" (
    if "%BL_SUP%"=="1" (
        call :log "    Drive C: encryption status: UNENCRYPTED (Edition: %BL_ED%)"
    ) else (
        call :log "    Drive C: encryption status: Unencrypted (BitLocker not supported on %BL_ED% edition)"
    )
)
if "%BL_STATE%"=="-1" call :log "    Drive C: encryption status: Unknown / Unavailable (Edition: %BL_ED%)"
call :log ""

call :log "[7/11] Hardening - AutoRun/AutoPlay and WinRM:"
for /f "usebackq delims=" %%a in (`powershell -NoProfile -Command "try{$v=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -ErrorAction Stop).NoDriveTypeAutoRun;if($null -ne $v){[int]$v}else{-1}}catch{-1}"`) do set "AR_VAL=%%a"
powershell -NoProfile -Command "$lines=@();$hklm=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -ErrorAction SilentlyContinue).NoDriveTypeAutoRun;$hkcu=(Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -ErrorAction SilentlyContinue).NoDriveTypeAutoRun;$s1=if($null -ne $hklm){'{0} (0x{0:X2})' -f [int]$hklm}else{'not set'};$s2=if($null -ne $hkcu){'{0} (0x{0:X2})' -f [int]$hkcu}else{'not set'};$lines+='    NoDriveTypeAutoRun (HKLM): {0}' -f $s1;$lines+='    NoDriveTypeAutoRun (HKCU): {0}' -f $s2;$lines | ForEach-Object{Write-Output $_};Add-Content -LiteralPath $env:RPT -Value $lines -Encoding Default"
for /f "usebackq delims=" %%a in (`powershell -NoProfile -Command "$active=0;try{$s=Get-Service -Name WinRM -ErrorAction SilentlyContinue;if($s -and $s.Status -eq 'Running'){$active=1}}catch{};try{$p=Get-NetTCPConnection -State Listen -LocalPort 5985,5986 -ErrorAction SilentlyContinue;if($p){$active=1}}catch{};$active"`) do set "WINRM_ACTIVE=%%a"
powershell -NoProfile -Command "$lines=@();$s=Get-Service -Name WinRM -ErrorAction SilentlyContinue;if($s){$lines+='    WinRM service: Status={0}, StartType={1}' -f $s.Status,$s.StartType}else{$lines+='    WinRM service: unavailable or not installed'};$p=@(Get-NetTCPConnection -State Listen -LocalPort 5985,5986 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty LocalPort -Unique);if($p.Count -gt 0){$lines+='    WinRM listening ports: {0}' -f ($p -join ', ')}else{$lines+='    WinRM listening ports (5985/5986): none'};$lines | ForEach-Object{Write-Output $_};Add-Content -LiteralPath $env:RPT -Value $lines -Encoding Default"
call :log ""

call :log "[8/11] Ports open to the network (listening):"
powershell -NoProfile -Command "$lines=@();try{$rows=@(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object {$_.LocalAddress -eq '0.0.0.0' -or $_.LocalAddress -eq '::'} | Sort-Object LocalPort -Unique | Select-Object -First 15 LocalPort,@{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}});if($rows.Count -gt 0){$txt=($rows | Format-Table -AutoSize | Out-String).TrimEnd();$lines+=$txt -split '\r?\n'}else{$lines+='    (none)'}}catch{$lines+='    (unable to query listening ports)'};$lines | ForEach-Object{Write-Output $_};Add-Content -LiteralPath $env:RPT -Value $lines -Encoding Default"
call :log ""

call :log "[9/11] Who is connected to the Internet right now (top 5):"
powershell -NoProfile -Command "$lines=@();try{$rows=@(Get-NetTCPConnection -State Established -ErrorAction Stop | Group-Object OwningProcess | Sort-Object Count -Descending | Select-Object -First 5);if($rows.Count -gt 0){foreach($r in $rows){$pn=(Get-Process -Id $r.Name -ErrorAction SilentlyContinue).ProcessName;if(-not $pn){$pn='PID ' + $r.Name};$lines+='    {0}  connections: {1}' -f $pn,$r.Count}}else{$lines+='    (no established connections)'}}catch{$lines+='    (unable to query established connections)'};$lines | ForEach-Object{Write-Output $_};Add-Content -LiteralPath $env:RPT -Value $lines -Encoding Default"
call :log ""

call :log "[10/11] Persistence and Triage (Read-only):"
call :log "  -- Startup items (Registry Run/RunOnce + Startup folders):"
powershell -NoProfile -Command "$lines=@();$keys=@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce');$skip=@('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider');foreach($k in $keys){if(Test-Path $k){$item=Get-ItemProperty -Path $k -ErrorAction SilentlyContinue;if($item){foreach($p in $item.PSObject.Properties){if($skip -notcontains $p.Name){$short=$k -replace '^HKLM:\\','HKLM\' -replace '^HKCU:\\','HKCU\';$lines+='    [{0}] {1} = {2}' -f $short,$p.Name,$p.Value}}}}};foreach($f in @([Environment]::GetFolderPath('Startup'),[Environment]::GetFolderPath('CommonStartup'))){if($f -and (Test-Path $f)){Get-ChildItem -LiteralPath $f -File -ErrorAction SilentlyContinue | Where-Object {$_.Name -ne 'desktop.ini'} | ForEach-Object {$lines+='    [StartupFolder] {0} -> {1}' -f $_.Name,$_.FullName}}};if($lines.Count -eq 0){$lines+='    (none found)'};$lines | ForEach-Object{Write-Output $_};Add-Content -LiteralPath $env:RPT -Value $lines -Encoding Default"

call :log "  -- Suspicious Scheduled Tasks or Services (AppData / Temp / Users\Public):"
powershell -NoProfile -Command "$rx='(?i)(\\AppData\\|\\Temp\\|\\Users\\Public\\)';$lines=@();$cnt=0;try{$tasks=@(Get-ScheduledTask -ErrorAction Stop);foreach($t in $tasks){foreach($a in $t.Actions){$cmd=('{0} {1}' -f $a.Execute,$a.Arguments).Trim();if($cmd -match $rx){$cnt++;$lines+='    [!] Suspicious Task: {0}{1} ({2}) -> {3}' -f $t.TaskPath,$t.TaskName,$t.State,$cmd}}}}catch{$lines+='    Scheduled Tasks query unavailable'};$svcOk=$false;try{$svcs=@(Get-CimInstance Win32_Service -ErrorAction Stop);$svcOk=$true;foreach($s in $svcs){if($s.PathName -and $s.PathName -match $rx){$cnt++;$lines+='    [!] Suspicious Service: {0} ({1}/{2}) -> {3}' -f $s.Name,$s.State,$s.StartMode,$s.PathName}}}catch{};if(-not $svcOk){$rsvcs=@(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\*' -ErrorAction SilentlyContinue);if($rsvcs.Count -gt 0){foreach($r in $rsvcs){if($r.ImagePath -and $r.ImagePath -match $rx){$cnt++;$lines+='    [!] Suspicious Service (Reg): {0} -> {1}' -f $r.PSChildName,$r.ImagePath}}}else{$lines+='    Services query unavailable'}};if($cnt -eq 0){$lines+='    No tasks or services found running from AppData, Temp, or Users\Public.'};$lines | ForEach-Object{Write-Output $_};Add-Content -LiteralPath $env:RPT -Value $lines -Encoding Default"
for /f "usebackq delims=" %%a in (`powershell -NoProfile -Command "(Select-String -LiteralPath $env:RPT -Pattern '^\s+\[!\] Suspicious (Task|Service)' | Measure-Object).Count"`) do set "TRIAGE_SUSP=%%a"

call :log "  -- Recent Defender detections/warnings and failed logons (4625):"
powershell -NoProfile -Command "$lines=@();$defFound=$false;try{$th=@(Get-MpThreatDetection -ErrorAction Stop | Sort-Object InitialDetectionTime -Descending | Select-Object -First 5);if($th.Count -gt 0){$defFound=$true;foreach($t in $th){$lines+='    [!] Defender Detection: {0:yyyy-MM-dd HH:mm} ThreatID={1} Resources={2}' -f $t.InitialDetectionTime,$t.ThreatID,($t.Resources -join '; ')}}}catch{};try{$ev=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';Id=1116,1117,1006,1007,1008,1015,5001,5007} -MaxEvents 5 -ErrorAction Stop);if($ev.Count -gt 0){$defFound=$true;foreach($e in $ev){$msg=($e.Message -split '\r?\n')[0];$lines+='    [Defender Event {0}] {1:yyyy-MM-dd HH:mm} - {2}' -f $e.Id,$e.TimeCreated,$msg}}}catch{};if(-not $defFound){$lines+='    Defender detections/warnings: none recent (or log unavailable).'};try{$fl=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} -MaxEvents 5 -ErrorAction Stop);if($fl.Count -gt 0){foreach($f in $fl){$user=$f.Properties[5].Value;$ip=$f.Properties[19].Value;$lt=$f.Properties[10].Value;$lines+='    [Failed Logon 4625] {0:yyyy-MM-dd HH:mm} User={1} LogonType={2} SourceIP={3}' -f $f.TimeCreated,$user,$lt,$ip}}else{$lines+='    Failed logon events (4625): none recent.'}}catch{$lines+='    Failed logon events (4625): unavailable (requires Administrator privileges or no events).'};$lines | ForEach-Object{Write-Output $_};Add-Content -LiteralPath $env:RPT -Value $lines -Encoding Default"
call :log ""

echo [11/11] Analyzing...
echo.
echo ==================================================
echo    Findings
echo ==================================================
>> "%RPT%" echo ==================================================
>> "%RPT%" echo    Findings and Score
>> "%RPT%" echo ==================================================

if %AVCNT% GTR 1 if %TPAV_ACTIVE% EQU 1 (
    if %RTP% EQU 0 (
        call :log "    [i] Windows Defender real-time/signatures are passive due to active third-party AV (no penalty)."
    ) else if %AMS% EQU 0 (
        call :log "    [i] Windows Defender AM service is passive due to active third-party AV (no penalty)."
    ) else if %SIGAGE% GTR 7 (
        call :add "Antivirus signatures are %SIGAGE% days old. Source: Windows Defender." & set "D_SIG=10"
    )
) else if %AVCNT% GTR 1 (
    if %RTP% EQU 0 (
        call :add "Real-time protection appears OFF across installed antivirus products." & set "D_AV=30"
    ) else if %SIGAGE% GTR 7 (
        call :add "Antivirus signatures are %SIGAGE% days old. Source: Windows Defender." & set "D_SIG=10"
    )
) else (
    if %RTP% EQU 0 call :add "Real-time protection is OFF. Source: Windows Defender." & set "D_AV=30"
    if %SIGAGE% GTR 7 call :add "Antivirus signatures are %SIGAGE% days old. Source: Windows Defender." & set "D_SIG=10"
)
if %FWOFF% GTR 0 call :add "Firewall is OFF on %FWOFF% profile. Source: Windows Firewall." & set /a D_FW=%FWOFF%*10
if "%RDPDENY%"=="0" call :add "Remote Desktop is enabled. Source: Windows settings." & set "D_RDP=15"
if %SMB1% EQU 1 call :add "SMBv1 old protocol is enabled. Source: Windows features." & set "D_SMB=15"
if %UAC% EQU 0 call :add "UAC is turned off. Source: Windows settings." & set "D_UAC=20"
if %GUEST% EQU 1 call :add "Guest account is enabled. Source: Accounts." & set "D_GUEST=5"
if %UPDDAYS% GTR 60 call :add "No Windows update installed for %UPDDAYS% days. Source: Windows Update." & set "D_UPD=15"
if %ADM% GTR 2 call :add "More than 2 administrator accounts: %ADM%. Source: Accounts." & set "D_ADM=5"
if %BL_SUP% EQU 1 (
    if %BL_STATE% EQU 0 call :add "Drive C: is not BitLocker encrypted on supported edition (%BL_ED%). Source: BitLocker." & set "D_BL=10"
    if %BL_STATE% EQU 2 call :add "Drive C: BitLocker protection is suspended (%BL_ED%). Source: BitLocker." & set "D_BL=10"
)
if %AR_VAL% NEQ 255 call :add "AutoRun/AutoPlay is not disabled for all drives (NoDriveTypeAutoRun=%AR_VAL%). Source: Explorer Policy." & set "D_AR=5"
if %WINRM_ACTIVE% EQU 1 call :add "WinRM is active or listening on ports 5985/5986. Source: WinRM." & set "D_WINRM=10"

call :score
echo.
call :log "Security score before any change: %SCORE% out of 100"
set "SCORE_BEFORE=%SCORE%"
if %ISSUES% EQU 0 goto :HEALTHY
echo.
echo Found %ISSUES% item^(s^). Nothing has been changed so far.
if %TRIAGE_SUSP% GTR 0 echo Also flagged %TRIAGE_SUSP% persistence triage item^(s^) above for manual review.
echo.
if "%ADMIN%"=="0" (
    echo To apply fixes, close this window and run the file as Administrator.
    >> "%RPT%" echo Note: Not running as Administrator; no fixes could be applied.
    set /a PENDING=%ISSUES%
    goto :FINAL
)

:FIX_RTP
if %D_AV% EQU 0 goto :FIX_FW
choice /c YN /m "Turn Defender real-time protection back ON "
if errorlevel 2 goto :RTP_NO
powershell -NoProfile -Command "Set-MpPreference -DisableRealtimeMonitoring $false" >nul 2>&1
for /f "usebackq tokens=1" %%a in (`powershell -NoProfile -Command "$m=Get-MpComputerStatus -ErrorAction SilentlyContinue;if($m){[int]$m.RealTimeProtectionEnabled}else{-1}"`) do set "RTP=%%a"
call :log "    [FIX] Defender real-time protection: Before=0, After=%RTP%"
if "%RTP%"=="1" (set "D_AV=0" & set /a FIXED+=1 & goto :FIX_FW)
echo Could not confirm. Open Windows Security and turn it on manually.
:RTP_NO
set /a PENDING+=1

:FIX_FW
if %D_FW% EQU 0 goto :FIX_RDP
echo.
choice /c YN /m "Turn the Firewall ON for all profiles "
if errorlevel 2 goto :FW_NO
powershell -NoProfile -Command "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True" >nul 2>&1
for /f "usebackq delims=" %%a in (`powershell -NoProfile -Command "(Get-NetFirewallProfile | Where-Object {$_.Enabled -eq 'False'} | Measure-Object).Count"`) do set "FWOFF=%%a"
call :log "    [FIX] Firewall profiles still OFF after change: %FWOFF%"
if "%FWOFF%"=="0" (set "D_FW=0" & set /a FIXED+=1 & goto :FIX_RDP)
:FW_NO
set /a PENDING+=1

:FIX_RDP
if %D_RDP% EQU 0 goto :FIX_SMB
echo.
echo Note: if you use Remote Desktop to reach this PC, answer N.
choice /c YN /m "Disable Remote Desktop "
if errorlevel 2 goto :RDP_NO
powershell -NoProfile -Command "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 1" >nul 2>&1
for /f "usebackq delims=" %%a in (`powershell -NoProfile -Command "(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections"`) do set "RDPDENY=%%a"
call :log "    [FIX] Remote Desktop: Before=enabled, After (1=disabled)=%RDPDENY%"
if "%RDPDENY%"=="1" (set "D_RDP=0" & set /a FIXED+=1 & goto :FIX_SMB)
:RDP_NO
set /a PENDING+=1

:FIX_SMB
if %D_SMB% EQU 0 goto :FIX_GUEST
echo.
choice /c YN /m "Disable the old SMBv1 protocol "
if errorlevel 2 goto :SMB_NO
powershell -NoProfile -Command "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force" >nul 2>&1
for /f "usebackq delims=" %%a in (`powershell -NoProfile -Command "try{[int](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol}catch{-1}"`) do set "SMB1=%%a"
call :log "    [FIX] SMBv1: Before=1, After=%SMB1%"
if "%SMB1%"=="0" (set "D_SMB=0" & set /a FIXED+=1 & goto :FIX_GUEST)
:SMB_NO
set /a PENDING+=1

:FIX_GUEST
if %D_GUEST% EQU 0 goto :FIX_AR
echo.
choice /c YN /m "Disable the Guest account "
if errorlevel 2 goto :GUEST_NO
powershell -NoProfile -Command "Get-LocalUser | Where-Object {$_.SID.Value -like '*-501'} | Disable-LocalUser" >nul 2>&1
for /f "usebackq delims=" %%a in (`powershell -NoProfile -Command "try{[int](Get-LocalUser | Where-Object {$_.SID.Value -like '*-501'}).Enabled}catch{0}"`) do set "GUEST=%%a"
call :log "    [FIX] Guest account: Before=1, After=%GUEST%"
if "%GUEST%"=="0" (set "D_GUEST=0" & set /a FIXED+=1 & goto :FIX_AR)
:GUEST_NO
set /a PENDING+=1

:FIX_AR
if %D_AR% EQU 0 goto :FIX_WINRM
echo.
choice /c YN /m "Disable AutoRun for all drives (set NoDriveTypeAutoRun=255) "
if errorlevel 2 goto :AR_NO
powershell -NoProfile -Command "$p='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer';if(!(Test-Path $p)){New-Item -Path $p -Force | Out-Null};Set-ItemProperty -Path $p -Name NoDriveTypeAutoRun -Value 255 -Type DWord" >nul 2>&1
for /f "usebackq delims=" %%a in (`powershell -NoProfile -Command "try{$v=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -ErrorAction Stop).NoDriveTypeAutoRun;if($null -ne $v){[int]$v}else{-1}}catch{-1}"`) do set "AR_VAL=%%a"
call :log "    [FIX] NoDriveTypeAutoRun (HKLM): After=%AR_VAL%"
if "%AR_VAL%"=="255" (set "D_AR=0" & set /a FIXED+=1 & goto :FIX_WINRM)
:AR_NO
set /a PENDING+=1

:FIX_WINRM
if %D_WINRM% EQU 0 goto :ADVISORY
echo.
echo Note: if you use PowerShell Remoting / WinRM to manage this PC, answer N.
choice /c YN /m "Stop and disable the WinRM service "
if errorlevel 2 goto :WINRM_NO
powershell -NoProfile -Command "Stop-Service -Name WinRM -Force -ErrorAction SilentlyContinue;Set-Service -Name WinRM -StartupType Disabled -ErrorAction SilentlyContinue" >nul 2>&1
for /f "usebackq delims=" %%a in (`powershell -NoProfile -Command "$active=0;try{$s=Get-Service -Name WinRM -ErrorAction SilentlyContinue;if($s -and $s.Status -eq 'Running'){$active=1}}catch{};try{$p=Get-NetTCPConnection -State Listen -LocalPort 5985,5986 -ErrorAction SilentlyContinue;if($p){$active=1}}catch{};$active"`) do set "WINRM_ACTIVE=%%a"
call :log "    [FIX] WinRM active after change (1=yes, 0=no): %WINRM_ACTIVE%"
if "%WINRM_ACTIVE%"=="0" (set "D_WINRM=0" & set /a FIXED+=1 & goto :ADVISORY)
:WINRM_NO
set /a PENDING+=1

:ADVISORY
if %D_UAC% GTR 0 (
    echo.
    echo Advice: turn UAC back on from Control Panel, User Accounts, Change User Account Control settings.
    set /a PENDING+=1
)
if %D_ADM% GTR 0 (
    echo.
    echo Advice: review the administrator accounts listed above and remove the ones you do not recognize.
    set /a PENDING+=1
)
if %D_SIG% GTR 0 (
    echo.
    echo Advice: open Windows Security, Virus and threat protection, Protection updates, then press Check for updates.
    set /a PENDING+=1
)
if %D_BL% GTR 0 (
    echo.
    echo Advice: enable BitLocker on C: via Control Panel ^> BitLocker Drive Encryption ^(back up your recovery key first^).
    set /a PENDING+=1
)
if %D_UPD% GTR 0 (
    echo.
    choice /c YN /m "Open Windows Update so you can install updates "
    if not errorlevel 2 start "" ms-settings:windowsupdate
    set /a PENDING+=1
)
goto :FINAL

:HEALTHY
echo.
if %TRIAGE_SUSP% GTR 0 (
    echo Result: Security score is 100/100, but %TRIAGE_SUSP% persistence triage warning^(s^) require manual review.
    >> "%RPT%" echo Status: Healthy ^(review %TRIAGE_SUSP% persistence triage warnings^)
) else (
    echo Result: No security issues found. No changes were made.
    >> "%RPT%" echo Status: Healthy
)
goto :END

:FINAL
call :score
echo.
echo ==================================================
echo Security score: before %SCORE_BEFORE%  -  after %SCORE% out of 100
if %PENDING% GTR 0 (
    set "ST=Issue detected, approval required"
) else (
    set "ST=Issue detected and repaired"
)
echo Final Status: %ST%
>> "%RPT%" echo Final Status: %ST% - score %SCORE_BEFORE% to %SCORE% out of 100
goto :END

:END
echo.
echo Report saved to: %RPT%
echo.
pause
endlocal
exit /b

:log
if "%~1"=="" goto :log_blank
echo %~1
>> "%RPT%" echo %~1
exit /b
:log_blank
echo.
>> "%RPT%" echo.
exit /b

:add
set /a ISSUES+=1
echo  [!] %~1
>> "%RPT%" echo  [!] %~1
exit /b

:score
set /a DEDUCT=D_AV+D_SIG+D_FW+D_RDP+D_SMB+D_UAC+D_GUEST+D_UPD+D_ADM+D_BL+D_AR+D_WINRM
set /a SCORE=100-DEDUCT
if %SCORE% LSS 0 set "SCORE=0"
exit /b
