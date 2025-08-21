param(
    [string]$OutputPath = "C:\IncidentResponse\$(Get-Date -Format 'yyyyMMdd_HHmmss')",
    [switch]$Verbose
)

if (-NOT ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
    Write-Error "이 스크립트는 관리자 권한으로 실행되어야 합니다."
    exit 1
}

if (!(Test-Path $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}

Write-Host "Windows 침해사고 대응 스크립트 시작" -ForegroundColor Green
Write-Host "출력 경로: $OutputPath" -ForegroundColor Yellow
Write-Host "시작 시간: $(Get-Date)" -ForegroundColor Yellow

Write-Host "`n[1] 시스템 기본 정보 수집 중..." -ForegroundColor Cyan
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$SystemInfo = [ordered]@{
    ComputerName   = $env:COMPUTERNAME
    Domain         = $env:USERDOMAIN
    Username       = $env:USERNAME
    OSVersion      = $os.Caption
    Architecture   = $os.OSArchitecture
    LastBootTime   = $os.LastBootUpTime
    TotalMemoryGB  = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
    Timezone       = (Get-TimeZone).DisplayName
}
$SystemInfo | ConvertTo-Json -Depth 4 | Out-File "$OutputPath\01_SystemInfo.json" -Encoding UTF8

Write-Host "[2] 실행 중인 프로세스 정보 수집 중..." -ForegroundColor Cyan
$procList = Get-Process | ForEach-Object {
    $p = $_
    $vi = $null
    $st = $null
    try { $st = $p.StartTime } catch {}
    if ($p.Path) {
        try { $vi = (Get-Item -LiteralPath $p.Path -ErrorAction SilentlyContinue).VersionInfo } catch {}
    }
    [pscustomobject]@{
        Name      = $p.Name
        Id        = $p.Id
        CPU       = $p.CPU
        WorkingSet= $p.WorkingSet64
        StartTime = $st
        Path      = $p.Path
        Company   = if($vi){$vi.CompanyName}else{$null}
        FileVer   = if($vi){$vi.FileVersion}else{$null}
    }
}
$procList | Export-Csv "$OutputPath\02_RunningProcesses.csv" -NoTypeInformation -Encoding UTF8

Write-Host "[3] 네트워크 연결 정보 수집 중..." -ForegroundColor Cyan
Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess |
    Export-Csv "$OutputPath\03_NetworkConnections.csv" -NoTypeInformation -Encoding UTF8

Write-Host "[4] 서비스 정보 수집 중..." -ForegroundColor Cyan
Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, PathName, ProcessId |
    Export-Csv "$OutputPath\04_Services.csv" -NoTypeInformation -Encoding UTF8

Write-Host "[5] 자동 시작 프로그램 수집 중..." -ForegroundColor Cyan
$StartupPrograms = @()
$RunKeys = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
)
foreach ($key in $RunKeys) {
    try {
        $items = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
        if ($items) {
            $items.PSObject.Properties | Where-Object { $_.Name -notlike "PS*" } | ForEach-Object {
                $StartupPrograms += [PSCustomObject]@{
                    Location = $key
                    Name     = $_.Name
                    Command  = $_.Value
                }
            }
        }
    } catch {}
}
$StartupPrograms | Export-Csv "$OutputPath\05_StartupPrograms.csv" -NoTypeInformation -Encoding UTF8

Write-Host "[6] 이벤트 로그 수집 중..." -ForegroundColor Cyan
$EventLogs = @("System", "Security", "Application")
$StartTime = (Get-Date).AddDays(-1)
foreach ($LogName in $EventLogs) {
    try {
        Get-WinEvent -FilterHashtable @{LogName=$LogName; StartTime=$StartTime} -ErrorAction SilentlyContinue |
            Select-Object TimeCreated, Id, LevelDisplayName, LogName, Message |
            Export-Csv "$OutputPath\06_EventLog_$LogName.csv" -NoTypeInformation -Encoding UTF8
    } catch {}
}

Write-Host "[7] 사용자 계정 정보 수집 중..." -ForegroundColor Cyan
Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, PasswordExpires, UserMayChangePassword, PasswordRequired |
    Export-Csv "$OutputPath\07_UserAccounts.csv" -NoTypeInformation -Encoding UTF8

Write-Host "[8] 설치된 프로그램 정보 수집 중..." -ForegroundColor Cyan
$uninstallKeys = @(
 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
Get-ItemProperty $uninstallKeys -ErrorAction SilentlyContinue |
  Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation |
  Export-Csv "$OutputPath\08_InstalledPrograms.csv" -NoTypeInformation -Encoding UTF8

Write-Host "[9] 공유 폴더 정보 수집 중..." -ForegroundColor Cyan
Get-SmbShare | Select-Object Name, Path, Description, CurrentUsers, FolderEnumerationMode, CachingMode |
    Export-Csv "$OutputPath\09_SharedFolders.csv" -NoTypeInformation -Encoding UTF8

Write-Host "[10] DNS 캐시 정보 수집 중..." -ForegroundColor Cyan
Get-DnsClientCache | Select-Object RecordName, RecordType, Status, TimeToLive, Data |
    Export-Csv "$OutputPath\10_DNSCache.csv" -NoTypeInformation -Encoding UTF8

Write-Host "[11] 방화벽 규칙 수집 중..." -ForegroundColor Cyan
Get-NetFirewallRule | Where-Object {$_.Enabled -eq $true} |
    Select-Object DisplayName, Direction, Action, Profile, Enabled |
    Export-Csv "$OutputPath\11_FirewallRules.csv" -NoTypeInformation -Encoding UTF8

Write-Host "[12] 예약된 작업 수집 중..." -ForegroundColor Cyan
Get-ScheduledTask | Where-Object {$_.State -ne "Disabled"} |
    Select-Object TaskName, TaskPath, State, LastRunTime, NextRunTime, Author, Description |
    Export-Csv "$OutputPath\12_ScheduledTasks.csv" -NoTypeInformation -Encoding UTF8

Write-Host "[13] Prefetch 파일 정보 수집 중..." -ForegroundColor Cyan
if (Test-Path "C:\Windows\Prefetch") {
    Get-ChildItem "C:\Windows\Prefetch" -Filter "*.pf" |
        Select-Object Name, Length, CreationTime, LastWriteTime, LastAccessTime |
        Export-Csv "$OutputPath\13_PrefetchFiles.csv" -NoTypeInformation -Encoding UTF8
}

Write-Host "[14] 환경 변수 수집 중..." -ForegroundColor Cyan
Get-ChildItem Env: | Select-Object Name, Value |
    Export-Csv "$OutputPath\14_EnvironmentVariables.csv" -NoTypeInformation -Encoding UTF8

Write-Host "[15] USB 디바이스 연결 기록 수집 중..." -ForegroundColor Cyan
$usbPath = 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR'
if (Test-Path $usbPath) {
    Get-ChildItem $usbPath -Recurse -ErrorAction SilentlyContinue |
      ForEach-Object {
        try {
          $p = Get-ItemProperty -Path $_.PsPath -ErrorAction SilentlyContinue
          [pscustomobject]@{
            KeyPath      = $_.Name
            FriendlyName = $p.FriendlyName
            Mfg          = $p.Mfg
            Class        = $p.Class
            Service      = $p.Service
          }
        } catch {}
      } | Export-Csv "$OutputPath\15_USBDevices.csv" -NoTypeInformation -Encoding UTF8
}

Write-Host "[16] 보안 정책 정보 수집 중..." -ForegroundColor Cyan
$SecurityPolicies = @{
    UAC             = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System").EnableLUA
    WindowsDefender = (Get-MpComputerStatus).RealTimeProtectionEnabled
    WindowsUpdate   = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" -ErrorAction SilentlyContinue).NoAutoUpdate
}
$SecurityPolicies | ConvertTo-Json -Depth 4 | Out-File "$OutputPath\16_SecurityPolicies.json" -Encoding UTF8

Write-Host "[17] 중요 시스템 파일 해시 계산 중..." -ForegroundColor Cyan
$SystemFiles = @(
    "$env:SystemRoot\System32\ntdll.dll",
    "$env:SystemRoot\System32\kernel32.dll",
    "$env:SystemRoot\System32\user32.dll",
    "$env:SystemRoot\System32\advapi32.dll"
)
$FileHashes = foreach ($file in $SystemFiles) {
    if (Test-Path $file) {
        $hash = Get-FileHash -Path $file -Algorithm SHA256
        [PSCustomObject]@{
            FilePath     = $file
            SHA256       = $hash.Hash
            LastWriteTime= (Get-Item $file).LastWriteTime
        }
    }
}
$FileHashes | Export-Csv "$OutputPath\17_SystemFileHashes.csv" -NoTypeInformation -Encoding UTF8

Write-Host "[18] 메모리 덤프 생성 여부 확인..." -ForegroundColor Cyan
$CreateMemoryDump = Read-Host "메모리 덤프를 생성하시겠습니까? (y/N)"
if ($CreateMemoryDump -eq "y" -or $CreateMemoryDump -eq "Y") {
    Write-Host "메모리 덤프 생성 중..." -ForegroundColor Yellow
    try {
        Write-Host "메모리 덤프 도구가 설치되어 있지 않습니다. 수동으로 생성해주세요." -ForegroundColor Red
    } catch {}
}

Write-Host "[19] 수집 요약 보고서 생성 중..." -ForegroundColor Cyan
function CountIfExists($p){ if(Test-Path $p){ (Import-Csv $p).Count } else { 0 } }
$Summary = @"
Windows 침해사고 대응 데이터 수집 완료

수집 시간: $(Get-Date)
수집 시스템: $($SystemInfo.ComputerName)
운영체제: $($SystemInfo.OSVersion)
수집 경로: $OutputPath

수집된 데이터:
- 시스템 기본 정보
- 실행 중인 프로세스 ($(CountIfExists "$OutputPath\02_RunningProcesses.csv")개)
- 네트워크 연결 ($(CountIfExists "$OutputPath\03_NetworkConnections.csv")개)
- 서비스 ($(CountIfExists "$OutputPath\04_Services.csv")개)
- 자동 시작 프로그램 ($(CountIfExists "$OutputPath\05_StartupPrograms.csv")개)
- 이벤트 로그 (최근 24시간)
- 사용자 계정 ($(CountIfExists "$OutputPath\07_UserAccounts.csv")개)
- 설치된 프로그램 ($(CountIfExists "$OutputPath\08_InstalledPrograms.csv")개)
- 공유 폴더 ($(CountIfExists "$OutputPath\09_SharedFolders.csv")개)
- DNS 캐시 ($(CountIfExists "$OutputPath\10_DNSCache.csv")개)
- 방화벽 규칙 ($(CountIfExists "$OutputPath\11_FirewallRules.csv")개)
- 예약된 작업 ($(CountIfExists "$OutputPath\12_ScheduledTasks.csv")개)
- Prefetch 파일 ($(CountIfExists "$OutputPath\13_PrefetchFiles.csv")개)
- 환경 변수 ($(CountIfExists "$OutputPath\14_EnvironmentVariables.csv")개)
- USB 디바이스 기록 ($(CountIfExists "$OutputPath\15_USBDevices.csv")개)
- 보안 정책 정보
- 시스템 파일 해시
"@
$Summary | Out-File "$OutputPath\00_CollectionSummary.txt" -Encoding UTF8

Write-Host "`n데이터 수집이 완료되었습니다!" -ForegroundColor Green
Write-Host "수집 경로: $OutputPath" -ForegroundColor Yellow
Write-Host "완료 시간: $(Get-Date)" -ForegroundColor Yellow

Write-Host "`n수집된 파일 목록:" -ForegroundColor Cyan
Get-ChildItem $OutputPath | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize

Write-Host "`n스크립트 실행이 완료되었습니다." -ForegroundColor Green
