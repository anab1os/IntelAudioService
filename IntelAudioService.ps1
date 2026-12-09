#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Artifact Cleaner + Soft Spoofer v2.0
.DESCRIPTION
    Interactive console menu for full system artifact cleaning and soft HWID spoofing
    (MAC, MachineGuid, Volume Serial, ComputerName).
    Supports both interactive mode and classic parameter mode for automation / fileless.
.NOTES
    Run as Administrator. Reboot recommended after aggressive clean or spoof.
#>

param(
    [switch]$DryRun,
    [string[]]$ExtraKeywords = @(),
    [switch]$SkipUSN,
    [switch]$SkipEventLogs,
    [switch]$Aggressive,
    [switch]$NoMenu
)

$ErrorActionPreference = "SilentlyContinue"
$ProgressPreference = "SilentlyContinue"
$Host.UI.RawUI.WindowTitle = "Artifact Cleaner + Soft Spoofer v2.0"

$script:Config = @{
    Prefetch      = $true
    Temp          = $true
    Recent        = $true
    Amcache       = $true
    Registry      = $true
    ShimCache     = $true
    PSReadLine    = $true
    EventLogs     = $true
    WER           = $true
    USN           = $true
    ThumbCache    = $true
    Residual      = $true
    SelfTraces    = $true
    DefenderHist  = $false
    Aggressive    = $false
    DryRun        = $false
}

$script:Keywords = @(
    "cheat","hack","inject","loader","mapper","kdmapper","iqvw64e","spoofer",
    "aimbot","wallhack","esp","bypass","ring0","drv","sys","hwid","serial",
    "vanguard","eac","battleye","faceit","vac","easyanticheat",
    "networkcap","anab1os","orbdiff","fileless","consolehost_history",
    "downloadstring","iex","invoke-expression","webclient","artifactcleaner","intelaudioservice"
) + $ExtraKeywords

function Write-Status($msg, $color = "Cyan") { Write-Host "[*] $msg" -ForegroundColor $color }
function Write-Ok($msg)     { Write-Host "[+] $msg" -ForegroundColor Green }
function Write-Warn($msg)   { Write-Host "[!] $msg" -ForegroundColor Yellow }
function Write-Err($msg)    { Write-Host "[-] $msg" -ForegroundColor Red }
function Write-Title($msg)  { Write-Host $msg -ForegroundColor Magenta }

function Pause-Menu {
    Write-Host ""
    Write-Host "Press any key to continue..." -ForegroundColor DarkGray
    $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
}

function Test-Admin {
    $current = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($current)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Show-Header {
    Clear-Host
    Write-Host ""
    Write-Host "  +==================================================+" -ForegroundColor Magenta
    Write-Host "  |     Artifact Cleaner + Soft Spoofer  v2.0        |" -ForegroundColor Magenta
    Write-Host "  +==================================================+" -ForegroundColor Magenta
    Write-Host ""
}

function Clear-RegKeyValues($path, $filter = $null) {
    if (-not (Test-Path $path)) { return 0 }
    $count = 0
    try {
        $props = Get-ItemProperty $path -ErrorAction SilentlyContinue
        if ($props) {
            $props.PSObject.Properties | Where-Object {
                $_.Name -notin @("PSPath","PSParentPath","PSChildName","PSDrive","PSProvider")
            } | ForEach-Object {
                $name = $_.Name
                $shouldRemove = $true
                if ($filter) {
                    $shouldRemove = $false
                    foreach ($k in $filter) {
                        if ($name -match $k) { $shouldRemove = $true; break }
                    }
                }
                if ($shouldRemove) {
                    if (-not $script:Config.DryRun) {
                        Remove-ItemProperty -Path $path -Name $name -Force -ErrorAction SilentlyContinue
                    }
                    $count++
                }
            }
        }
    } catch {}
    return $count
}

function Clear-RegKey($path) {
    if (Test-Path $path) {
        if (-not $script:Config.DryRun) {
            Remove-Item $path -Recurse -Force -ErrorAction SilentlyContinue
        }
        return 1
    }
    return 0
}

function Invoke-CleanPrefetch {
    Write-Status "Cleaning Prefetch..."
    $prefetch = "$env:SystemRoot\Prefetch"
    $count = 0
    if (Test-Path $prefetch) {
        $files = Get-ChildItem $prefetch -Filter "*.pf" -ErrorAction SilentlyContinue
        foreach ($f in $files) {
            $match = $false
            foreach ($k in $script:Keywords) {
                if ($f.Name -match $k) { $match = $true; break }
            }
            if ($f.Name -match "POWERSHELL|PWSH|CONHOST") { $match = $true }
            if ($match -or $script:Config.Aggressive) {
                if (-not $script:Config.DryRun) { Remove-Item $f.FullName -Force -ErrorAction SilentlyContinue }
                $count++
            }
        }
        if ($script:Config.Aggressive -and -not $script:Config.DryRun) {
            Get-ChildItem $prefetch -Filter "*.pf" | Remove-Item -Force -ErrorAction SilentlyContinue
            $count = $files.Count
        }
    }
    Write-Ok "Prefetch: $count files"
}

function Invoke-CleanTemp {
    Write-Status "Cleaning temporary directories..."
    $tempPaths = @(
        $env:TEMP,
        "$env:LOCALAPPDATA\Temp",
        "$env:SystemRoot\Temp",
        "$env:SystemRoot\ServiceProfiles\LocalService\AppData\Local\Temp",
        "$env:SystemRoot\ServiceProfiles\NetworkService\AppData\Local\Temp"
    )
    $tempCount = 0
    foreach ($tp in $tempPaths) {
        if (Test-Path $tp) {
            Get-ChildItem $tp -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
                if (-not $script:Config.DryRun) {
                    try {
                        if ($_.PSIsContainer) { Remove-Item $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }
                        else { Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue }
                        $tempCount++
                    } catch {}
                } else { $tempCount++ }
            }
        }
    }
    Write-Ok "Temp: ~$tempCount items"
}

function Invoke-CleanRecent {
    Write-Status "Cleaning Recent and Jump Lists..."
    $recentPaths = @(
        "$env:APPDATA\Microsoft\Windows\Recent",
        "$env:APPDATA\Microsoft\Windows\Recent\AutomaticDestinations",
        "$env:APPDATA\Microsoft\Windows\Recent\CustomDestinations"
    )
    $count = 0
    foreach ($rp in $recentPaths) {
        if (Test-Path $rp) {
            Get-ChildItem $rp -Force -ErrorAction SilentlyContinue | ForEach-Object {
                if (-not $script:Config.DryRun) { Remove-Item $_.FullName -Force -Recurse -ErrorAction SilentlyContinue }
                $count++
            }
        }
    }
    Write-Ok "Recent/JumpLists: $count items"
}

function Invoke-CleanAmcache {
    Write-Status "Handling Amcache.hve..."
    $amcache = "$env:SystemRoot\AppCompat\Programs\Amcache.hve"
    $amLogs = @(
        "$env:SystemRoot\AppCompat\Programs\Amcache.hve.LOG1",
        "$env:SystemRoot\AppCompat\Programs\Amcache.hve.LOG2"
    )
    if (Test-Path $amcache) {
        if (-not $script:Config.DryRun) {
            takeown /f $amcache /a 2>$null | Out-Null
            icacls $amcache /grant Administrators:F 2>$null | Out-Null
            try {
                Move-Item $amcache "$amcache.bak" -Force -ErrorAction Stop
                Write-Ok "Amcache moved (rebuilds after reboot)"
            } catch {
                cmd /c "del /f /q `"$amcache`"" 2>$null
                Write-Warn "Amcache force-deleted"
            }
            foreach ($log in $amLogs) {
                if (Test-Path $log) { Remove-Item $log -Force -ErrorAction SilentlyContinue }
            }
        } else { Write-Ok "Amcache would be cleared" }
    } else { Write-Warn "Amcache.hve not present" }
}

function Invoke-CleanRegistry {
    Write-Status "Cleaning registry execution traces..."
    $regCount = 0
    $userAssistBase = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
    if (Test-Path $userAssistBase) {
        Get-ChildItem $userAssistBase -ErrorAction SilentlyContinue | ForEach-Object {
            $countPath = Join-Path $_.PSPath "Count"
            if (Test-Path $countPath) { $regCount += Clear-RegKeyValues $countPath }
        }
    }
    $bamPaths = @(
        "HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
        "HKLM:\SYSTEM\CurrentControlSet\Services\dam\State\UserSettings"
    )
    foreach ($bp in $bamPaths) {
        if (Test-Path $bp) {
            Get-ChildItem $bp -ErrorAction SilentlyContinue | ForEach-Object {
                $regCount += Clear-RegKeyValues $_.PSPath $script:Keywords
                if ($script:Config.Aggressive) { $regCount += Clear-RegKeyValues $_.PSPath }
            }
        }
    }
    $regCount += Clear-RegKeyValues "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"
    $regCount += Clear-RegKeyValues "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs"
    $regCount += Clear-RegKeyValues "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths"
    $regCount += Clear-RegKeyValues "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\ShowJumpView"
    $regCount += Clear-RegKey "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\ShowJumpView"
    $regCount += Clear-RegKeyValues "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched"
    $regCount += Clear-RegKey "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched"
    $regCount += Clear-RegKeyValues "HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store" $script:Keywords
    if ($script:Config.Aggressive) {
        $regCount += Clear-RegKeyValues "HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store"
    }
    $regCount += Clear-RegKeyValues "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache" $script:Keywords
    if ($script:Config.Aggressive) {
        $regCount += Clear-RegKeyValues "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"
    }
    $shellbagPaths = @(
        "HKCU:\Software\Microsoft\Windows\Shell\BagMRU",
        "HKCU:\Software\Microsoft\Windows\Shell\Bags",
        "HKCU:\Software\Microsoft\Windows\ShellNoRoam\BagMRU",
        "HKCU:\Software\Microsoft\Windows\ShellNoRoam\Bags",
        "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
        "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags"
    )
    foreach ($sb in $shellbagPaths) { $regCount += Clear-RegKey $sb }
    $pcaPaths = @(
        "HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Persisted",
        "HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"
    )
    foreach ($pca in $pcaPaths) {
        $regCount += Clear-RegKeyValues $pca $script:Keywords
        if ($script:Config.Aggressive) { $regCount += Clear-RegKeyValues $pca }
    }
    $runKeys = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
    )
    foreach ($rk in $runKeys) { $regCount += Clear-RegKeyValues $rk $script:Keywords }
    Write-Ok "Registry: $regCount values/keys"
}

function Invoke-CleanShimCache {
    Write-Status "Clearing ShimCache..."
    $shimPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache"
    if (Test-Path $shimPath) {
        if (-not $script:Config.DryRun) {
            Set-ItemProperty -Path $shimPath -Name "AppCompatCache" -Value ([byte[]]@()) -Type Binary -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $shimPath -Name "AppCompatCache" -Force -ErrorAction SilentlyContinue
        }
        Write-Ok "ShimCache cleared"
    } else { Write-Warn "ShimCache path not found" }
}

function Invoke-CleanPSReadLine {
    Write-Status "Cleaning PowerShell history..."
    $psHistoryPaths = @(
        "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt",
        "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt.bak",
        "$env:USERPROFILE\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
    )
    $count = 0
    foreach ($ph in $psHistoryPaths) {
        if (Test-Path $ph) {
            if (-not $script:Config.DryRun) {
                try {
                    Set-Content -Path $ph -Value "" -Force -ErrorAction SilentlyContinue
                    Remove-Item $ph -Force -ErrorAction SilentlyContinue
                } catch {}
            }
            $count++
        }
    }
    $psReadLineDir = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine"
    if (Test-Path $psReadLineDir) {
        Get-ChildItem $psReadLineDir -Filter "*history*" -Force -ErrorAction SilentlyContinue | ForEach-Object {
            if (-not $script:Config.DryRun) {
                Set-Content -Path $_.FullName -Value "" -Force -ErrorAction SilentlyContinue
                Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue
            }
            $count++
        }
    }
    Write-Ok "PSReadLine history: $count files"
}

function Invoke-CleanEventLogs {
    Write-Status "Clearing Event Logs..."
    $logs = @(
        "Application","System","Security",
        "Microsoft-Windows-Sysmon/Operational",
        "Microsoft-Windows-PowerShell/Operational",
        "Microsoft-Windows-PowerShell/Admin",
        "Windows PowerShell",
        "Microsoft-Windows-TaskScheduler/Operational",
        "Microsoft-Windows-Kernel-PnP/Configuration",
        "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
        "Microsoft-Windows-Shell-Core/Operational",
        "Microsoft-Windows-WinRM/Operational"
    )
    $count = 0
    foreach ($log in $logs) {
        try {
            if (-not $script:Config.DryRun) { wevtutil cl $log 2>$null }
            $count++
        } catch {}
    }
    Write-Ok "Event Logs: $count logs"
}

function Invoke-CleanWER {
    Write-Status "Cleaning WER and crash dumps..."
    $werPaths = @(
        "$env:ProgramData\Microsoft\Windows\WER",
        "$env:LOCALAPPDATA\Microsoft\Windows\WER",
        "$env:SystemRoot\Minidump",
        "$env:SystemRoot\MEMORY.DMP"
    )
    $count = 0
    foreach ($wp in $werPaths) {
        if (Test-Path $wp) {
            if ((Get-Item $wp) -is [System.IO.DirectoryInfo]) {
                Get-ChildItem $wp -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
                    if (-not $script:Config.DryRun) { Remove-Item $_.FullName -Force -Recurse -ErrorAction SilentlyContinue }
                    $count++
                }
            } else {
                if (-not $script:Config.DryRun) { Remove-Item $wp -Force -ErrorAction SilentlyContinue }
                $count++
            }
        }
    }
    Write-Ok "WER/Dumps: $count items"
}

function Invoke-CleanUSN {
    Write-Status "Deleting USN Journal (C:)..."
    if (-not $script:Config.DryRun) {
        $result = cmd /c "fsutil usn deletejournal /d C:" 2>&1
        if ($LASTEXITCODE -eq 0) { Write-Ok "USN Journal deleted" }
        else { Write-Warn "USN: $result" }
    } else { Write-Ok "USN Journal would be deleted" }
}

function Invoke-CleanThumbCache {
    Write-Status "Cleaning thumbnail and icon caches..."
    $count = 0
    $explorerPath = "$env:LOCALAPPDATA\Microsoft\Windows\Explorer"
    if (Test-Path $explorerPath) {
        Get-ChildItem $explorerPath -Filter "thumbcache_*.db" -Force -ErrorAction SilentlyContinue | ForEach-Object {
            if (-not $script:Config.DryRun) { Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue }
            $count++
        }
        Get-ChildItem $explorerPath -Filter "iconcache_*.db" -Force -ErrorAction SilentlyContinue | ForEach-Object {
            if (-not $script:Config.DryRun) { Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue }
            $count++
        }
    }
    if (Test-Path "$env:LOCALAPPDATA\IconCache.db") {
        if (-not $script:Config.DryRun) { Remove-Item "$env:LOCALAPPDATA\IconCache.db" -Force -ErrorAction SilentlyContinue }
        $count++
    }
    Write-Ok "Thumbnail/Icon cache: $count items"
}

function Invoke-CleanResidual {
    Write-Status "Scanning residual locations..."
    $extraPaths = @(
        "$env:ProgramData", "$env:LOCALAPPDATA", "$env:APPDATA",
        "$env:USERPROFILE\Documents", "$env:USERPROFILE\Downloads", "$env:USERPROFILE\Desktop"
    )
    $count = 0
    foreach ($ep in $extraPaths) {
        if (Test-Path $ep) {
            Get-ChildItem $ep -Force -ErrorAction SilentlyContinue | ForEach-Object {
                foreach ($k in $script:Keywords) {
                    if ($_.Name -match $k) {
                        if (-not $script:Config.DryRun) {
                            Remove-Item $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
                        }
                        $count++
                        break
                    }
                }
            }
        }
    }
    Write-Ok "Residual folders: $count removed"
}

function Invoke-CleanSelfTraces {
    Write-Status "Removing self-traces..."
    $count = 0
    $prefetch = "$env:SystemRoot\Prefetch"
    if (Test-Path $prefetch) {
        Get-ChildItem $prefetch -Filter "*.pf" -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -match "ARTIFACTCLEANER|INTELAUDIOSERVICE|POWERSHELL|PWSH|CONHOST"
        } | ForEach-Object {
            if (-not $script:Config.DryRun) { Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue }
            $count++
        }
    }
    $psHistory = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
    if (Test-Path $psHistory) {
        if (-not $script:Config.DryRun) {
            Set-Content -Path $psHistory -Value "" -Force -ErrorAction SilentlyContinue
            Remove-Item $psHistory -Force -ErrorAction SilentlyContinue
        }
        $count++
    }
    Write-Ok "Self-traces: $count items"
}

function Invoke-CleanDefenderHistory {
    Write-Status "Cleaning Defender Detection History..."
    $defPath = "$env:ProgramData\Microsoft\Windows Defender\Scans\History"
    if (Test-Path $defPath) {
        if (-not $script:Config.DryRun) {
            Get-ChildItem $defPath -Recurse -Force -ErrorAction SilentlyContinue | Remove-Item -Force -Recurse -ErrorAction SilentlyContinue
        }
        Write-Ok "Defender history cleared"
    } else { Write-Warn "Defender history path not found" }
}

function Invoke-FullClean {
    Write-Host ""
    Write-Title "========== STARTING CLEANUP =========="
    if ($script:Config.DryRun) { Write-Warn "DRY-RUN mode active" }
    if ($script:Config.Aggressive) { Write-Warn "AGGRESSIVE mode active" }
    Write-Host ""
    if ($script:Config.Prefetch)     { Invoke-CleanPrefetch }
    if ($script:Config.Temp)         { Invoke-CleanTemp }
    if ($script:Config.Recent)       { Invoke-CleanRecent }
    if ($script:Config.Amcache)      { Invoke-CleanAmcache }
    if ($script:Config.Registry)     { Invoke-CleanRegistry }
    if ($script:Config.ShimCache)    { Invoke-CleanShimCache }
    if ($script:Config.PSReadLine)   { Invoke-CleanPSReadLine }
    if ($script:Config.EventLogs)    { Invoke-CleanEventLogs }
    if ($script:Config.WER)          { Invoke-CleanWER }
    if ($script:Config.USN)          { Invoke-CleanUSN }
    if ($script:Config.ThumbCache)   { Invoke-CleanThumbCache }
    if ($script:Config.Residual)     { Invoke-CleanResidual }
    if ($script:Config.SelfTraces)   { Invoke-CleanSelfTraces }
    if ($script:Config.DefenderHist) { Invoke-CleanDefenderHistory }
    Write-Status "Restarting SysMain..."
    if (-not $script:Config.DryRun) {
        Restart-Service SysMain -Force -ErrorAction SilentlyContinue
        Write-Ok "SysMain restarted"
    }
    Write-Host ""
    Write-Title "========== CLEANUP FINISHED =========="
    Write-Warn "Reboot recommended for Amcache / ShimCache / USN / Shellbags to fully settle."
    Write-Host ""
}

function Get-RandomMac {
    $bytes = 1..5 | ForEach-Object { "{0:X2}" -f (Get-Random -Maximum 256) }
    $second = Get-Random -InputObject @("2","6","A","E")
    $first = "{0:X1}" -f (Get-Random -Maximum 16)
    return ($first + $second + ($bytes -join "")).ToUpper()
}

function Get-CurrentIdentifiers {
    Write-Host ""
    Write-Title "========== CURRENT IDENTIFIERS =========="
    Write-Host ""
    Write-Host "Computer Name : " -NoNewline; Write-Host $env:COMPUTERNAME -ForegroundColor Cyan
    try {
        $guid = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Cryptography" -ErrorAction Stop).MachineGuid
        Write-Host "MachineGuid   : " -NoNewline; Write-Host $guid -ForegroundColor Cyan
    } catch { Write-Host "MachineGuid   : (error)" -ForegroundColor Red }
    Write-Host ""
    Write-Host "Network Adapters:" -ForegroundColor Yellow
    Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Host ("  {0,-30} {1}" -f $_.Name, $_.MacAddress) -ForegroundColor Cyan
    }
    Write-Host ""
    Write-Host "Volume Serials:" -ForegroundColor Yellow
    Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter } | ForEach-Object {
        $vol = $_.DriveLetter + ":"
        $serial = (cmd /c "vol ${vol}" 2>$null | Select-String "Serial Number").ToString()
        Write-Host "  $vol  $serial" -ForegroundColor Cyan
    }
    Write-Host ""
    Write-Host "Disk Serials (physical):" -ForegroundColor Yellow
    Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Host ("  {0,-25} {1}" -f $_.Model, $_.SerialNumber) -ForegroundColor Cyan
    }
    Write-Host ""
    Write-Host "SMBIOS / Board:" -ForegroundColor Yellow
    try {
        $bb = Get-CimInstance Win32_BaseBoard -ErrorAction Stop
        Write-Host "  BaseBoard Serial : $($bb.SerialNumber)" -ForegroundColor DarkGray
        $cs = Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop
        Write-Host "  System UUID      : $($cs.UUID)" -ForegroundColor DarkGray
        Write-Host "  (SMBIOS values cannot be changed from user-mode)" -ForegroundColor DarkGray
    } catch {}
    Write-Host ""
}

function Invoke-SpoofMAC {
    Write-Status "Spoofing MAC addresses..."
    $adapters = Get-NetAdapter -Physical -ErrorAction SilentlyContinue
    if (-not $adapters) { Write-Warn "No physical adapters found"; return }
    foreach ($adapter in $adapters) {
        $newMac = Get-RandomMac
        $macFormatted = ($newMac -replace '..(?!$)', '$&-')
        Write-Host "  $($adapter.Name) : $($adapter.MacAddress) -> $macFormatted" -ForegroundColor Cyan
        if (-not $script:Config.DryRun) {
            try {
                $regBase = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
                $found = $false
                Get-ChildItem $regBase -ErrorAction SilentlyContinue | ForEach-Object {
                    $desc = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).DriverDesc
                    if ($desc -and ($desc -eq $adapter.InterfaceDescription)) {
                        Set-ItemProperty -Path $_.PSPath -Name "NetworkAddress" -Value $newMac -Type String -Force -ErrorAction SilentlyContinue
                        $found = $true
                    }
                }
                if ($found) {
                    Disable-NetAdapter -Name $adapter.Name -Confirm:$false -ErrorAction SilentlyContinue
                    Start-Sleep -Seconds 1
                    Enable-NetAdapter -Name $adapter.Name -Confirm:$false -ErrorAction SilentlyContinue
                    Write-Ok "  MAC set for $($adapter.Name)"
                } else {
                    Set-NetAdapter -Name $adapter.Name -MacAddress $macFormatted -Confirm:$false -ErrorAction SilentlyContinue
                    Write-Ok "  MAC set (Set-NetAdapter) for $($adapter.Name)"
                }
            } catch {
                Write-Warn "  Failed on $($adapter.Name): $_"
            }
        }
    }
}

function Invoke-SpoofMachineGuid {
    Write-Status "Spoofing MachineGuid..."
    $newGuid = [guid]::NewGuid().ToString()
    Write-Host "  New MachineGuid: $newGuid" -ForegroundColor Cyan
    if (-not $script:Config.DryRun) {
        try {
            Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Cryptography" -Name "MachineGuid" -Value $newGuid -Force
            Write-Ok "MachineGuid changed"
        } catch {
            Write-Err "Failed to change MachineGuid: $_"
        }
    }
}

function Invoke-SpoofComputerName {
    Write-Status "Spoofing ComputerName..."
    $prefix = @("DESKTOP","LAPTOP","PC","WIN","USER") | Get-Random
    $suffix = -join ((48..57) + (65..90) | Get-Random -Count 7 | ForEach-Object { [char]$_ })
    $newName = "$prefix-$suffix"
    Write-Host "  New name: $newName" -ForegroundColor Cyan
    if (-not $script:Config.DryRun) {
        try {
            Rename-Computer -NewName $newName -Force -ErrorAction Stop
            Write-Ok "ComputerName changed (effective after reboot)"
        } catch {
            Write-Warn "Rename-Computer failed, trying registry..."
            try {
                Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName" -Name "ComputerName" -Value $newName -Force
                Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName" -Name "ComputerName" -Value $newName -Force
                Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" -Name "Hostname" -Value $newName -Force
                Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" -Name "NV Hostname" -Value $newName -Force
                Write-Ok "ComputerName set via registry (reboot required)"
            } catch {
                Write-Err "Failed to change ComputerName"
            }
        }
    }
}

function Invoke-SpoofVolumeSerial {
    Write-Status "Volume Serial spoof..."
    Write-Warn "Requires volumeid.exe (Sysinternals) in the same folder or PATH for best results."
    $part1 = "{0:X4}" -f (Get-Random -Maximum 0xFFFF)
    $part2 = "{0:X4}" -f (Get-Random -Maximum 0xFFFF)
    $newSerial = "$part1-$part2"
    Write-Host "  Target serial: $newSerial" -ForegroundColor Cyan
    $volumeId = Get-Command "volumeid.exe" -ErrorAction SilentlyContinue
    if ($volumeId) {
        if (-not $script:Config.DryRun) {
            & volumeid.exe C: $newSerial 2>$null
            Write-Ok "Volume serial changed via volumeid.exe (reboot may be needed)"
        }
    } else {
        Write-Warn "volumeid.exe not found. Skipping real volume serial change."
        Write-Host "  Download from Microsoft Sysinternals and place next to the script." -ForegroundColor DarkGray
    }
}

function Invoke-SoftSpoofAll {
    Write-Host ""
    Write-Title "========== SOFT SPOOF =========="
    Write-Warn "This is USER-MODE soft spoof only."
    Write-Warn "SMBIOS / real disk serials / GPU UUID cannot be changed without a kernel driver."
    Write-Host ""
    Invoke-SpoofMAC
    Invoke-SpoofMachineGuid
    Invoke-SpoofComputerName
    Invoke-SpoofVolumeSerial
    Write-Host ""
    Write-Ok "Soft spoof finished. Reboot recommended."
}

function Show-MainMenu {
    Show-Header
    Write-Host "  [1]  Quick Clean (standard)" -ForegroundColor White
    Write-Host "  [2]  Aggressive Clean" -ForegroundColor White
    Write-Host "  [3]  PowerShell / IEX traces only" -ForegroundColor White
    Write-Host "  [4]  Custom modules configuration" -ForegroundColor White
    Write-Host "  [5]  Soft HWID Spoof menu" -ForegroundColor White
    Write-Host "  [6]  Show current identifiers" -ForegroundColor White
    Write-Host "  [7]  Toggle DryRun (now: $($script:Config.DryRun))" -ForegroundColor Yellow
    Write-Host "  [0]  Exit" -ForegroundColor DarkGray
    Write-Host ""
    Write-Host "  Select: " -NoNewline -ForegroundColor Cyan
}

function Show-ModuleMenu {
    while ($true) {
        Show-Header
        Write-Host "  Module Configuration" -ForegroundColor Yellow
        Write-Host ""
        $modules = @(
            @{ Key = "Prefetch";     Name = "Prefetch" },
            @{ Key = "Temp";         Name = "Temp folders" },
            @{ Key = "Recent";       Name = "Recent / JumpLists" },
            @{ Key = "Amcache";      Name = "Amcache.hve" },
            @{ Key = "Registry";     Name = "Registry traces" },
            @{ Key = "ShimCache";    Name = "ShimCache" },
            @{ Key = "PSReadLine";   Name = "PSReadLine history" },
            @{ Key = "EventLogs";    Name = "Event Logs" },
            @{ Key = "WER";          Name = "WER / Minidumps" },
            @{ Key = "USN";          Name = "USN Journal" },
            @{ Key = "ThumbCache";   Name = "Thumbnail / Icon cache" },
            @{ Key = "Residual";     Name = "Residual folders" },
            @{ Key = "SelfTraces";   Name = "Self-traces" },
            @{ Key = "DefenderHist"; Name = "Defender history" }
        )
        $i = 1
        foreach ($m in $modules) {
            $state = if ($script:Config[$m.Key]) { "[ON] " } else { "[OFF]" }
            $color = if ($script:Config[$m.Key]) { "Green" } else { "DarkGray" }
            Write-Host ("  [{0}]  {1} {2}" -f $i, $state, $m.Name) -ForegroundColor $color
            $i++
        }
        Write-Host ""
        Write-Host "  [A]  Toggle Aggressive (now: $($script:Config.Aggressive))" -ForegroundColor Yellow
        Write-Host "  [R]  Run cleanup with current settings" -ForegroundColor Cyan
        Write-Host "  [0]  Back" -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  Select: " -NoNewline -ForegroundColor Cyan
        $choice = Read-Host
        switch ($choice.ToUpper()) {
            "0" { return }
            "A" { $script:Config.Aggressive = -not $script:Config.Aggressive }
            "R" { Invoke-FullClean; Pause-Menu; return }
            default {
                if ($choice -match '^\d+$') {
                    $idx = [int]$choice - 1
                    if ($idx -ge 0 -and $idx -lt $modules.Count) {
                        $key = $modules[$idx].Key
                        $script:Config[$key] = -not $script:Config[$key]
                    }
                }
            }
        }
    }
}

function Show-SpoofMenu {
    while ($true) {
        Show-Header
        Write-Host "  Soft HWID Spoof (User-Mode)" -ForegroundColor Yellow
        Write-Host "  Note: SMBIOS / real disk serial / GPU require kernel driver" -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  [1]  Spoof MAC addresses" -ForegroundColor White
        Write-Host "  [2]  Spoof MachineGuid" -ForegroundColor White
        Write-Host "  [3]  Spoof ComputerName" -ForegroundColor White
        Write-Host "  [4]  Spoof Volume Serial (needs volumeid.exe)" -ForegroundColor White
        Write-Host "  [5]  Spoof ALL soft identifiers" -ForegroundColor Cyan
        Write-Host "  [6]  Show current identifiers" -ForegroundColor White
        Write-Host "  [0]  Back" -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  Select: " -NoNewline -ForegroundColor Cyan
        $choice = Read-Host
        switch ($choice) {
            "1" { Invoke-SpoofMAC; Pause-Menu }
            "2" { Invoke-SpoofMachineGuid; Pause-Menu }
            "3" { Invoke-SpoofComputerName; Pause-Menu }
            "4" { Invoke-SpoofVolumeSerial; Pause-Menu }
            "5" { Invoke-SoftSpoofAll; Pause-Menu }
            "6" { Get-CurrentIdentifiers; Pause-Menu }
            "0" { return }
        }
    }
}

function Start-InteractiveMenu {
    while ($true) {
        Show-MainMenu
        $choice = Read-Host
        switch ($choice) {
            "1" {
                $script:Config.Aggressive = $false
                $script:Config.USN = $true
                $script:Config.EventLogs = $true
                $script:Config.DefenderHist = $false
                Invoke-FullClean
                Pause-Menu
            }
            "2" {
                $script:Config.Aggressive = $true
                $script:Config.USN = $true
                $script:Config.EventLogs = $true
                $script:Config.DefenderHist = $true
                Invoke-FullClean
                Pause-Menu
            }
            "3" {
                $old = @{}
                foreach ($k in $script:Config.Keys) { $old[$k] = $script:Config[$k] }
                foreach ($k in @($script:Config.Keys)) { $script:Config[$k] = $false }
                $script:Config.PSReadLine = $true
                $script:Config.Prefetch = $true
                $script:Config.EventLogs = $true
                $script:Config.SelfTraces = $true
                Invoke-FullClean
                foreach ($k in $old.Keys) { $script:Config[$k] = $old[$k] }
                Pause-Menu
            }
            "4" { Show-ModuleMenu }
            "5" { Show-SpoofMenu }
            "6" { Get-CurrentIdentifiers; Pause-Menu }
            "7" {
                $script:Config.DryRun = -not $script:Config.DryRun
                Write-Host "DryRun is now: $($script:Config.DryRun)" -ForegroundColor Yellow
                Start-Sleep -Seconds 1
            }
            "0" { return }
        }
    }
}

if (-not (Test-Admin)) {
    Write-Err "Run as Administrator."
    exit 1
}

if ($DryRun)        { $script:Config.DryRun = $true }
if ($Aggressive)    { $script:Config.Aggressive = $true }
if ($SkipUSN)       { $script:Config.USN = $false }
if ($SkipEventLogs) { $script:Config.EventLogs = $false }

$classicMode = $NoMenu -or $Aggressive -or $DryRun -or $SkipUSN -or $SkipEventLogs -or ($ExtraKeywords.Count -gt 0)

if ($classicMode) {
    Write-Host ""
    Write-Title "Artifact Cleaner v2.0 (classic mode)"
    Invoke-FullClean
} else {
    Start-InteractiveMenu
}

Write-Host "Done." -ForegroundColor Green 
