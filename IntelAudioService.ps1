#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Full System Artifact Cleaner - removes residual traces of loaders, injectors, cheats, PowerShell history and related tools.
.DESCRIPTION
    Clears execution artifacts, temp files, registry traces, event logs, USN journal, shellbags, DPS, AppSwitched, PSReadLine history and more.
    Also removes traces of the cleaner itself and the specific NetworkCap / fileless patterns.
    Kernel structures (PiDDBCacheTable / MmUnloadedDrivers) require a separate kernel driver.
.NOTES
    Run as Administrator. Reboot after completion recommended.
#>

param(
    [switch]$DryRun,
    [string[]]$ExtraKeywords = @(),
    [switch]$SkipUSN,
    [switch]$SkipEventLogs,
    [switch]$Aggressive
)

$ErrorActionPreference = "SilentlyContinue"
$ProgressPreference = "SilentlyContinue"

# Keywords that match common cheat/loader remnants + NetworkCap / fileless
$Keywords = @(
    "cheat","hack","inject","loader","mapper","kdmapper","iqvw64e","spoofer",
    "aimbot","wallhack","esp","bypass","ring0","drv","sys","hwid","serial",
    "vanguard","eac","battleye","faceit","vac","easyanticheat",
    "networkcap","anab1os","orbdiff","fileless","consolehost_history",
    "downloadstring","iex","invoke-expression","webclient"
) + $ExtraKeywords

function Write-Status($msg, $color = "Cyan") {
    Write-Host "[*] $msg" -ForegroundColor $color
}
function Write-Ok($msg) {
    Write-Host "[+] $msg" -ForegroundColor Green
}
function Write-Warn($msg) {
    Write-Host "[!] $msg" -ForegroundColor Yellow
}
function Write-Err($msg) {
    Write-Host "[-] $msg" -ForegroundColor Red
}

function Test-Admin {
    $current = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($current)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Admin)) {
    Write-Err "Run as Administrator."
    exit 1
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Magenta
Write-Host "   Artifact Cleaner v1.1" -ForegroundColor Magenta
Write-Host "========================================" -ForegroundColor Magenta
Write-Host ""

if ($DryRun) { Write-Warn "DRY-RUN mode - no changes will be made" }

# ------------------------------------------------------------
# 1. Prefetch
# ------------------------------------------------------------
Write-Status "Cleaning Prefetch..."
$prefetch = "$env:SystemRoot\Prefetch"
if (Test-Path $prefetch) {
    $files = Get-ChildItem $prefetch -Filter "*.pf" -ErrorAction SilentlyContinue
    $count = 0
    foreach ($f in $files) {
        $match = $false
        foreach ($k in $Keywords) {
            if ($f.Name -match $k) { $match = $true; break }
        }
        # also catch powershell / pwsh prefetch because of the IEX command
        if ($f.Name -match "POWERSHELL|PWSH|CONHOST") { $match = $true }
        if ($match -or $Aggressive) {
            if (-not $DryRun) { Remove-Item $f.FullName -Force -ErrorAction SilentlyContinue }
            $count++
        }
    }
    if ($Aggressive -and -not $DryRun) {
        Get-ChildItem $prefetch -Filter "*.pf" | Remove-Item -Force -ErrorAction SilentlyContinue
        $count = $files.Count
    }
    Write-Ok "Prefetch: processed $count files"
} else {
    Write-Warn "Prefetch folder not found"
}

# ------------------------------------------------------------
# 2. Temporary folders
# ------------------------------------------------------------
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
        $items = Get-ChildItem $tp -Recurse -Force -ErrorAction SilentlyContinue
        foreach ($item in $items) {
            if (-not $DryRun) {
                try {
                    if ($item.PSIsContainer) {
                        Remove-Item $item.FullName -Recurse -Force -ErrorAction SilentlyContinue
                    } else {
                        Remove-Item $item.FullName -Force -ErrorAction SilentlyContinue
                    }
                    $tempCount++
                } catch {}
            } else {
                $tempCount++
            }
        }
    }
}
Write-Ok "Temp: cleared ~$tempCount items"

# ------------------------------------------------------------
# 3. Recent / Jump Lists / LNK
# ------------------------------------------------------------
Write-Status "Cleaning Recent & Jump Lists..."
$recentPaths = @(
    "$env:APPDATA\Microsoft\Windows\Recent",
    "$env:APPDATA\Microsoft\Windows\Recent\AutomaticDestinations",
    "$env:APPDATA\Microsoft\Windows\Recent\CustomDestinations"
)
$recentCount = 0
foreach ($rp in $recentPaths) {
    if (Test-Path $rp) {
        $items = Get-ChildItem $rp -Force -ErrorAction SilentlyContinue
        foreach ($item in $items) {
            if (-not $DryRun) {
                Remove-Item $item.FullName -Force -Recurse -ErrorAction SilentlyContinue
            }
            $recentCount++
        }
    }
}
Write-Ok "Recent/JumpLists: $recentCount items"

# ------------------------------------------------------------
# 4. Amcache.hve
# ------------------------------------------------------------
Write-Status "Handling Amcache.hve..."
$amcache = "$env:SystemRoot\AppCompat\Programs\Amcache.hve"
$amLogs = @(
    "$env:SystemRoot\AppCompat\Programs\Amcache.hve.LOG1",
    "$env:SystemRoot\AppCompat\Programs\Amcache.hve.LOG2"
)
if (Test-Path $amcache) {
    if (-not $DryRun) {
        takeown /f $amcache /a 2>$null | Out-Null
        icacls $amcache /grant Administrators:F 2>$null | Out-Null
        $pending = "$env:SystemRoot\AppCompat\Programs\Amcache.hve.bak"
        try {
            Move-Item $amcache $pending -Force -ErrorAction Stop
            Write-Ok "Amcache moved (will be rebuilt after reboot)"
        } catch {
            Write-Warn "Amcache locked - attempting delete"
            cmd /c "del /f /q `"$amcache`"" 2>$null
        }
        foreach ($log in $amLogs) {
            if (Test-Path $log) {
                Remove-Item $log -Force -ErrorAction SilentlyContinue
            }
        }
    } else {
        Write-Ok "Amcache would be cleared"
    }
} else {
    Write-Warn "Amcache.hve not present"
}

# ------------------------------------------------------------
# 5. Registry - UserAssist, BAM, RunMRU, RecentDocs, MUICache, TypedPaths, FeatureUsage, AppCompatFlags, Shellbags, AppSwitched, DPS
# ------------------------------------------------------------
Write-Status "Cleaning registry execution traces..."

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
                    if (-not $DryRun) {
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
        if (-not $DryRun) {
            Remove-Item $path -Recurse -Force -ErrorAction SilentlyContinue
        }
        return 1
    }
    return 0
}

$regCount = 0

# UserAssist
$userAssistBase = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
if (Test-Path $userAssistBase) {
    Get-ChildItem $userAssistBase -ErrorAction SilentlyContinue | ForEach-Object {
        $countPath = Join-Path $_.PSPath "Count"
        if (Test-Path $countPath) {
            $regCount += Clear-RegKeyValues $countPath
        }
    }
}

# BAM / DAM
$bamPaths = @(
    "HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
    "HKLM:\SYSTEM\CurrentControlSet\Services\dam\State\UserSettings"
)
foreach ($bp in $bamPaths) {
    if (Test-Path $bp) {
        Get-ChildItem $bp -ErrorAction SilentlyContinue | ForEach-Object {
            $regCount += Clear-RegKeyValues $_.PSPath $Keywords
            if ($Aggressive) {
                $regCount += Clear-RegKeyValues $_.PSPath
            }
        }
    }
}

# RunMRU
$regCount += Clear-RegKeyValues "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"

# RecentDocs
$regCount += Clear-RegKeyValues "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs"

# TypedPaths
$regCount += Clear-RegKeyValues "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths"

# FeatureUsage\ShowJumpView
$regCount += Clear-RegKeyValues "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\ShowJumpView"
$regCount += Clear-RegKey "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\ShowJumpView"

# AppCompatFlags Compatibility Assistant Store
$regCount += Clear-RegKeyValues "HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store" $Keywords
if ($Aggressive) {
    $regCount += Clear-RegKeyValues "HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store"
}

# MUICache
$regCount += Clear-RegKeyValues "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache" $Keywords
if ($Aggressive) {
    $regCount += Clear-RegKeyValues "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"
}

# Shellbags (BagMRU + Bags)
Write-Status "Cleaning Shellbags..."
$shellbagPaths = @(
    "HKCU:\Software\Microsoft\Windows\Shell\BagMRU",
    "HKCU:\Software\Microsoft\Windows\Shell\Bags",
    "HKCU:\Software\Microsoft\Windows\ShellNoRoam\BagMRU",
    "HKCU:\Software\Microsoft\Windows\ShellNoRoam\Bags",
    "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
    "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags"
)
foreach ($sb in $shellbagPaths) {
    $regCount += Clear-RegKey $sb
}

# AppSwitched (FeatureUsage)
$regCount += Clear-RegKeyValues "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched"
$regCount += Clear-RegKey "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched"

# DPS (Diagnostic Policy Service related - Application Experience)
# Clear Application Experience / PCA (Program Compatibility Assistant) traces
$pcaPaths = @(
    "HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Persisted",
    "HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
    "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"
)
foreach ($pca in $pcaPaths) {
    $regCount += Clear-RegKeyValues $pca $Keywords
    if ($Aggressive) { $regCount += Clear-RegKeyValues $pca }
}

# Uninstall leftovers matching keywords
$uninstallPaths = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall"
)
foreach ($up in $uninstallPaths) {
    if (Test-Path $up) {
        Get-ChildItem $up -ErrorAction SilentlyContinue | ForEach-Object {
            $disp = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).DisplayName
            if ($disp) {
                foreach ($k in $Keywords) {
                    if ($disp -match $k) {
                        if (-not $DryRun) {
                            Remove-Item $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue
                        }
                        $regCount++
                        break
                    }
                }
            }
        }
    }
}

# Run / RunOnce keys (only keyword matches)
$runKeys = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
)
foreach ($rk in $runKeys) {
    $regCount += Clear-RegKeyValues $rk $Keywords
}

Write-Ok "Registry: cleaned $regCount values/keys"

# ------------------------------------------------------------
# 6. ShimCache (AppCompatCache)
# ------------------------------------------------------------
Write-Status "Clearing ShimCache (AppCompatCache)..."
$shimPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache"
if (Test-Path $shimPath) {
    if (-not $DryRun) {
        Set-ItemProperty -Path $shimPath -Name "AppCompatCache" -Value ([byte[]]@()) -Type Binary -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $shimPath -Name "AppCompatCache" -Force -ErrorAction SilentlyContinue
    }
    Write-Ok "ShimCache cleared (rebuilds on next shutdown/activity)"
} else {
    Write-Warn "ShimCache path not found"
}

# ------------------------------------------------------------
# 7. PowerShell PSReadLine history (CRITICAL for NetworkCap / IEX)
# ------------------------------------------------------------
Write-Status "Cleaning PowerShell history (PSReadLine)..."
$psHistoryPaths = @(
    "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt",
    "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt.bak",
    "$env:USERPROFILE\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
)
$psCount = 0
foreach ($ph in $psHistoryPaths) {
    if (Test-Path $ph) {
        if (-not $DryRun) {
            # overwrite then delete to reduce recovery chance
            try {
                Set-Content -Path $ph -Value "" -Force -ErrorAction SilentlyContinue
                Remove-Item $ph -Force -ErrorAction SilentlyContinue
            } catch {}
        }
        $psCount++
    }
}
# also clear any other history files that may exist
$psReadLineDir = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine"
if (Test-Path $psReadLineDir) {
    Get-ChildItem $psReadLineDir -Filter "*history*" -Force -ErrorAction SilentlyContinue | ForEach-Object {
        if (-not $DryRun) {
            Set-Content -Path $_.FullName -Value "" -Force -ErrorAction SilentlyContinue
            Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue
        }
        $psCount++
    }
}
Write-Ok "PSReadLine history: $psCount files cleared"

# ------------------------------------------------------------
# 8. Event Logs
# ------------------------------------------------------------
if (-not $SkipEventLogs) {
    Write-Status "Clearing relevant Event Logs..."
    $logs = @(
        "Application",
        "System",
        "Security",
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
    $logCount = 0
    foreach ($log in $logs) {
        try {
            if (-not $DryRun) {
                wevtutil cl $log 2>$null
            }
            $logCount++
        } catch {}
    }
    Write-Ok "Event Logs: cleared $logCount logs"
} else {
    Write-Warn "Skipping Event Logs"
}

# ------------------------------------------------------------
# 9. Windows Error Reporting / Crash dumps
# ------------------------------------------------------------
Write-Status "Cleaning WER & crash dumps..."
$werPaths = @(
    "$env:ProgramData\Microsoft\Windows\WER",
    "$env:LOCALAPPDATA\Microsoft\Windows\WER",
    "$env:SystemRoot\Minidump",
    "$env:SystemRoot\MEMORY.DMP"
)
$werCount = 0
foreach ($wp in $werPaths) {
    if (Test-Path $wp) {
        if ((Get-Item $wp) -is [System.IO.DirectoryInfo]) {
            $items = Get-ChildItem $wp -Recurse -Force -ErrorAction SilentlyContinue
            foreach ($i in $items) {
                if (-not $DryRun) { Remove-Item $i.FullName -Force -Recurse -ErrorAction SilentlyContinue }
                $werCount++
            }
        } else {
            if (-not $DryRun) { Remove-Item $wp -Force -ErrorAction SilentlyContinue }
            $werCount++
        }
    }
}
Write-Ok "WER/Dumps: $werCount items"

# ------------------------------------------------------------
# 10. Defender Detection History (aggressive)
# ------------------------------------------------------------
if ($Aggressive) {
    Write-Status "Cleaning Defender Detection History..."
    $defPath = "$env:ProgramData\Microsoft\Windows Defender\Scans\History"
    if (Test-Path $defPath) {
        if (-not $DryRun) {
            Get-ChildItem $defPath -Recurse -Force -ErrorAction SilentlyContinue | Remove-Item -Force -Recurse -ErrorAction SilentlyContinue
        }
        Write-Ok "Defender history cleared"
    }
}

# ------------------------------------------------------------
# 11. USN Journal
# ------------------------------------------------------------
if (-not $SkipUSN) {
    Write-Status "Deleting USN Journal (C:)..."
    if (-not $DryRun) {
        $result = cmd /c "fsutil usn deletejournal /d C:" 2>&1
        if ($LASTEXITCODE -eq 0) {
            Write-Ok "USN Journal deleted"
        } else {
            Write-Warn "USN delete returned: $result"
        }
    } else {
        Write-Ok "USN Journal would be deleted"
    }
} else {
    Write-Warn "Skipping USN Journal"
}

# ------------------------------------------------------------
# 12. Thumbnail cache / Icon cache
# ------------------------------------------------------------
Write-Status "Cleaning thumbnail & icon caches..."
$thumbPaths = @(
    "$env:LOCALAPPDATA\Microsoft\Windows\Explorer",
    "$env:LOCALAPPDATA\IconCache.db"
)
$thumbCount = 0
foreach ($tp in $thumbPaths) {
    if (Test-Path $tp) {
        if ((Get-Item $tp) -is [System.IO.DirectoryInfo]) {
            Get-ChildItem $tp -Filter "thumbcache_*.db" -Force -ErrorAction SilentlyContinue | ForEach-Object {
                if (-not $DryRun) { Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue }
                $thumbCount++
            }
            Get-ChildItem $tp -Filter "iconcache_*.db" -Force -ErrorAction SilentlyContinue | ForEach-Object {
                if (-not $DryRun) { Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue }
                $thumbCount++
            }
        } else {
            if (-not $DryRun) { Remove-Item $tp -Force -ErrorAction SilentlyContinue }
            $thumbCount++
        }
    }
}
Write-Ok "Thumbnail/Icon cache: $thumbCount items"

# ------------------------------------------------------------
# 13. Additional residual locations + NetworkCap / github patterns
# ------------------------------------------------------------
Write-Status "Scanning residual locations + NetworkCap traces..."
$extraPaths = @(
    "$env:ProgramData",
    "$env:LOCALAPPDATA",
    "$env:APPDATA",
    "$env:USERPROFILE\Documents",
    "$env:USERPROFILE\Downloads",
    "$env:USERPROFILE\Desktop"
)
$extraCount = 0
foreach ($ep in $extraPaths) {
    if (Test-Path $ep) {
        Get-ChildItem $ep -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $name = $_.Name
            foreach ($k in $Keywords) {
                if ($name -match $k) {
                    if (-not $DryRun) {
                        Remove-Item $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
                    }
                    $extraCount++
                    break
                }
            }
        }
    }
}
Write-Ok "Residual folders: $extraCount removed"

# ------------------------------------------------------------
# 14. Clean traces of THIS cleaner and PowerShell execution of it
# ------------------------------------------------------------
Write-Status "Removing self-traces and cleaner artifacts..."
$selfTraceCount = 0

# Prefetch of this script / powershell that ran it
if (Test-Path $prefetch) {
    Get-ChildItem $prefetch -Filter "*.pf" -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -match "ARTIFACTCLEANER|POWERSHELL|PWSH|CONHOST"
    } | ForEach-Object {
        if (-not $DryRun) { Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue }
        $selfTraceCount++
    }
}

# PSReadLine already cleared above, but double-check
$psHistory = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
if (Test-Path $psHistory) {
    if (-not $DryRun) {
        Set-Content -Path $psHistory -Value "" -Force -ErrorAction SilentlyContinue
        Remove-Item $psHistory -Force -ErrorAction SilentlyContinue
    }
    $selfTraceCount++
}

# Recent docs / jump lists that might reference the script
foreach ($rp in $recentPaths) {
    if (Test-Path $rp) {
        Get-ChildItem $rp -Force -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -match "ArtifactCleaner|\.ps1"
        } | ForEach-Object {
            if (-not $DryRun) { Remove-Item $_.FullName -Force -Recurse -ErrorAction SilentlyContinue }
            $selfTraceCount++
        }
    }
}

# UserAssist entries related to powershell / the script
if (Test-Path $userAssistBase) {
    Get-ChildItem $userAssistBase -ErrorAction SilentlyContinue | ForEach-Object {
        $countPath = Join-Path $_.PSPath "Count"
        if (Test-Path $countPath) {
            $props = Get-ItemProperty $countPath -ErrorAction SilentlyContinue
            if ($props) {
                $props.PSObject.Properties | Where-Object {
                    $_.Name -notin @("PSPath","PSParentPath","PSChildName","PSDrive","PSProvider")
                } | ForEach-Object {
                    # ROT13 decode rough check is hard; just clear everything under UserAssist again for safety when Aggressive
                    if ($Aggressive) {
                        if (-not $DryRun) {
                            Remove-ItemProperty -Path $countPath -Name $_.Name -Force -ErrorAction SilentlyContinue
                        }
                        $selfTraceCount++
                    }
                }
            }
        }
    }
}

Write-Ok "Self-traces: $selfTraceCount items"

# ------------------------------------------------------------
# 15. Restart SysMain
# ------------------------------------------------------------
Write-Status "Restarting SysMain (Superfetch)..."
if (-not $DryRun) {
    Restart-Service SysMain -Force -ErrorAction SilentlyContinue
    Write-Ok "SysMain restarted"
}

# ------------------------------------------------------------
# Done
# ------------------------------------------------------------
Write-Host ""
Write-Host "========================================" -ForegroundColor Magenta
Write-Host "   Cleanup finished" -ForegroundColor Magenta
Write-Host "========================================" -ForegroundColor Magenta
Write-Host ""
Write-Warn "IMPORTANT:"
Write-Host "  - Kernel traces (PiDDBCacheTable, MmUnloadedDrivers) require a kernel driver cleaner."
Write-Host "  - Reboot the system NOW for Amcache / ShimCache / USN / Shellbags to fully settle."
Write-Host "  - After reboot, Amcache and Prefetch will rebuild clean."
Write-Host "  - PSReadLine history and PowerShell Operational log were cleared (covers NetworkCap IEX)."
Write-Host ""
if ($DryRun) {
    Write-Warn "This was a dry-run. Re-run without -DryRun to apply changes."
}
Write-Host "Done." -ForegroundColor Green
