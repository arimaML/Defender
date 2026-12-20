<#
.SYNOPSIS
    Read-only Windows incident response audit for the Defender skill.
.DESCRIPTION
    Performs a set of read-only checks and prints a summary table. It does not
    change the registry, services, files, scheduled tasks, or security settings.
    Run elevated with normal UAC for complete WMI, Defender and other checks.
    Optional text output is written only when -OutputPath is supplied.
.PARAMETER OutputPath
    Optional path for a copy of the report. Default: console only.
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/audit_readonly.ps1
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/audit_readonly.ps1 -OutputPath "$env:TEMP\audit-report.txt"
#>
#requires -Version 5.1
param(
    [string]$OutputPath = ''
)

$ErrorActionPreference = 'Continue'

$script:Lines = New-Object System.Collections.Generic.List[string]
$script:Summary = @()

function Add-Line {
    param([string]$Text = '')
    if ($null -eq $Text) { $Text = '' }
    [void]$script:Lines.Add($Text)
}
function Add-Header {
    param([string]$Title)
    Add-Line ''
    Add-Line ('=== ' + $Title + ' ===')
}
function Add-Table {
    param($Rows)
    $data = @($Rows)
    if ($data.Count -eq 0) { Add-Line '(none)'; return }
    $text = $data | Format-Table -AutoSize | Out-String -Width 240
    Add-Line $text.TrimEnd()
}
function Add-Summary {
    param([string]$Check, [string]$Status, [string]$Detail)
    $script:Summary += [pscustomobject]@{ Check = $Check; Status = $Status; Detail = $Detail }
}
function ConvertTo-Escaped {
    param([string]$Value)
    if ($null -eq $Value) { return '' }
    $builder = New-Object System.Text.StringBuilder
    foreach ($ch in $Value.ToCharArray()) {
        $code = [int]$ch
        if (($code -ge 32) -and ($code -le 126)) {
            [void]$builder.Append($ch)
        } else {
            [void]$builder.Append(('\u{0:X4}' -f $code))
        }
    }
    return $builder.ToString()
}
function Get-ExecutablePath {
    param([string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }
    $text = $CommandLine.Trim()
    if ($text.StartsWith('"')) {
        $end = $text.IndexOf('"', 1)
        if ($end -gt 0) { return $text.Substring(1, $end - 1) }
    }
    return ($text -split '\s+')[0]
}
function Resolve-WindowsPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $p = $Path.Trim().Trim('"')
    if ($p -match '^\\\?\?\\') { $p = $p.Substring(4) }
    if ($p -match '^\\SystemRoot\\') { $p = Join-Path $env:SystemRoot $p.Substring(12) }
    $p = [Environment]::ExpandEnvironmentVariables($p)
    return $p
}
function Test-UserWritablePath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    return ($Path -match '(?i)(\\AppData\\|\\ProgramData\\|\\Users\\|\\Temp\\|\\Public\\|\\Windows\\Temp\\|\\Downloads\\)')
}
function Shorten-Text {
    param([string]$Text, [int]$Max = 400)
    if ($null -eq $Text) { return '' }
    $single = $Text -replace '\r?\n', ' '
    if ($single.Length -le $Max) { return $single }
    return ($single.Substring(0, $Max) + '...')
}

Add-Line 'Defender - Windows read-only audit'
Add-Line 'Read-only: no registry, service, file, or security setting is changed by this script.'
Add-Line ('Generated: ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'))
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Add-Line ('Computer: ' + $env:COMPUTERNAME + ' | User: ' + $env:USERNAME + ' | Elevated: ' + $isAdmin)
try {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    Add-Line ('OS: ' + $os.Caption + ' ' + $os.Version + ' build ' + $os.BuildNumber + ' | LastBoot: ' + $os.LastBootUpTime)
    Add-Line ('PartOfDomain: ' + $cs.PartOfDomain + ' | Domain: ' + $cs.Domain)
} catch {
    Add-Line ('System information read failed: ' + $_.Exception.Message)
}
Add-Line 'This report checks selected locations only and is not proof that the PC is clean.'

# ---------------------------------------------------------------------------
# 1. Microsoft Defender
# ---------------------------------------------------------------------------
Add-Header '1. Microsoft Defender configuration'
try {
    $status = Get-MpComputerStatus -ErrorAction Stop
    $prefs  = Get-MpPreference -ErrorAction Stop
    Add-Line ('AntivirusEnabled=' + $status.AntivirusEnabled + '; RealTimeProtectionEnabled=' + $status.RealTimeProtectionEnabled + '; BehaviorMonitorEnabled=' + $status.BehaviorMonitorEnabled + '; IoavProtectionEnabled=' + $status.IoavProtectionEnabled + '; OnAccessProtectionEnabled=' + $status.OnAccessProtectionEnabled)
    Add-Line ('IsTamperProtected=' + $status.IsTamperProtected + '; TamperProtectionSource=' + $status.TamperProtectionSource + '; AMRunningMode=' + $status.AMRunningMode + '; ConfigurationProtection=' + $status.ConfigurationProtection)
    Add-Line ('AntivirusSignatureVersion=' + $status.AntivirusSignatureVersion + '; SignatureLastUpdated=' + $status.AntivirusSignatureLastUpdated + '; FullScanEndTime=' + $status.FullScanEndTime + '; QuickScanEndTime=' + $status.QuickScanEndTime)

    $rawPaths = @($prefs.ExclusionPath)
    $rawExts  = @($prefs.ExclusionExtension)
    $rawProcs = @($prefs.ExclusionProcess)
    $rawIps   = @($prefs.ExclusionIpAddress)
    $rawAll = @($rawPaths + $rawExts + $rawProcs + $rawIps)
    $exHidden = @($rawAll | Where-Object { $_ -match '(?i)^N/A' }).Count -gt 0
    $exPaths = @($rawPaths | Where-Object { $_ -and $_ -notmatch '(?i)^N/A' })
    $exExts  = @($rawExts | Where-Object { $_ -and $_ -notmatch '(?i)^N/A' })
    $exProcs = @($rawProcs | Where-Object { $_ -and $_ -notmatch '(?i)^N/A' })
    $exIps   = @($rawIps | Where-Object { $_ -and $_ -notmatch '(?i)^N/A' })
    Add-Line ('PUAProtection=' + $prefs.PUAProtection + '; EnableNetworkProtection=' + $prefs.EnableNetworkProtection + '; MAPSReporting=' + $prefs.MAPSReporting + '; SubmitSamplesConsent=' + $prefs.SubmitSamplesConsent + '; HideExclusionsFromLocalUsers=' + $prefs.HideExclusionsFromLocalUsers)
    Add-Line ('ExclusionPath count=' + $exPaths.Count + '; ExclusionExtension count=' + $exExts.Count + '; ExclusionProcess count=' + $exProcs.Count + '; ExclusionIpAddress count=' + $exIps.Count)
    if ($exPaths.Count -gt 0) { Add-Line ('ExclusionPath: ' + ($exPaths -join ' | ')) }
    if ($exExts.Count  -gt 0) { Add-Line ('ExclusionExtension: ' + ($exExts -join ', ')) }
    if ($exProcs.Count -gt 0) { Add-Line ('ExclusionProcess: ' + ($exProcs -join ', ')) }
    if ($exIps.Count   -gt 0) { Add-Line ('ExclusionIpAddress: ' + ($exIps -join ', ')) }
    if ($exHidden) { Add-Line 'Exclusion lists returned N/A because they are hidden from this non-elevated session. Rerun as administrator to inspect them.' }

    $defSuspicious = $false
    $defFound = $false
    if ($status.AntivirusEnabled -ne $true) { $defSuspicious = $true }
    if ($status.RealTimeProtectionEnabled -ne $true) { $defSuspicious = $true }
    if ($status.IsTamperProtected -ne $true) { $defSuspicious = $true }
    if ($prefs.PUAProtection -eq 0) { $defFound = $true }
    if ($prefs.EnableNetworkProtection -eq 0) { $defFound = $true }
    if ($prefs.HideExclusionsFromLocalUsers -eq $true) { $defFound = $true }
    if ($exHidden) { $defFound = $true }
    if ($exPaths.Count -gt 0 -or $exProcs.Count -gt 0 -or $exIps.Count -gt 0) { $defFound = $true }
    $broadExts = @($exExts | Where-Object { $_ -match '(?i)^\.?(exe|dll|ps1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|msi|scr|com|cpl|lnk)$' })
    if ($broadExts.Count -gt 0) { $defSuspicious = $true }
    if ($exPaths.Count -gt 0) {
        foreach ($ep in $exPaths) {
            if ($ep -match '(?i)^[a-z]:\\?$' -or $ep -match '(?i)^%SystemDrive%\\?$' -or $ep -match '(?i)^%USERPROFILE%' -or $ep -match '(?i)^[a-z]:\\Users(\\|$)') {
                $defSuspicious = $true
            }
        }
    }

    $smartValues = @()
    foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced','HKLM:\SOFTWARE\Policies\Microsoft\Windows\System')) {
        try {
            $v = Get-ItemProperty -LiteralPath $k -Name EnableSmartScreen -ErrorAction Stop
            if ($null -ne $v.EnableSmartScreen) { $smartValues += ($k + '=' + $v.EnableSmartScreen) }
        } catch { }
    }
    if ($smartValues.Count -gt 0) { Add-Line ('SmartScreen: ' + ($smartValues -join '; ')) } else { Add-Line 'SmartScreen: no EnableSmartScreen value found in the checked keys (verify in Windows Security/Policies).' }
    foreach ($sv in $smartValues) { if ($sv -match '=0$') { $defFound = $true } }

    $detections = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Sort-Object InitialDetectionTime -Descending | Select-Object -First 10)
    if ($detections.Count -gt 0) {
        Add-Line 'Recent Defender detections (history, not proof of current state):'
        Add-Table ($detections | ForEach-Object {
            [pscustomobject]@{
                Time = $_.InitialDetectionTime
                ThreatID = $_.ThreatID
                StatusID = $_.ThreatStatusID
                ActionSuccess = $_.ActionSuccess
                Resources = (($_.Resources | Where-Object { $_ }) -join '; ')
            }
        })
    } else {
        Add-Line 'Recent Defender detections: none.'
    }

    $defStatus = 'Clean'
    if ($defSuspicious) { $defStatus = 'Suspicious' } elseif ($defFound) { $defStatus = 'Found' }
    $defDetail = 'Realtime=' + $status.RealTimeProtectionEnabled + '; Tamper=' + $status.IsTamperProtected + '; exclusions=' + ($exPaths.Count + $exExts.Count + $exProcs.Count + $exIps.Count)
    if ($exHidden) { $defDetail += '; exclusion lists hidden (rerun elevated)' }
    Add-Summary 'Defender configuration' $defStatus $defDetail
} catch {
    Add-Line ('Defender check failed or unavailable: ' + $_.Exception.Message)
    Add-Summary 'Defender configuration' 'Unverified' 'Access/error; run as administrator or check third-party AV.'
}

# ---------------------------------------------------------------------------
# 2. WMI event subscriptions
# ---------------------------------------------------------------------------
Add-Header '2. WMI event subscriptions'
try {
    $filters   = @(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -ErrorAction Stop)
    $consumers = @(Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer -ErrorAction Stop)
    $bindings  = @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop)
    Add-Line ('Counts: filters=' + $filters.Count + '; consumers=' + $consumers.Count + '; bindings=' + $bindings.Count)
    if ($filters.Count -gt 0) {
        Add-Line 'Filters:'
        Add-Table ($filters | Select-Object Name, Query, EventNamespace)
    }
    if ($consumers.Count -gt 0) {
        Add-Line 'Consumers:'
        Add-Table ($consumers | ForEach-Object {
            [pscustomobject]@{
                Name = $_.Name
                Class = $_.CimClass.CimClassName
                ExecutablePath = $_.ExecutablePath
                CommandLineTemplate = $_.CommandLineTemplate
                ScriptText = (Shorten-Text ([string]$_.ScriptText) 300)
            }
        })
    }
    if ($bindings.Count -gt 0) {
        Add-Line 'Bindings:'
        Add-Table ($bindings | Select-Object Filter, Consumer, BindingType)
    }
    $otherFilters = @($filters | Where-Object { $_.Name -ne 'SCM Event Log Filter' })
    $otherConsumers = @($consumers | Where-Object { $_.Name -ne 'SCM Event Log Consumer' })
    if ($otherFilters.Count -gt 0 -or $otherConsumers.Count -gt 0) {
        Add-Summary 'WMI event subscriptions' 'Suspicious' 'Non-standard filter or consumer found; inspect queries and command lines.'
    } else {
        Add-Summary 'WMI event subscriptions' 'Clean' 'Only expected SCM Event Log entries or none.'
    }
} catch {
    Add-Line ('WMI subscription read failed: ' + $_.Exception.Message)
    Add-Summary 'WMI event subscriptions' 'Unverified' 'Access/error; run elevated.'
}

# ---------------------------------------------------------------------------
# 3. HKCU COM hijack candidates
# ---------------------------------------------------------------------------
Add-Header '3. HKCU COM hijack candidates'
try {
    $comRoots = @('HKCU:\Software\Classes\CLSID','HKCU:\Software\Classes\WOW6432Node\CLSID')
    $comTotal = 0
    $comEntries = @()
    foreach ($root in $comRoots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            $comTotal++
            foreach ($sub in 'InprocServer32','LocalServer32') {
                $item = Get-Item -LiteralPath (Join-Path $k.PSPath $sub) -ErrorAction SilentlyContinue
                if ($item) {
                    $value = [string]$item.GetValue('')
                    $pathExists = $false
                    if (-not [string]::IsNullOrWhiteSpace($value)) {
                        try { $pathExists = Test-Path -LiteralPath (Resolve-WindowsPath ($value.Trim().Trim('"'))) } catch { }
                    }
                    $comEntries += [pscustomobject]@{
                        CLSID = $k.PSChildName
                        Server = $sub
                        Path = $value
                        UserWritable = (Test-UserWritablePath $value)
                        PathExists = $pathExists
                        TempOrPublic = [bool]($value -match '(?i)(\\Temp\\|\\Windows\\Temp\\|\\Users\\Public\\|\\Downloads\\)')
                    }
                }
            }
        }
    }
    Add-Line ('HKCU CLSID keys scanned: ' + $comTotal + '; HKCU server entries: ' + $comEntries.Count)
    if ($comEntries.Count -gt 0) { Add-Table $comEntries }
    $comSusp = @($comEntries | Where-Object { $_.TempOrPublic })
    $comReview = @($comEntries | Where-Object { $_.UserWritable })
    if ($comSusp.Count -gt 0) {
        Add-Summary 'COM HKCU hijack candidates' 'Suspicious' ($comSusp.Count.ToString() + ' HKCU server(s) in Temp/Public; review.')
    } elseif ($comReview.Count -gt 0) {
        Add-Summary 'COM HKCU hijack candidates' 'Found' ($comReview.Count.ToString() + ' HKCU server(s) under user-writable paths; common for per-user apps, review.')
    } else {
        Add-Summary 'COM HKCU hijack candidates' 'Clean' 'No suspicious HKCU server path.'
    }
} catch {
    Add-Line ('HKCU COM scan failed: ' + $_.Exception.Message)
    Add-Summary 'COM HKCU hijack candidates' 'Unverified' 'Error reading HKCU COM registration.'
}

# ---------------------------------------------------------------------------
# 4. Non-ASCII service names and paths
# ---------------------------------------------------------------------------
Add-Header '4. Services and drivers with non-ASCII names or paths'
try {
    $allServices = @(Get-CimInstance Win32_Service -ErrorAction Stop)
    $weird = @($allServices | Where-Object { $_.Name -match '[^\x20-\x7E]' -or $_.PathName -match '[^\x20-\x7E]' })
    $allDrivers = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue)
    $weirdDrivers = @($allDrivers | Where-Object { $_.Name -match '[^\x20-\x7E]' -or $_.PathName -match '[^\x20-\x7E]' })
    Add-Line ('Non-ASCII service entries: ' + $weird.Count + '; non-ASCII driver entries: ' + $weirdDrivers.Count)
    if ($weird.Count -gt 0) {
        Add-Table ($weird | ForEach-Object {
            $exe = Get-ExecutablePath $_.PathName
            $resolved = $null
            if ($exe) { $resolved = Resolve-WindowsPath $exe }
            $exists = $false
            if ($resolved) { try { $exists = Test-Path -LiteralPath $resolved } catch { } }
            [pscustomobject]@{
                Name = ConvertTo-Escaped $_.Name
                DisplayName = $_.DisplayName
                PathName = ConvertTo-Escaped $_.PathName
                State = $_.State
                StartMode = $_.StartMode
                ExeExists = $exists
                UserWritable = (Test-UserWritablePath $_.PathName)
            }
        })
    }
    if ($weirdDrivers.Count -gt 0) {
        Add-Table ($weirdDrivers | ForEach-Object {
            [pscustomobject]@{
                Name = ConvertTo-Escaped $_.Name
                DisplayName = $_.DisplayName
                PathName = ConvertTo-Escaped $_.PathName
                State = $_.State
                StartMode = $_.StartMode
            }
        })
    }
    $weirdSusp = @()
    foreach ($s in @($weird + $weirdDrivers)) {
        if (((Get-ExecutablePath $s.PathName) -and -not (Test-Path -LiteralPath (Resolve-WindowsPath (Get-ExecutablePath $s.PathName)) -ErrorAction SilentlyContinue)) -or (Test-UserWritablePath $s.PathName)) {
            $weirdSusp += $s
        }
    }
    if ($weird.Count -gt 0 -or $weirdDrivers.Count -gt 0) {
        if ($weirdSusp.Count -gt 0) {
            Add-Summary 'Non-ASCII services/drivers' 'Suspicious' 'Missing executable or user-writable path on a non-ASCII entry.'
        } else {
            Add-Summary 'Non-ASCII services/drivers' 'Found' 'Non-ASCII identifier/path; review exact name and provenance.'
        }
    } else {
        Add-Summary 'Non-ASCII services/drivers' 'Clean' 'No non-ASCII service/driver Name or PathName.'
    }
} catch {
    Add-Line ('Service/driver Unicode scan failed: ' + $_.Exception.Message)
    Add-Summary 'Non-ASCII services/drivers' 'Unverified' 'Error querying services or drivers.'
}

# ---------------------------------------------------------------------------
# 5. Scheduled tasks with suspicious actions
# ---------------------------------------------------------------------------
Add-Header '5. Scheduled tasks with suspicious actions'
$taskHighRiskPattern = '(?i)(?:powershell|pwsh)(?:\.exe)?\s+[^#]*(?:-enc(?:odedcommand)?\b|-(?:w|windowstyle)\s+hidden|downloadstring|invoke-expression|\biex\b|https?://)|(?:mshta|wscript|cscript)(?:\.exe)?\b|cmd(?:\.exe)?\s+/c\b|\\(?:appdata|temp|users\\public)\\'
$taskOtherRiskPattern = '(?i)regsvr32(?:\.exe)?\s+/s|rundll32(?:\.exe)?\s+|\\programdata\\'
try {
    $tasks = @(Get-ScheduledTask -ErrorAction Stop)
    $taskHits = @()
    foreach ($t in $tasks) {
        $actionParts = @($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" })
        $actionText = ($actionParts -join ' ; ').Trim()
        $isWindowsTask = $t.TaskPath -like '\Microsoft\Windows\*'
        $isHit = $false
        if ($actionText -and ($actionText -match $taskHighRiskPattern)) { $isHit = $true }
        elseif (-not $isWindowsTask -and $actionText -and ($actionText -match $taskOtherRiskPattern)) { $isHit = $true }
        if ($isHit) {
            $taskHits += [pscustomobject]@{ TaskPath = $t.TaskPath; TaskName = $t.TaskName; State = $t.State; Actions = $actionText }
        }
    }
    Add-Line ('Scheduled tasks scanned: ' + $tasks.Count + '; suspicious action-pattern matches: ' + $taskHits.Count)
    if ($taskHits.Count -gt 0) { Add-Table $taskHits }
    if ($taskHits.Count -gt 0) {
        Add-Summary 'Scheduled tasks' 'Found' 'Review task provenance, signer of the executable, and trigger.'
    } else {
        Add-Summary 'Scheduled tasks' 'Clean' 'No action matched the suspicious-pattern review list.'
    }
} catch {
    Add-Line ('Scheduled tasks scan failed: ' + $_.Exception.Message)
    Add-Summary 'Scheduled tasks' 'Unverified' 'Scheduled Tasks module unavailable or access denied.'
}

# ---------------------------------------------------------------------------
# 6. Run and RunOnce
# ---------------------------------------------------------------------------
Add-Header '6. Run / RunOnce'
$runKeys = @(
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
)
$runPattern = '(?i)(?:powershell|pwsh)(?:\.exe)?.*(?:-enc(?:odedcommand)?\b|-(?:w|windowstyle)\s+hidden|downloadstring|invoke-expression|\biex\b)|(?:mshta|wscript|cscript)(?:\.exe)?\b|cmd(?:\.exe)?\s+/c\b|regsvr32(?:\.exe)?.*https?://|rundll32(?:\.exe)?.*\\temp\\|\\AppData\\Local\\Temp\\|\\Users\\Public\\|https?://'
try {
    $runEntries = @()
    foreach ($key in $runKeys) {
        if (-not (Test-Path -LiteralPath $key)) { continue }
        $props = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
        if ($null -eq $props) { continue }
        foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -like 'PS*') { continue }
            $value = [string]$p.Value
            $runEntries += [pscustomobject]@{
                Key = $key
                Name = $p.Name
                Value = $value
                SuspiciousPattern = [bool]($value -match $runPattern)
            }
        }
    }
    $runSusp = @($runEntries | Where-Object { $_.SuspiciousPattern })
    Add-Line ('Run/RunOnce values: ' + $runEntries.Count + '; pattern matches: ' + $runSusp.Count)
    if ($runEntries.Count -gt 0) { Add-Table $runEntries }
    if ($runSusp.Count -gt 0) {
        Add-Summary 'Run/RunOnce' 'Found' 'One or more values matched review patterns; inspect context.'
    } else {
        Add-Summary 'Run/RunOnce' 'Clean' 'No value matched the review patterns; entries listed above still need context.'
    }
} catch {
    Add-Line ('Run/RunOnce scan failed: ' + $_.Exception.Message)
    Add-Summary 'Run/RunOnce' 'Unverified' 'Error reading Run keys.'
}

# ---------------------------------------------------------------------------
# 7. Winlogon, AppInit, AppCertDlls, IFEO
# ---------------------------------------------------------------------------
Add-Header '7. Winlogon / AppInit / AppCertDlls / IFEO'
try {
    $wl = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop
    Add-Line ('Winlogon Shell=' + $wl.Shell + ' | Userinit=' + $wl.Userinit + ' | Notify=' + (@($wl.Notify | Where-Object { $_ }) -join ', '))
    $wlShell = [string]$wl.Shell
    $wlUserinit = [string]$wl.Userinit
    $wlNotify = @($wl.Notify | Where-Object { $_ })
    $wlSuspicious = $false
    $wlFound = $false
    if (($wlShell -replace '"','').Trim() -notmatch '(?i)^explorer\.exe$') { $wlSuspicious = $true }
    if ($wlUserinit -notmatch '(?i)userinit\.exe') { $wlSuspicious = $true }
    if ($wlNotify.Count -gt 0) { $wlFound = $true }

    $win = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' -Name AppInit_DLLs, LoadAppInit_DLLs -ErrorAction SilentlyContinue
    $appInit = [string]$win.AppInit_DLLs
    $loadAppInit = $win.LoadAppInit_DLLs
    Add-Line ('AppInit_DLLs=' + $appInit + ' | LoadAppInit_DLLs=' + $loadAppInit)
    if (-not [string]::IsNullOrWhiteSpace($appInit)) {
        $wlFound = $true
        if ($loadAppInit -eq 1) { $wlSuspicious = $true }
    }

    $appCert = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls' -ErrorAction SilentlyContinue
    if ($null -ne $appCert) {
        $appCertEntries = @($appCert.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })
        if ($appCertEntries.Count -gt 0) {
            Add-Line 'AppCertDlls:'
            Add-Table ($appCertEntries | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Value = $_.Value } })
            $wlFound = $true
        } else {
            Add-Line 'AppCertDlls: (empty)'
        }
    } else {
        Add-Line 'AppCertDlls: key not present'
    }

    $ifeoFound = @()
    foreach ($ifeoRoot in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')) {
        if (-not (Test-Path -LiteralPath $ifeoRoot)) { continue }
        foreach ($k in @(Get-ChildItem -LiteralPath $ifeoRoot -ErrorAction SilentlyContinue)) {
            $dbg = Get-ItemProperty -LiteralPath $k.PSPath -Name Debugger -ErrorAction SilentlyContinue
            if ($dbg -and $dbg.Debugger) {
                $ifeoFound += [pscustomobject]@{ Image = $k.PSChildName; Debugger = $dbg.Debugger; Key = $k.PSPath }
            }
        }
    }
    if ($ifeoFound.Count -gt 0) { Add-Line 'IFEO debugger entries:'; Add-Table $ifeoFound } else { Add-Line 'IFEO debugger entries: none' }
    if ($ifeoFound.Count -gt 0) { $wlFound = $true }

    if ($wlSuspicious) {
        Add-Summary 'Winlogon/AppInit/IFEO' 'Suspicious' 'Unexpected Winlogon values or active AppInit DLL.'
    } elseif ($wlFound) {
        Add-Summary 'Winlogon/AppInit/IFEO' 'Found' 'Notify, IFEO, AppCertDlls, or inactive AppInit content needs review.'
    } else {
        Add-Summary 'Winlogon/AppInit/IFEO' 'Clean' 'Winlogon defaults and no AppInit/AppCertDlls/IFEO debugger entries.'
    }
} catch {
    Add-Line ('Winlogon/AppInit/IFEO scan failed: ' + $_.Exception.Message)
    Add-Summary 'Winlogon/AppInit/IFEO' 'Unverified' 'Error reading one of the keys.'
}

# ---------------------------------------------------------------------------
# 8. Shortcuts with debug flags
# ---------------------------------------------------------------------------
Add-Header '8. Shortcuts with browser/Steam debug flags'
try {
    $sh = New-Object -ComObject WScript.Shell
    $shortcutRoots = @(
        "$env:USERPROFILE\Desktop",
        "$env:PUBLIC\Desktop",
        "$env:APPDATA\Microsoft\Windows\Start Menu",
        "$env:ProgramData\Microsoft\Windows\Start Menu",
        "$env:APPDATA\Microsoft\Internet Explorer\Quick Launch"
    )
    $shortcutPattern = '(?i)remote-debugging|remote-allow|cef-enable-debugging|User DataCDP'
    $shortcutHits = @()
    $shortcutCount = 0
    foreach ($root in $shortcutRoots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($lnk in @(Get-ChildItem -LiteralPath $root -Filter *.lnk -Recurse -Force -ErrorAction SilentlyContinue)) {
            $shortcutCount++
            try {
                $target = $sh.CreateShortcut($lnk.FullName)
                $text = [string]$target.TargetPath + ' ' + [string]$target.Arguments
                if ($text -match $shortcutPattern) {
                    $shortcutHits += [pscustomobject]@{ Shortcut = $lnk.FullName; Target = $target.TargetPath; Arguments = $target.Arguments }
                }
            } catch { }
        }
    }
    Add-Line ('Shortcuts scanned: ' + $shortcutCount + '; debug-flag matches: ' + $shortcutHits.Count)
    if ($shortcutHits.Count -gt 0) { Add-Table $shortcutHits }
    if ($shortcutHits.Count -gt 0) {
        Add-Summary 'Shortcut debug flags' 'Suspicious' 'Shortcut target/arguments contain remote debugging flags or a CDP profile.'
    } else {
        Add-Summary 'Shortcut debug flags' 'Clean' 'No debug-flag pattern in scanned .lnk files.'
    }
} catch {
    Add-Line ('Shortcut scan failed: ' + $_.Exception.Message)
    Add-Summary 'Shortcut debug flags' 'Unverified' 'Error while reading shortcuts.'
}

# ---------------------------------------------------------------------------
# 9. Firefox remote-access environment variable
# ---------------------------------------------------------------------------
Add-Header '9. MOZ_REMOTE_ALLOW_SYSTEM_ACCESS'
$envVarValues = @()
foreach ($scope in 'User','Machine','Process') {
    $v = [Environment]::GetEnvironmentVariable('MOZ_REMOTE_ALLOW_SYSTEM_ACCESS', $scope)
    if ($null -ne $v -and $v -ne '') { $envVarValues += [pscustomobject]@{ Scope = $scope; Value = $v } }
}
if ($envVarValues.Count -gt 0) {
    Add-Table $envVarValues
    Add-Summary 'MOZ_REMOTE_ALLOW_SYSTEM_ACCESS' 'Suspicious' 'Variable is set; inspect Firefox debugging configuration.'
} else {
    Add-Line 'Variable is not set in User, Machine, or Process scope.'
    Add-Summary 'MOZ_REMOTE_ALLOW_SYSTEM_ACCESS' 'Clean' 'Variable is not set.'
}

# ---------------------------------------------------------------------------
# 10. Hosts file
# ---------------------------------------------------------------------------
Add-Header '10. Hosts file'
$hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
try {
    $hostsLines = @(Get-Content -LiteralPath $hostsPath -ErrorAction Stop)
    $activeHostLines = @()
    foreach ($line in $hostsLines) {
        $trimmed = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed.StartsWith('#')) { continue }
        if ($trimmed -match '(?i)^127\.0\.0\.1\s+(localhost|localhost\.localdomain)(\s|$)') { continue }
        if ($trimmed -match '(?i)^::1\s+(localhost|ip6-localhost)(\s|$)') { continue }
        $activeHostLines += $trimmed
    }
    Add-Line ('Non-default active hosts entries: ' + $activeHostLines.Count)
    if ($activeHostLines.Count -gt 0) { $activeHostLines | ForEach-Object { Add-Line ('  ' + $_) } }
    if ($activeHostLines.Count -gt 0) {
        Add-Summary 'Hosts file' 'Found' 'Active non-localhost mapping(s); verify whether intentional.'
    } else {
        Add-Summary 'Hosts file' 'Clean' 'No non-localhost active entries.'
    }
} catch {
    Add-Line ('Hosts read failed: ' + $_.Exception.Message)
    Add-Summary 'Hosts file' 'Unverified' 'Could not read hosts file.'
}

# ---------------------------------------------------------------------------
# 11. Debug ports
# ---------------------------------------------------------------------------
Add-Header '11. Listening debug ports (9222, 9223, 9231)'
try {
    $connections = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalPort -in 9222, 9223, 9231 })
    if ($connections.Count -gt 0) {
        $portRows = $connections | ForEach-Object {
            $proc = $null
            try { $proc = Get-Process -Id $_.OwningProcess -ErrorAction Stop } catch { }
            $procName = 'unknown'
            if ($proc) { $procName = $proc.ProcessName }
            [pscustomobject]@{
                LocalAddress = $_.LocalAddress
                LocalPort = $_.LocalPort
                OwningProcess = $_.OwningProcess
                Process = $procName
            }
        }
        Add-Table $portRows
        Add-Summary 'Debug ports 9222/9223/9231' 'Suspicious' 'A listening debug port was found; identify the owning process and shortcut.'
    } else {
        Add-Line 'No listeners on these ports.'
        Add-Summary 'Debug ports 9222/9223/9231' 'Clean' 'No listeners on 9222/9223/9231.'
    }
} catch {
    Add-Line ('Port scan failed: ' + $_.Exception.Message)
    Add-Summary 'Debug ports 9222/9223/9231' 'Unverified' 'Could not enumerate TCP listeners.'
}

# ---------------------------------------------------------------------------
# 12. Service installation events (7045) in the last 24 hours
# ---------------------------------------------------------------------------
Add-Header '12. Event 7045 (service installed) - last 24 hours'
try {
    $events = @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045; StartTime=(Get-Date).AddDays(-1)} -MaxEvents 100 -ErrorAction Stop)
    if ($events.Count -gt 0) {
        Add-Table ($events | ForEach-Object {
            [pscustomobject]@{ TimeCreated = $_.TimeCreated; Message = (Shorten-Text ([string]$_.Message) 400) }
        })
        Add-Summary 'Event 7045 last 24h' 'Found' ($events.Count.ToString() + ' service-install event(s); review against timeline.')
    } else {
        Add-Line 'No 7045 events in the last 24 hours.'
        Add-Summary 'Event 7045 last 24h' 'Clean' 'No service-install events in the checked period.'
    }
} catch {
    Add-Line ('7045 query failed: ' + $_.Exception.Message)
    Add-Summary 'Event 7045 last 24h' 'Unverified' 'Could not query System event log.'
}

# ---------------------------------------------------------------------------
# 13. Loaded drivers and signatures
# ---------------------------------------------------------------------------
Add-Header '13. Loaded drivers and signatures'
try {
    $drivers = @(Get-CimInstance Win32_SystemDriver -ErrorAction Stop | Where-Object { $_.State -eq 'Running' })
    $driverRows = @()
    $badDrivers = 0
    foreach ($d in $drivers) {
        $path = $d.PathName
        if ([string]::IsNullOrWhiteSpace($path)) {
            try {
                $svc = Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $d.Name) -Name ImagePath -ErrorAction Stop
                $path = $svc.ImagePath
            } catch { $path = $null }
        }
        if (-not [string]::IsNullOrWhiteSpace($path)) { $path = Resolve-WindowsPath $path }
        $sigStatus = 'NotChecked'
        $signer = ''
        if ($path -and (Test-Path -LiteralPath $path)) {
            try {
                $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
                $sigStatus = [string]$sig.Status
                if ($sig.SignerCertificate) { $signer = $sig.SignerCertificate.Subject }
            } catch {
                $sigStatus = 'SignatureError'
            }
        } else {
            $sigStatus = 'FileNotFound'
        }
        if ($sigStatus -ne 'Valid') { $badDrivers++ }
        $driverRows += [pscustomobject]@{
            Name = $d.Name
            StartMode = $d.StartMode
            Signature = $sigStatus
            Signer = $signer
            Path = $path
        }
    }
    Add-Line ('Running drivers: ' + $drivers.Count + '; signature-invalid/missing: ' + $badDrivers)
    if ($driverRows.Count -gt 0) { Add-Table $driverRows }
    if ($badDrivers -gt 0) {
        Add-Summary 'Loaded drivers and signatures' 'Found' ($badDrivers.ToString() + ' running driver(s) with invalid/missing/unverified signature.')
    } else {
        Add-Summary 'Loaded drivers and signatures' 'Clean' 'All running drivers have valid signatures; valid signature does not prove absence of vulnerabilities.'
    }
} catch {
    Add-Line ('Loaded driver check failed: ' + $_.Exception.Message)
    Add-Summary 'Loaded drivers and signatures' 'Unverified' 'Error enumerating or signing drivers.'
}

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
Add-Header 'Summary'
Add-Table $script:Summary
Add-Line ''
Add-Line 'Read-only audit complete. No changes were made.'
Add-Line 'Not covered by this helper: HKLM COM, Print Monitors, LSA packages, Netsh helpers, BITS jobs, Firefox policy/config files, browser debugging preferences, and full disk/registry forensics. Use references/ for those checks.'
Add-Line 'A clean result here is not proof that the PC is clean. Complete the reference checks, reboot-verify any fixes, and secure accounts from a clean device.'

$report = $script:Lines -join [Environment]::NewLine
Write-Output $report

if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    try {
        Set-Content -LiteralPath $OutputPath -Value $report -Encoding UTF8 -ErrorAction Stop
        Write-Host ('Report saved: ' + $OutputPath)
    } catch {
        Write-Host ('Could not save report: ' + $_.Exception.Message)
    }
}
