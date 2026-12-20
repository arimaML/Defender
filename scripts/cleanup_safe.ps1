<#
.SYNOPSIS
    Plan-driven safe cleanup helper for the Defender skill.
.DESCRIPTION
    Applies only explicitly listed cleanup targets after validation and user
    confirmation. It does NOT auto-discover malware. It refuses protected
    system paths and Microsoft-signed files/drivers, backs up registry keys,
    service data, Scheduled Task XML, WMI objects and file hashes/metadata,
    logs every action, and stops with "manual review required" when a target
    cannot be verified.

    Run only on an authorized Windows 10/11 machine after producing a cleanup
    plan from the read-only audit. Test the plan first with -DryRun.

    IMPORTANT: This is a safety wrapper, not a forensic tool. It never copies
    malicious files to the backup directory; it records file metadata and
    hashes instead. Use an isolated evidence process if a sample must be kept.

.PARAMETER PlanPath
    Required path to a JSON cleanup plan. Only listed items are touched.

.PARAMETER BackupDir
    Optional path for the backup directory. It must not exist yet. If omitted,
    a new directory is created in %TEMP% with a timestamp.

.PARAMETER Confirm
    Skip the interactive YES prompt. The plan is still validated first.
    Without this switch, the script prints the plan and requires typing YES.

.PARAMETER DryRun
    Validate the plan and print the actions without any changes. Does not
    require the interactive prompt or administrator rights. Some read checks
    may be incomplete without elevation.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/cleanup_safe.ps1 -PlanPath .\cleanup-plan.json -DryRun

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/cleanup_safe.ps1 -PlanPath .\cleanup-plan.json -BackupDir "$env:TEMP\DefenderBackup" -Confirm

.NOTES
    JSON plan schema (all sections optional; use an empty array or omit a section):

    {
      "services": [
        { "name": "Exact service name" }
      ],
      "scheduledTasks": [
        { "taskPath": "\\", "taskName": "Exact task name" }
      ],
      "wmi": {
        "filters":   ["Exact __EventFilter Name"],
        "consumers": ["Exact __EventConsumer Name"]
      },
      "comKeys": [
        "HKCU:\\Software\\Classes\\CLSID\\{00000000-0000-0000-0000-000000000000}"
      ],
      "runEntries": [
        { "key": "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "name": "Exact value name" }
      ],
      "files": [
        { "path": "C:\\ProgramData\\Example\\payload.exe", "sha256": "64 hexadecimal characters" }
      ]
    }

    Constraints enforced by the script:
      - services/tasks/WMI/registry actions require an elevated session;
      - files and service binaries under Windows or WindowsApps are refused;
      - Microsoft-signed files/drivers are refused;
      - files require a matching SHA-256 and are never copied to the backup;
      - Scheduled Tasks under \\Microsoft\\ are refused;
      - WMI filters/consumers must be named explicitly; bindings to non-target
        filters/consumers cause "manual review required";
      - COM keys are restricted to HKCU\\Software\\Classes\\CLSID and
        HKCU\\Software\\Classes\\WOW6432Node\\CLSID with a user-writable server path;
      - Run values are restricted to the standard Run/RunOnce keys.

    Exit codes:
      0 = completed or dry-run passed
      2 = validation issue(s); manual review required; no changes made
      3 = cancelled by the user
      4 = backup/execution error; inspect the backup log and re-audit
      5 = administrator rights required
#>
#requires -Version 5.1
param(
    [string]$PlanPath = '',
    [string]$BackupDir = '',
    [switch]$Confirm,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'

$script:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$script:Issues = @()
$script:Notices = @()
$script:PlanLines = @()
$script:PlanCount = 0
$script:BackupRoot = $null
$script:LogPath = $null
$script:Timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'

function Add-Issue {
    param([string]$Message)
    $script:Issues += $Message
}
function Add-Notice {
    param([string]$Message)
    $script:Notices += $Message
}
function Add-PlanItem {
    param([string]$Message)
    $script:PlanLines += $Message
    $script:PlanCount = $script:PlanCount + 1
}
function Write-ActionLog {
    param([string]$Message)
    $line = '[' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '] ' + $Message
    Write-Host $line
    if ($script:LogPath) {
        try { Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8 -ErrorAction Stop } catch { }
    }
}
function Get-PlanItems {
    param($Value)
    if ($null -eq $Value) { return @() }
    return @($Value)
}
function Test-ProtectedPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $true }
    try { $full = [IO.Path]::GetFullPath($Path) } catch { return $true }
    $roots = @()
    if ($env:SystemRoot) { $roots += $env:SystemRoot }
    if ($env:ProgramFiles) {
        $roots += (Join-Path $env:ProgramFiles 'WindowsApps')
        $roots += (Join-Path $env:ProgramFiles 'Windows Defender')
    }
    if (${env:ProgramFiles(x86)}) {
        $roots += (Join-Path ${env:ProgramFiles(x86)} 'WindowsApps')
        $roots += (Join-Path ${env:ProgramFiles(x86)} 'Windows Defender')
    }
    if ($env:ProgramData) { $roots += (Join-Path $env:ProgramData 'Microsoft\Windows Defender') }
    foreach ($root in $roots) {
        if ([string]::IsNullOrWhiteSpace($root)) { continue }
        $trimmed = $root.TrimEnd('\')
        if ($full.Equals($trimmed, [StringComparison]::OrdinalIgnoreCase) -or $full.StartsWith($trimmed + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}
function Test-UserWritablePath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $expanded = [Environment]::ExpandEnvironmentVariables($Path)
    return ($expanded -match '(?i)(\\AppData\\|\\ProgramData\\|\\Users\\|\\Temp\\|\\Public\\|\\Windows\\Temp\\|\\Downloads\\)')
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
function Get-SignatureInfo {
    param([string]$Path)
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $signer = ''
        if ($sig.SignerCertificate) { $signer = $sig.SignerCertificate.Subject }
        return [pscustomobject]@{ Status = [string]$sig.Status; Signer = $signer }
    } catch {
        return [pscustomobject]@{ Status = 'SignatureError'; Signer = '' }
    }
}
function Test-MicrosoftSignature {
    param($SignatureInfo)
    if ($null -eq $SignatureInfo) { return $false }
    if ($SignatureInfo.Status -ne 'Valid') { return $false }
    return ($SignatureInfo.Signer -match '(?i)(CN=Microsoft|Windows Hardware Compatibility Publisher|O=Microsoft Corporation)')
}
function Get-ServiceByName {
    param([string]$Name)
    try {
        $s = Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.Name -eq $Name } | Select-Object -First 1
        if ($s) { return $s }
    } catch { }
    try {
        $s = Get-CimInstance Win32_SystemDriver -ErrorAction Stop | Where-Object { $_.Name -eq $Name } | Select-Object -First 1
        return $s
    } catch { return $null }
}
function Test-ServiceForCleanup {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return [pscustomobject]@{ Status = 'Issue'; Message = 'Service name is empty.' } }
    $svc = Get-ServiceByName $Name
    if (-not $svc) { return [pscustomobject]@{ Status = 'Absent'; Message = ('Service not found: ' + $Name); Service = $null } }
    $rawPath = [string]$svc.PathName
    if ([string]::IsNullOrWhiteSpace($rawPath)) { return [pscustomobject]@{ Status = 'Issue'; Message = ('Service has no PathName: ' + $Name); Service = $svc } }
    $exe = Get-ExecutablePath $rawPath
    if ([string]::IsNullOrWhiteSpace($exe)) { return [pscustomobject]@{ Status = 'Issue'; Message = ('Could not parse service binary path: ' + $Name); Service = $svc } }
    $resolved = Resolve-WindowsPath $exe
    if ([string]::IsNullOrWhiteSpace($resolved) -or -not [IO.Path]::IsPathRooted($resolved)) { return [pscustomobject]@{ Status = 'Issue'; Message = ('Service binary path is not absolute: ' + $Name); Service = $svc } }
    if (Test-ProtectedPath $resolved) { return [pscustomobject]@{ Status = 'Issue'; Message = ('Service binary is under a protected system path: ' + $resolved); Service = $svc } }
    $sig = $null
    if (Test-Path -LiteralPath $resolved -PathType Leaf) {
        $sig = Get-SignatureInfo $resolved
        if ($sig.Status -eq 'SignatureError') { return [pscustomobject]@{ Status = 'Issue'; Message = ('Could not verify service binary signature: ' + $resolved); Service = $svc } }
        if (Test-MicrosoftSignature $sig) { return [pscustomobject]@{ Status = 'Issue'; Message = ('Service binary is Microsoft-signed: ' + $resolved); Service = $svc } }
    }
    return [pscustomobject]@{ Status = 'Valid'; Message = 'ok'; Service = $svc; ExePath = $resolved; Signature = $sig }
}
function Test-FileForCleanup {
    param([string]$Path, [string]$Sha256)
    if ([string]::IsNullOrWhiteSpace($Path)) { return [pscustomobject]@{ Status = 'Issue'; Message = 'File path is empty.' } }
    if (-not [IO.Path]::IsPathRooted($Path)) { return [pscustomobject]@{ Status = 'Issue'; Message = ('File path is not absolute: ' + $Path) } }
    try { $full = [IO.Path]::GetFullPath($Path) } catch { return [pscustomobject]@{ Status = 'Issue'; Message = ('Invalid file path: ' + $Path) } }
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { return [pscustomobject]@{ Status = 'Absent'; Message = ('File not found: ' + $full) } }
    $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return [pscustomobject]@{ Status = 'Issue'; Message = ('File is a reparse point: ' + $full) } }
    if (Test-ProtectedPath $full) { return [pscustomobject]@{ Status = 'Issue'; Message = ('File is under a protected system path: ' + $full) } }
    if ([string]::IsNullOrWhiteSpace($Sha256) -or $Sha256 -notmatch '^[0-9A-Fa-f]{64}$') { return [pscustomobject]@{ Status = 'Issue'; Message = ('Missing or invalid SHA-256 in the plan for: ' + $full) } }
    try { $actual = (Get-FileHash -LiteralPath $full -Algorithm SHA256 -ErrorAction Stop).Hash } catch { return [pscustomobject]@{ Status = 'Issue'; Message = ('Could not hash file: ' + $full) } }
    if (-not $actual.Equals($Sha256, [StringComparison]::OrdinalIgnoreCase)) { return [pscustomobject]@{ Status = 'Issue'; Message = ('SHA-256 mismatch for: ' + $full) } }
    $sig = Get-SignatureInfo $full
    if ($sig.Status -eq 'SignatureError') { return [pscustomobject]@{ Status = 'Issue'; Message = ('Could not check file signature: ' + $full) } }
    if (Test-MicrosoftSignature $sig) { return [pscustomobject]@{ Status = 'Issue'; Message = ('File is Microsoft-signed: ' + $full) } }
    return [pscustomobject]@{ Status = 'Valid'; Message = 'ok'; FullPath = $full; Signature = $sig }
}
function Get-ComServerPaths {
    param([string]$KeyPath)
    $paths = @()
    foreach ($sub in 'InprocServer32','LocalServer32') {
        $item = Get-Item -LiteralPath (Join-Path $KeyPath $sub) -ErrorAction SilentlyContinue
        if ($item) {
            $value = [string]$item.GetValue('')
            if (-not [string]::IsNullOrWhiteSpace($value)) { $paths += $value }
        }
    }
    return $paths
}
function Test-ComForCleanup {
    param([string]$KeyPath)
    if ([string]::IsNullOrWhiteSpace($KeyPath)) { return [pscustomobject]@{ Status = 'Issue'; Message = 'COM key path is empty.' } }
    if ($KeyPath -notmatch '^HKCU:\\Software\\Classes\\(WOW6432Node\\)?CLSID\\') { return [pscustomobject]@{ Status = 'Issue'; Message = ('COM cleanup is restricted to HKCU CLSID keys: ' + $KeyPath) } }
    if (-not (Test-Path -LiteralPath $KeyPath)) { return [pscustomobject]@{ Status = 'Absent'; Message = ('COM key not found: ' + $KeyPath) } }
    $servers = @(Get-ComServerPaths $KeyPath)
    if ($servers.Count -eq 0) { return [pscustomobject]@{ Status = 'Issue'; Message = ('COM key has no server value: ' + $KeyPath) } }
    $writable = @($servers | Where-Object { Test-UserWritablePath $_ })
    if ($writable.Count -eq 0) { return [pscustomobject]@{ Status = 'Issue'; Message = ('COM server is not under a user-writable path: ' + $KeyPath) } }
    return [pscustomobject]@{ Status = 'Valid'; Message = 'ok' }
}
function Get-AllowedRunKeys {
    return @(
        'hkcu:\software\microsoft\windows\currentversion\run',
        'hkcu:\software\microsoft\windows\currentversion\runonce',
        'hklm:\software\microsoft\windows\currentversion\run',
        'hklm:\software\microsoft\windows\currentversion\runonce',
        'hklm:\software\wow6432node\microsoft\windows\currentversion\run',
        'hklm:\software\wow6432node\microsoft\windows\currentversion\runonce',
        'hkcu:\software\microsoft\windows\currentversion\policies\explorer\run',
        'hklm:\software\microsoft\windows\currentversion\policies\explorer\run'
    )
}
function Test-RunForCleanup {
    param([string]$Key, [string]$Name)
    if ([string]::IsNullOrWhiteSpace($Key) -or [string]::IsNullOrWhiteSpace($Name)) { return [pscustomobject]@{ Status = 'Issue'; Message = 'Run entry key or value name is empty.' } }
    $allowed = Get-AllowedRunKeys
    if (-not ($allowed -contains $Key.ToLowerInvariant())) { return [pscustomobject]@{ Status = 'Issue'; Message = ('Run key is outside the allowed list: ' + $Key) } }
    if (-not (Test-Path -LiteralPath $Key)) { return [pscustomobject]@{ Status = 'Absent'; Message = ('Run key not found: ' + $Key) } }
    $keyItem = Get-Item -LiteralPath $Key -ErrorAction Stop
    $actualName = @($keyItem.GetValueNames() | Where-Object { $_ -eq $Name } | Select-Object -First 1)
    if ($actualName.Count -eq 0) { return [pscustomobject]@{ Status = 'Absent'; Message = ('Run value not found: ' + $Name) } }
    $value = [string]$keyItem.GetValue($actualName[0])
    return [pscustomobject]@{ Status = 'Valid'; Message = 'ok'; Key = $Key; Name = $actualName[0]; Value = $value }
}
function Get-WmiState {
    $filters = @(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -ErrorAction Stop)
    $consumers = @(Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer -ErrorAction Stop)
    $bindings = @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop)
    return [pscustomobject]@{ Filters = $filters; Consumers = $consumers; Bindings = $bindings }
}
function Get-CimPropertyBag {
    param($Object)
    $bag = [ordered]@{}
    foreach ($p in $Object.CimInstanceProperties) { $bag[$p.Name] = $p.Value }
    return $bag
}
function Save-Json {
    param($Object, [string]$Path)
    $json = $Object | ConvertTo-Json -Depth 8
    Set-Content -LiteralPath $Path -Value $json -Encoding UTF8 -ErrorAction Stop
}
function Backup-RegistryKey {
    param([string]$PSPath, [string]$BasePath)
    $regPath = $PSPath
    if ($regPath -match '^HKCU:') { $regPath = 'HKEY_CURRENT_USER' + $regPath.Substring(5) }
    elseif ($regPath -match '^HKLM:') { $regPath = 'HKEY_LOCAL_MACHINE' + $regPath.Substring(5) }
    elseif ($regPath -match '^HKCR:') { $regPath = 'HKEY_CLASSES_ROOT' + $regPath.Substring(5) }
    elseif ($regPath -notmatch '^HKEY_') { throw ('Unsupported registry path for backup: ' + $PSPath) }
    $regOut = $BasePath + '.reg'
    $jsonOut = $BasePath + '.json'
    & reg.exe export $regPath $regOut /y | Out-Null
    if ($LASTEXITCODE -ne 0) { throw ('reg export failed (' + $LASTEXITCODE + '): ' + $PSPath) }
    if (-not (Test-Path -LiteralPath $regOut)) { throw ('Registry backup file not created: ' + $regOut) }
    $key = Get-Item -LiteralPath $PSPath -ErrorAction Stop
    $values = [ordered]@{}
    foreach ($v in $key.GetValueNames()) { $values[$v] = $key.GetValue($v) }
    Save-Json ([pscustomobject]@{ Key = $PSPath; Values = $values }) $jsonOut
}
function Backup-FileMetadata {
    param([string]$FullPath, [string]$BasePath, [string]$ExpectedSha256)
    $f = Get-Item -LiteralPath $FullPath -Force -ErrorAction Stop
    $hash = (Get-FileHash -LiteralPath $FullPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $sig = Get-SignatureInfo $FullPath
    Save-Json ([pscustomobject]@{
        Path = $FullPath
        SHA256 = $hash
        ExpectedSHA256 = $ExpectedSha256
        Length = $f.Length
        CreationTimeUtc = $f.CreationTimeUtc
        LastWriteTimeUtc = $f.LastWriteTimeUtc
        SignatureStatus = $sig.Status
        Signer = $sig.Signer
        Note = 'Binary not copied; metadata and hash only.'
    }) ($BasePath + '.json')
}
function Backup-ServiceItem {
    param($Service, [string]$BasePath)
    Backup-RegistryKey -PSPath ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $Service.Name) -BasePath $BasePath
    Save-Json ([pscustomobject]@{
        Name = $Service.Name
        DisplayName = $Service.DisplayName
        PathName = $Service.PathName
        State = $Service.State
        StartMode = $Service.StartMode
        ServiceType = $Service.ServiceType
        StartName = $Service.StartName
    }) ($BasePath + '-info.json')
}
function Backup-ScheduledTaskItem {
    param($Task, [string]$BasePath)
    $xml = Export-ScheduledTask -TaskName $Task.TaskName -TaskPath $Task.TaskPath -ErrorAction Stop
    Set-Content -LiteralPath ($BasePath + '.xml') -Value $xml -Encoding UTF8 -ErrorAction Stop
    $actions = @($Task.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" })
    Save-Json ([pscustomobject]@{
        TaskPath = $Task.TaskPath
        TaskName = $Task.TaskName
        State = $Task.State
        Author = $Task.Author
        Description = $Task.Description
        Actions = $actions
    }) ($BasePath + '.json')
}
function Backup-WmiState {
    param([string[]]$FilterNames, [string[]]$ConsumerNames, [string]$Dir)
    $state = Get-WmiState
    $i = 0
    foreach ($f in @($state.Filters | Where-Object { $_.Name -in $FilterNames })) {
        $i++
        Save-Json (Get-CimPropertyBag $f) (Join-Path $Dir ('filter-{0:D4}.json' -f $i))
    }
    $i = 0
    foreach ($c in @($state.Consumers | Where-Object { $_.Name -in $ConsumerNames })) {
        $i++
        Save-Json (Get-CimPropertyBag $c) (Join-Path $Dir ('consumer-{0:D4}.json' -f $i))
    }
    $i = 0
    foreach ($b in @($state.Bindings | Where-Object { ($_.Filter.Name -in $FilterNames) -or ($_.Consumer.Name -in $ConsumerNames) })) {
        $i++
        Save-Json ([pscustomobject]@{
            Filter = [string]$b.Filter
            Consumer = [string]$b.Consumer
            CreatorSID = $b.CreatorSID
            Components = (Get-CimPropertyBag $b)
        }) (Join-Path $Dir ('binding-{0:D4}.json' -f $i))
    }
}
function Test-WmiPlan {
    param([string[]]$FilterNames, [string[]]$ConsumerNames)
    if (($FilterNames.Count + $ConsumerNames.Count) -eq 0) { return }
    try { $state = Get-WmiState } catch { Add-Issue ('WMI read failed: ' + $_.Exception.Message); return }
    foreach ($fn in $FilterNames) {
        if ([string]::IsNullOrWhiteSpace($fn)) { continue }
        if ($fn -eq 'SCM Event Log Filter') { Add-Issue ('Refusing to clean the standard WMI filter: ' + $fn); continue }
        $obj = @($state.Filters | Where-Object { $_.Name -eq $fn } | Select-Object -First 1)
        if ($obj.Count -eq 0) { Add-Notice ('WMI filter not found: ' + $fn); continue }
        Add-PlanItem ('WMI FILTER ' + $fn)
    }
    foreach ($cn in $ConsumerNames) {
        if ([string]::IsNullOrWhiteSpace($cn)) { continue }
        if ($cn -eq 'SCM Event Log Consumer') { Add-Issue ('Refusing to clean the standard WMI consumer: ' + $cn); continue }
        $obj = @($state.Consumers | Where-Object { $_.Name -eq $cn } | Select-Object -First 1)
        if ($obj.Count -eq 0) { Add-Notice ('WMI consumer not found: ' + $cn); continue }
        Add-PlanItem ('WMI CONSUMER ' + $cn)
    }
    foreach ($b in @($state.Bindings)) {
        $fname = [string]$b.Filter.Name
        $cname = [string]$b.Consumer.Name
        $fTarget = $FilterNames -contains $fname
        $cTarget = $ConsumerNames -contains $cname
        if ($fTarget -and -not $cTarget) { Add-Issue ('WMI binding links target filter to non-target consumer: ' + $fname + ' -> ' + $cname) }
        if ($cTarget -and -not $fTarget) { Add-Issue ('WMI binding links non-target filter to target consumer: ' + $fname + ' -> ' + $cname) }
    }
}
function Remove-WmiTargets {
    param([string[]]$FilterNames, [string[]]$ConsumerNames)
    if (($FilterNames.Count + $ConsumerNames.Count) -eq 0) { return }
    $state = Get-WmiState
    foreach ($b in @($state.Bindings)) {
        $fname = [string]$b.Filter.Name
        $cname = [string]$b.Consumer.Name
        $fTarget = $FilterNames -contains $fname
        $cTarget = $ConsumerNames -contains $cname
        if (($fTarget -and -not $cTarget) -or ($cTarget -and -not $fTarget)) { throw ('Unplanned WMI binding relationship requires manual review: ' + $fname + ' -> ' + $cname) }
    }
    $targetBindings = @($state.Bindings | Where-Object { ($_.Filter.Name -in $FilterNames) -or ($_.Consumer.Name -in $ConsumerNames) })
    foreach ($b in $targetBindings) {
        Write-ActionLog ('REMOVE WMI binding ' + [string]$b.Filter + ' -> ' + [string]$b.Consumer)
        Remove-CimInstance -InputObject $b -ErrorAction Stop
    }
    foreach ($cname in $ConsumerNames) {
        $c = @($state.Consumers | Where-Object { $_.Name -eq $cname } | Select-Object -First 1)
        if ($c.Count -gt 0) { Write-ActionLog ('REMOVE WMI consumer ' + $cname); Remove-CimInstance -InputObject $c[0] -ErrorAction Stop }
    }
    foreach ($fname in $FilterNames) {
        $f = @($state.Filters | Where-Object { $_.Name -eq $fname } | Select-Object -First 1)
        if ($f.Count -gt 0) { Write-ActionLog ('REMOVE WMI filter ' + $fname); Remove-CimInstance -InputObject $f[0] -ErrorAction Stop }
    }
    $after = Get-WmiState
    $leftF = @($after.Filters | Where-Object { $_.Name -in $FilterNames })
    $leftC = @($after.Consumers | Where-Object { $_.Name -in $ConsumerNames })
    if ($leftF.Count -gt 0 -or $leftC.Count -gt 0) { throw 'WMI target(s) still present after removal.' }
}
function Remove-ScheduledTaskItems {
    param($TaskItems)
    foreach ($item in $TaskItems) {
        $tp = [string]$item.taskPath
        $tn = [string]$item.taskName
        if ([string]::IsNullOrWhiteSpace($tp) -or [string]::IsNullOrWhiteSpace($tn)) { throw 'Scheduled task entry has an empty path or name.' }
        if ($tp -match '^\\Microsoft(\\|$)') { throw ('Refusing to remove a built-in Microsoft task: ' + $tp + $tn) }
        try { $task = Get-ScheduledTask -TaskPath $tp -TaskName $tn -ErrorAction Stop } catch { Write-ActionLog ('ALREADY ABSENT task ' + $tp + $tn); continue }
        Write-ActionLog ('REMOVE task ' + $tp + $tn)
        Unregister-ScheduledTask -TaskPath $tp -TaskName $tn -Confirm:$false -ErrorAction Stop
        $stillTask = $null
        try { $stillTask = Get-ScheduledTask -TaskPath $tp -TaskName $tn -ErrorAction Stop } catch { $stillTask = $null }
        if ($stillTask) { throw ('Task still present after removal: ' + $tp + $tn) }
    }
}
function Stop-And-DeleteService {
    param([string]$Name)
    $check = Test-ServiceForCleanup $Name
    if ($check.Status -eq 'Absent') { Write-ActionLog ('ALREADY ABSENT service ' + $Name); return }
    if ($check.Status -ne 'Valid') { throw ('Service manual review required: ' + $check.Message) }
    $svc = $check.Service
    if ($svc.State -eq 'Running') {
        Write-ActionLog ('STOP service ' + $Name)
        try { Stop-Service -Name $Name -Force -ErrorAction Stop } catch { throw ('Could not stop service: ' + $Name + ' :: ' + $_.Exception.Message) }
        $deadline = (Get-Date).AddSeconds(20)
        while ((Get-Date) -lt $deadline) {
            $cur = Get-ServiceByName $Name
            if (-not $cur -or $cur.State -ne 'Running') { break }
            Start-Sleep -Milliseconds 500
        }
        $cur = Get-ServiceByName $Name
        if ($cur -and $cur.State -eq 'Running') { throw ('Service did not stop: ' + $Name) }
    }
    if (-not ('DefenderSvcDeleteNative' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class DefenderSvcDeleteNative {
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    private static extern IntPtr OpenSCManager(string machine, string database, int access);
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    private static extern IntPtr OpenService(IntPtr scm, string name, int access);
    [DllImport("advapi32.dll", SetLastError=true)]
    private static extern bool DeleteService(IntPtr service);
    [DllImport("advapi32.dll")]
    private static extern bool CloseServiceHandle(IntPtr handle);
    public static int Delete(string name) {
        IntPtr scm = OpenSCManager(null, null, 0xF003F);
        if (scm == IntPtr.Zero) return Marshal.GetLastWin32Error();
        IntPtr svc = OpenService(scm, name, 0x00010000);
        if (svc == IntPtr.Zero) { int e = Marshal.GetLastWin32Error(); CloseServiceHandle(scm); return e; }
        bool ok = DeleteService(svc);
        int err = ok ? 0 : Marshal.GetLastWin32Error();
        CloseServiceHandle(svc); CloseServiceHandle(scm);
        return err;
    }
}
"@
    }
    $err = [DefenderSvcDeleteNative]::Delete($Name)
    Write-ActionLog ('DELETE service ' + $Name + ' code=' + $err)
    if ($err -ne 0 -and $err -ne 1072) { throw ('DeleteService failed for ' + $Name + ' with code ' + $err) }
    Start-Sleep -Seconds 1
    $keyExists = Test-Path -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $Name)
    $remaining = Get-ServiceByName $Name
    if ($err -eq 0 -and ($remaining -or $keyExists)) { throw ('Service still present after removal: ' + $Name) }
    if ($err -eq 1072) { Write-ActionLog ('Service marked for deletion; reboot required: ' + $Name) }
}
function Remove-ComKeys {
    param($ComItems)
    foreach ($key in $ComItems) {
        $check = Test-ComForCleanup ([string]$key)
        if ($check.Status -eq 'Absent') { Write-ActionLog ('ALREADY ABSENT COM key ' + $key); continue }
        if ($check.Status -ne 'Valid') { throw ('COM manual review required: ' + $check.Message) }
        Write-ActionLog ('REMOVE COM key ' + $key)
        Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction Stop
        if (Test-Path -LiteralPath $key) { throw ('COM key still present after removal: ' + $key) }
    }
}
function Remove-RunEntries {
    param($RunItems)
    foreach ($item in $RunItems) {
        $check = Test-RunForCleanup ([string]$item.key) ([string]$item.name)
        if ($check.Status -eq 'Absent') { Write-ActionLog ('ALREADY ABSENT Run value ' + $item.key + ' :: ' + $item.name); continue }
        if ($check.Status -ne 'Valid') { throw ('Run manual review required: ' + $check.Message) }
        Write-ActionLog ('REMOVE Run value ' + $item.key + ' :: ' + $check.Name)
        Remove-ItemProperty -LiteralPath $item.key -Name $check.Name -Force -ErrorAction Stop
        $after = Test-RunForCleanup ([string]$item.key) ([string]$item.name)
        if ($after.Status -ne 'Absent') { throw ('Run value still present after removal: ' + $item.key + ' :: ' + $item.name) }
    }
}
function Remove-FileItems {
    param($FileItems)
    foreach ($item in $FileItems) {
        $check = Test-FileForCleanup ([string]$item.path) ([string]$item.sha256)
        if ($check.Status -eq 'Absent') { Write-ActionLog ('ALREADY ABSENT file ' + $item.path); continue }
        if ($check.Status -ne 'Valid') { throw ('File manual review required: ' + $check.Message) }
        Write-ActionLog ('REMOVE file ' + $check.FullPath + ' sha256=' + $item.sha256.ToUpperInvariant())
        Remove-Item -LiteralPath $check.FullPath -Force -ErrorAction Stop
        if (Test-Path -LiteralPath $check.FullPath) { throw ('File still present after removal: ' + $check.FullPath) }
    }
}

try {
    if ([string]::IsNullOrWhiteSpace($PlanPath)) { Write-Host 'PlanPath is required.'; exit 2 }
    try { $planFull = [IO.Path]::GetFullPath($PlanPath) } catch { Write-Host ('Invalid PlanPath: ' + $PlanPath); exit 2 }
    if (-not (Test-Path -LiteralPath $planFull -PathType Leaf)) { Write-Host ('Plan file not found: ' + $planFull); exit 2 }
    try { $plan = Get-Content -LiteralPath $planFull -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop } catch { Write-Host ('Could not parse plan JSON: ' + $_.Exception.Message); exit 2 }
    if (-not $DryRun -and -not $script:IsAdmin) { Write-Host 'Administrator privileges are required for execution. Re-run in an elevated PowerShell or use -DryRun.'; exit 5 }

    $filesPlan = @(Get-PlanItems $plan.files)
    $servicesPlan = @(Get-PlanItems $plan.services)
    $tasksPlan = @(Get-PlanItems $plan.scheduledTasks)
    $comPlan = @(Get-PlanItems $plan.comKeys)
    $runPlan = @(Get-PlanItems $plan.runEntries)
    $wmiFiltersPlan = @(Get-PlanItems $plan.wmi.filters | ForEach-Object { [string]$_ } | Where-Object { $_ -ne '' } | Select-Object -Unique)
    $wmiConsumersPlan = @(Get-PlanItems $plan.wmi.consumers | ForEach-Object { [string]$_ } | Where-Object { $_ -ne '' } | Select-Object -Unique)

    Write-Host ('Plan: ' + $planFull)
    Write-Host ('Mode: ' + $(if ($DryRun) { 'DRY RUN' } else { 'EXECUTION' }))
    Write-Host ''

    foreach ($entry in $filesPlan) {
        $p = [string]$entry.path
        $h = [string]$entry.sha256
        $r = Test-FileForCleanup $p $h
        if ($r.Status -eq 'Valid') { Add-PlanItem ('FILE ' + $r.FullPath + ' [sha256 match]') }
        elseif ($r.Status -eq 'Absent') { Add-Notice $r.Message }
        else { Add-Issue $r.Message }
    }
    foreach ($entry in $servicesPlan) {
        $n = [string]$entry.name
        $r = Test-ServiceForCleanup $n
        if ($r.Status -eq 'Valid') { Add-PlanItem ('SERVICE ' + $n + ' | ' + $r.Service.PathName + ' | ' + $r.Service.State) }
        elseif ($r.Status -eq 'Absent') { Add-Notice $r.Message }
        else { Add-Issue $r.Message }
    }
    foreach ($entry in $tasksPlan) {
        $tp = [string]$entry.taskPath
        $tn = [string]$entry.taskName
        if ([string]::IsNullOrWhiteSpace($tp) -or [string]::IsNullOrWhiteSpace($tn)) { Add-Issue 'Scheduled task entry has an empty path or name.'; continue }
        if ($tp -notmatch '^\\') { Add-Issue ('Scheduled task path must start with a backslash: ' + $tp); continue }
        if ($tp -match '^\\Microsoft(\\|$)') { Add-Issue ('Refusing to remove a built-in Microsoft task: ' + $tp + $tn); continue }
        try { $task = Get-ScheduledTask -TaskPath $tp -TaskName $tn -ErrorAction Stop } catch { Add-Notice ('Scheduled task not found: ' + $tp + $tn); continue }
        Add-PlanItem ('TASK ' + $tp + $tn)
    }
    foreach ($key in $comPlan) {
        $r = Test-ComForCleanup ([string]$key)
        if ($r.Status -eq 'Valid') { Add-PlanItem ('COM ' + $key) }
        elseif ($r.Status -eq 'Absent') { Add-Notice $r.Message }
        else { Add-Issue $r.Message }
    }
    foreach ($entry in $runPlan) {
        $r = Test-RunForCleanup ([string]$entry.key) ([string]$entry.name)
        if ($r.Status -eq 'Valid') { Add-PlanItem ('RUN ' + $r.Key + ' :: ' + $r.Name + ' = ' + $r.Value) }
        elseif ($r.Status -eq 'Absent') { Add-Notice $r.Message }
        else { Add-Issue $r.Message }
    }
    Test-WmiPlan $wmiFiltersPlan $wmiConsumersPlan

    if ($script:Issues.Count -gt 0) {
        Write-Host ''
        if ($script:Notices.Count -gt 0) { Write-Host 'Notices:'; $script:Notices | ForEach-Object { Write-Host (' - ' + $_) } }
        if ($script:PlanLines.Count -gt 0) { Write-Host 'Validated actions (not executed):'; $script:PlanLines | ForEach-Object { Write-Host (' - ' + $_) } }
        Write-Host ''
        Write-Host 'Issues:'
        $script:Issues | ForEach-Object { Write-Host (' - ' + $_) }
        Write-Host 'manual review required'
        exit 2
    }
    if ($script:Notices.Count -gt 0) {
        Write-Host 'Notices:'
        $script:Notices | ForEach-Object { Write-Host (' - ' + $_) }
    }
    if ($script:PlanCount -eq 0) { Write-Host 'No existing targets matched the plan. No changes made.'; exit 0 }
    Write-Host ('Planned actions: ' + $script:PlanCount)
    $script:PlanLines | ForEach-Object { Write-Host (' - ' + $_) }
    Write-Host ''
    if ($DryRun) { Write-Host 'Dry run complete: validation passed; no changes were made.'; exit 0 }
    if (-not $Confirm) {
        $answer = Read-Host 'Type YES to execute these actions; anything else cancels'
        if ($answer -notmatch '^YES$') { Write-Host 'Cancelled. No changes were made.'; exit 3 }
    }

    if ([string]::IsNullOrWhiteSpace($BackupDir)) {
        $script:BackupRoot = Join-Path $env:TEMP ('DefenderBackup-' + $script:Timestamp)
    } else {
        try { $script:BackupRoot = [IO.Path]::GetFullPath($BackupDir) } catch { Write-Host ('Invalid BackupDir: ' + $BackupDir); exit 4 }
        if (Test-Path -LiteralPath $script:BackupRoot) { Write-Host ('BackupDir already exists; choose a new path: ' + $script:BackupRoot); exit 4 }
        if (Test-ProtectedPath $script:BackupRoot) { Write-Host ('Refusing to use a system path as BackupDir: ' + $script:BackupRoot); exit 4 }
    }
    New-Item -ItemType Directory -Path $script:BackupRoot -Force | Out-Null
    foreach ($sub in 'services','tasks','wmi','com','run','files') { New-Item -ItemType Directory -Path (Join-Path $script:BackupRoot $sub) -Force | Out-Null }
    Copy-Item -LiteralPath $planFull -Destination (Join-Path $script:BackupRoot 'cleanup-plan.json') -Force -ErrorAction Stop
    $script:LogPath = Join-Path $script:BackupRoot 'cleanup.log'
    Write-ActionLog ('Starting cleanup. Plan: ' + $planFull)
    Write-ActionLog ('Backup directory: ' + $script:BackupRoot)

    # --- Backup phase: complete all exports before any removal ---
    $i = 0
    foreach ($entry in $filesPlan) {
        $i++
        $check = Test-FileForCleanup ([string]$entry.path) ([string]$entry.sha256)
        if ($check.Status -eq 'Valid') { Backup-FileMetadata -FullPath $check.FullPath -BasePath (Join-Path $script:BackupRoot ('files\file-{0:D4}' -f $i)) -ExpectedSha256 ([string]$entry.sha256); Write-ActionLog ('BACKUP file metadata ' + $check.FullPath) }
        elseif ($check.Status -eq 'Absent') { Write-ActionLog ('BACKUP skipped (absent): ' + $entry.path) }
        else { throw ('File changed since validation: ' + $check.Message) }
    }
    $i = 0
    foreach ($entry in $servicesPlan) {
        $i++
        $check = Test-ServiceForCleanup ([string]$entry.name)
        if ($check.Status -eq 'Valid') { Backup-ServiceItem -Service $check.Service -BasePath (Join-Path $script:BackupRoot ('services\service-{0:D4}' -f $i)); Write-ActionLog ('BACKUP service ' + $check.Service.Name) }
        elseif ($check.Status -eq 'Absent') { Write-ActionLog ('BACKUP skipped (absent): ' + $entry.name) }
        else { throw ('Service changed since validation: ' + $check.Message) }
    }
    $i = 0
    foreach ($entry in $tasksPlan) {
        $i++
        $tp = [string]$entry.taskPath
        $tn = [string]$entry.taskName
        try { $task = Get-ScheduledTask -TaskPath $tp -TaskName $tn -ErrorAction Stop } catch { Write-ActionLog ('BACKUP skipped (task absent): ' + $tp + $tn); continue }
        if ($tp -match '^\\Microsoft(\\|$)') { throw ('Refusing to back up a built-in Microsoft task: ' + $tp + $tn) }
        Backup-ScheduledTaskItem -Task $task -BasePath (Join-Path $script:BackupRoot ('tasks\task-{0:D4}' -f $i))
        Write-ActionLog ('BACKUP task ' + $tp + $tn)
    }
    $i = 0
    foreach ($key in $comPlan) {
        $i++
        $check = Test-ComForCleanup ([string]$key)
        if ($check.Status -eq 'Valid') { Backup-RegistryKey -PSPath ([string]$key) -BasePath (Join-Path $script:BackupRoot ('com\com-{0:D4}' -f $i)); Write-ActionLog ('BACKUP COM key ' + $key) }
        elseif ($check.Status -eq 'Absent') { Write-ActionLog ('BACKUP skipped (absent): ' + $key) }
        else { throw ('COM target changed since validation: ' + $check.Message) }
    }
    $i = 0
    foreach ($entry in $runPlan) {
        $i++
        $check = Test-RunForCleanup ([string]$entry.key) ([string]$entry.name)
        if ($check.Status -eq 'Valid') {
            Backup-RegistryKey -PSPath ([string]$entry.key) -BasePath (Join-Path $script:BackupRoot ('run\run-{0:D4}' -f $i))
            Save-Json ([pscustomobject]@{ Key = $check.Key; Name = $check.Name; Value = $check.Value }) (Join-Path $script:BackupRoot ('run\run-{0:D4}-value.json' -f $i))
            Write-ActionLog ('BACKUP Run key ' + $check.Key + ' for value ' + $check.Name)
        } elseif ($check.Status -eq 'Absent') { Write-ActionLog ('BACKUP skipped (absent): ' + $entry.key + ' :: ' + $entry.name) }
        else { throw ('Run target changed since validation: ' + $check.Message) }
    }
    if (($wmiFiltersPlan.Count + $wmiConsumersPlan.Count) -gt 0) {
        try {
            Backup-WmiState -FilterNames $wmiFiltersPlan -ConsumerNames $wmiConsumersPlan -Dir (Join-Path $script:BackupRoot 'wmi')
            Write-ActionLog 'BACKUP WMI target objects and bindings'
        } catch { throw ('WMI backup failed: ' + $_.Exception.Message) }
    }
    Write-ActionLog 'All backups complete. Starting removals.'

    # --- Removal phase ---
    Remove-WmiTargets -FilterNames $wmiFiltersPlan -ConsumerNames $wmiConsumersPlan
    Remove-ScheduledTaskItems -TaskItems $tasksPlan
    foreach ($entry in $servicesPlan) { Stop-And-DeleteService ([string]$entry.name) }
    Remove-ComKeys -ComItems $comPlan
    Remove-RunEntries -RunItems $runPlan
    Remove-FileItems -FileItems $filesPlan

    Write-ActionLog 'Cleanup completed successfully.'
    Write-Host ''
    Write-Host ('Backup: ' + $script:BackupRoot)
    Write-Host 'Reboot and run scripts/audit_readonly.ps1 again to verify that nothing returned.'
    exit 0
} catch {
    Write-Host ('Cleanup stopped: ' + $_.Exception.Message)
    if ($script:LogPath) { try { Add-Content -LiteralPath $script:LogPath -Value ('[' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '] ERROR: ' + $_.Exception.Message + ' | manual review required') -Encoding UTF8 -ErrorAction SilentlyContinue } catch { } }
    Write-Host 'manual review required'
    exit 4
}
