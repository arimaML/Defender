# Persistence Checklist

A read-only checklist for Windows 10/11 persistence mechanisms. Every command below only reads state. Export evidence before any cleanup; see the `cleanup_safe.ps1` help for the plan format.

## Contents

- [1. Services and non-ASCII names](#1-services-and-non-ascii-names)
- [2. Service installation events (7045)](#2-service-installation-events-7045)
- [3. WMI event subscriptions](#3-wmi-event-subscriptions)
- [4. COM hijacking (HKCU and HKLM)](#4-com-hijacking-hkcu-and-hklm)
- [5. Scheduled tasks, Run keys, Startup](#5-scheduled-tasks-run-keys-startup)
- [6. Winlogon, AppInit, AppCertDlls, IFEO](#6-winlogon-appinit-appcertdlls-ifeo)
- [7. Print Monitors, LSA, Netsh, BITS](#7-print-monitors-lsa-netsh-bits)
- [8. Loaded drivers and signatures](#8-loaded-drivers-and-signatures)
- [9. Evidence, timeline, and reporting](#9-evidence-timeline-and-reporting)

## 1. Services and non-ASCII names

```powershell
Get-CimInstance Win32_Service |
  Where-Object { $_.Name -match '[^\x20-\x7E]' -or $_.PathName -match '[^\x20-\x7E]' } |
  Select-Object Name, DisplayName, PathName, State, StartMode, StartName, ProcessId |
  Format-List
```

- Filter on **Name** and **PathName**, not DisplayName. Many legitimate Windows services have localized (for example, Cyrillic) display names; that is normal. A service whose *identifier* or executable path contains non-ASCII or private-use characters is unusual and needs review.
- Check whether the executable exists at the path in `PathName` (strip quotes and arguments). A missing binary, a path in a user-writable directory, a Disabled/Stopped state, and an unexplained 7045 event are high-signal indicators.
- Do not ignore a Disabled service. It remains a persistence artifact and may be re-enabled. Classify it, preserve evidence, and only then remove it under the cleanup procedure.
- Record the exact service name and path as escaped code points (`\uXXXX`) in evidence so the record survives differently-configured consoles.
- Check both user-mode services and `Win32_SystemDriver` entries. For drivers, use `references/byovd-and-drivers.md`.

## 2. Service installation events (7045)

```powershell
Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045; StartTime=(Get-Date).AddDays(-7)} -ErrorAction SilentlyContinue |
  Select-Object TimeCreated, @{n='Message';e={ ($_.Message -replace '\r?\n',' ') }} |
  Format-List
```

- The System log records newly installed services (event 7045). The message usually includes the service name, service file name, service type, and start type.
- Compare each event with the user's timeline, installed software, and file creation times. Legitimate applications, Windows updates, and drivers also install services.
- Correlate with the executable's timestamp, signature, publisher, and whether the path exists. Do not mark a service malicious from the event alone.
- Include the event ID, timestamp, service name, and binary path in the report.

## 3. WMI event subscriptions

```powershell
Get-CimInstance -Namespace root/subscription -ClassName __EventFilter         -ErrorAction SilentlyContinue |
  Select-Object Name, Query, EventNamespace
Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer       -ErrorAction SilentlyContinue |
  Select-Object Name, __CLASS, ExecutablePath, CommandLineTemplate, ScriptText
Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue |
  Format-List
```

- Expected on Windows is normally the SCM Event Log filter and consumer. Any other filter, consumer, or binding needs an explanation and matching software.
- `CommandLineEventConsumer` can launch a command, and `ActiveScriptEventConsumer` can store script text. Treat either as suspicious until proven legitimate.
- Check the filter query for user-writable paths, script hosts, encoded commands, or unusual event classes.
- The script must run elevated or the subscription namespace may be unreadable. Mark it **unverified** rather than "clean" if access is denied.
- Removal must preserve the filter, consumer, and binding data first. Stop and mark `manual review required` if the relationship between objects is unclear.

## 4. COM hijacking (HKCU and HKLM)

COM hijacking uses CLSID registration which loads an attacker-controlled server when a legitimate application instantiates the object. HKCU needs no administrator rights; HKLM requires privilege but may be abused after elevation.

```powershell
$roots = @(
  'HKCU:\Software\Classes\CLSID',
  'HKCU:\Software\Classes\WOW6432Node\CLSID',
  'HKLM:\Software\Classes\CLSID',
  'HKLM:\Software\Classes\WOW6432Node\CLSID'
)
foreach ($root in $roots) {
  if (-not (Test-Path -LiteralPath $root)) { continue }
  Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue | ForEach-Object {
    $key = $_.PSPath
    foreach ($sub in 'InprocServer32','LocalServer32') {
      $item = Get-Item -LiteralPath (Join-Path $key $sub) -ErrorAction SilentlyContinue
      if ($item) {
        $value = [string]$item.GetValue('')
        if ($value -match '(?i)(\\AppData\\|\\ProgramData\\|\\Users\\|\\Temp\\|\\Public\\|\\Windows\\Temp)') {
          [pscustomobject]@{ Key = $key; Server = $sub; Path = $value }
        }
      }
    }
  }
}
```

- Review HKCU entries first. Also compare an HKCU CLSID with its HKLM counterpart: an HKCU override pointing to a completely different binary is the classic hijack pattern.
- Listed paths are review candidates, not automatic verdicts. Some legitimate per-user applications register servers under `%LOCALAPPDATA%`; check the publisher, signature, install history, and whether the application is installed.
- Also inspect `TreatAs` and unusual CLSID subkeys when HKCU/HKLM entries are inconsistent.
- Export each exact key under `HKCU\Software\Classes\CLSID\...` before cleanup. Do not bulk-delete all HKCU CLSIDs. The cleanup helper restricts this action to HKCU COM keys and treats HKLM COM as `manual review required`.

## 5. Scheduled tasks, Run keys, Startup

```powershell
Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
  $actions = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; '
  [pscustomobject]@{
    TaskPath = $_.TaskPath
    TaskName = $_.TaskName
    State    = $_.State
    Actions  = $actions
  }
} | Format-Table -AutoSize -Wrap
```

Review tasks in non-Microsoft paths first. Common suspicious actions include encoded PowerShell, script hosts (`wscript`, `cscript`, `mshta`), `regsvr32`, `rundll32`, `cmd /c`, and executables/scripts in user-writable directories. A normal task may also use PowerShell, so judge by the full action, signer, trigger, and installation context.

```powershell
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
foreach ($k in $runKeys) {
  if (Test-Path -LiteralPath $k) {
    $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
    $p.PSObject.Properties |
      Where-Object { $_.Name -notmatch '^PS' } |
      ForEach-Object { [pscustomobject]@{ Key = $k; Name = $_.Name; Value = $_.Value } }
  }
} | Format-Table -AutoSize -Wrap

Get-ChildItem "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup" -Force -ErrorAction SilentlyContinue
Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup" -Force -ErrorAction SilentlyContinue
```

Export Run keys before removing values. Startup shortcuts may have their target or arguments in a user-writable directory; inspect them with the browser debug-hijack procedure if they launch a browser or Steam.

## 6. Winlogon, AppInit, AppCertDlls, IFEO

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' |
  Select-Object Shell, Userinit, Notify

Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' -Name AppInit_DLLs, LoadAppInit_DLLs -ErrorAction SilentlyContinue
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls' -ErrorAction SilentlyContinue

Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue |
  ForEach-Object {
    $p = Get-ItemProperty -LiteralPath $_.PSPath -Name Debugger -ErrorAction SilentlyContinue
    if ($p.Debugger) { [pscustomobject]@{ Target = $_.PSChildName; Debugger = $p.Debugger } }
  }
```

- **Winlogon:** `Shell` should be `explorer.exe`; `Userinit` normally points to `userinit.exe`. Review unusual `Notify` values and missing/unexpected `Shell`/`Userinit` settings.
- **AppInit_DLLs:** normally empty with `LoadAppInit_DLLs` set to 0. Any injected DLL is high-signal and must be verified by signature and provenance.
- **AppCertDlls:** normally absent or empty. Review any DLL value and its signer.
- **IFEO:** a `Debugger` value under an image name can be legitimate for a debugger or security tool, but it is also an execution redirect. Review each one. Check the 32-bit vendor-key view (`WOW6432Node`) as well.

## 7. Print Monitors, LSA, Netsh, BITS

```powershell
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors' -ErrorAction SilentlyContinue |
  ForEach-Object { Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue }

Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' |
  Select-Object 'Security Packages', 'Authentication Packages', 'Notification Packages'

netsh interface portproxy show all
netsh winhttp show proxy
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NetSh' -ErrorAction SilentlyContinue

Get-BitsTransfer -AllUsers -ErrorAction SilentlyContinue |
  Select-Object DisplayName, OwnerAccount, JobState, CreationTime, TransferType
```

- **Print Monitors:** each subkey may have a `Driver` DLL; verify the DLL signature and vendor. Do not remove legitimate vendor print software.
- **LSA:** unexpected package names or DLLs are suspicious. `Security Packages` may legitimately be empty on some Windows 11 installations; always compare with the OS baseline before changing anything. Never modify LSA packages on a hunch.
- **Netsh:** check port proxies, WinHTTP proxy, and registered helper DLLs. Unexpected entries are worth review.
- **BITS:** legitimate Windows Update and software deployments use BITS. Review job owner, name, URLs, creation time, and command configuration. Do not cancel legitimate update jobs without user consent.

## 8. Loaded drivers and signatures

```powershell
Get-CimInstance Win32_SystemDriver |
  Where-Object { $_.State -eq 'Running' } |
  Select-Object Name, DisplayName, PathName, StartMode

Get-CimInstance Win32_SystemDriver |
  Where-Object { $_.State -eq 'Running' -and $_.PathName } |
  ForEach-Object {
    $p = $_.PathName -replace '^\\SystemRoot\\', "$env:SystemRoot\"
    $p = $p -replace '^\\\?\?\\', ''
    $p = [Environment]::ExpandEnvironmentVariables($p)
    if (Test-Path -LiteralPath $p) {
      $s = Get-AuthenticodeSignature -LiteralPath $p
      [pscustomobject]@{ Name = $_.Name; Path = $p; Status = $s.Status; Signer = $s.SignerCertificate.Subject }
    }
  }
```

- Check BCD flags with `bcdedit /enum '{current}'` (read-only) for `testsigning`, `nointegritychecks`, and `disableelamdrivers`.
- Compare signatures with the known-vulnerable-driver reference and the vendor. A valid signature does not make a driver safe.
- See `references/byovd-and-drivers.md` before deciding that a driver is malicious or safe. Do not remove a driver just because it belongs to an anti-cheat or gaming tool.

## 9. Evidence, timeline, and reporting

For every finding, record:

- exact name, path, hash, signature status, signer, and timestamps;
- the read-only command and its output or a saved report;
- the event(s) that support it (7045, creation time, boot time, software installation);
- the verdict: **Found**, **Clean**, or **Suspicious** (or **Unverified** if access was denied).

Keep the read-only audit separate from cleanup. After cleanup and a reboot, repeat these checks. If any removed persistence returns, escalate to a rebuild.
