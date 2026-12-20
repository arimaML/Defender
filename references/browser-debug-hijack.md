# Browser Debug Hijack

Malware can enable remote debugging in Firefox, Edge/Chrome, or Steam's CEF interface. The attacker then connects locally, opens DevTools, reads cookies/session data, or drives the browser. Finding debug settings is a persistence and data-theft indicator; removing the setting does not undo stolen sessions.

## Contents

- [1. Firefox](#1-firefox)
- [2. Environment variable](#2-environment-variable)
- [3. Shortcuts and command lines](#3-shortcuts-and-command-lines)
- [4. Edge/Chrome debug profiles](#4-edgechrome-debug-profiles)
- [5. Steam CEF debugging](#5-steam-cef-debugging)
- [6. Listening debug ports](#6-listening-debug-ports)
- [7. Response and cleanup](#7-response-and-cleanup)
- [8. False positives](#8-false-positives)

## 1. Firefox

### Installation-level configuration

Enterprise deployment and malware can both load JavaScript on Firefox startup:

```powershell
$roots = @(
  "$env:ProgramFiles\Mozilla Firefox",
  "${env:ProgramFiles(x86)}\Mozilla Firefox",
  "$env:LOCALAPPDATA\Mozilla Firefox"
)
foreach ($root in $roots) {
  if (-not (Test-Path -LiteralPath $root)) { continue }
  foreach ($rel in 'mozilla.cfg','defaults\pref\autoconfig.js','distribution\policies.json') {
    $p = Join-Path $root $rel
    if (Test-Path -LiteralPath $p) {
      Write-Host "`n--- $p ---"
      Get-Content -LiteralPath $p -TotalCount 200 -ErrorAction SilentlyContinue
    }
  }
}
```

- `defaults/pref/autoconfig.js` can point Firefox at a `mozilla.cfg` file, which runs with elevated browser privileges. Review both files if either exists.
- `distribution/policies.json` can enforce preferences. Unexpected enterprise policy changes are suspicious if the user's organization did not set them.
- Run this read-only and preserve the files before changing them. A legitimate organization may use these files; confirm ownership.

### Profile patcher and preferences

```powershell
$profiles = Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles'
Get-ChildItem -LiteralPath $profiles -Directory -ErrorAction SilentlyContinue | ForEach-Object {
  foreach ($name in 'user.js','prefs.js') {
    $p = Join-Path $_.FullName $name
    if (Test-Path -LiteralPath $p) {
      Select-String -LiteralPath $p -Pattern `
        '>>>\s*patcher', 'devtools\.debugger\.remote-enabled', 'devtools\.chrome\.enabled', `
        'remote\.active-protocols', 'remote-debugging' -AllMatches -ErrorAction SilentlyContinue |
        Select-Object Path, LineNumber, Line
    }
  }
}
```

- A `user.js` file is loaded on every Firefox start. Look for a `>>> patcher` block, suspicious preference overrides, or debugging preferences.
- Preferences of interest include `devtools.debugger.remote-enabled`, `devtools.chrome.enabled`, and `remote.active-protocols` set to enable remote protocols. A profile may contain benign debugging preferences if the user is a developer; check who added them and when.
- Check `prefs.js` too, because a malicious script or shortcut may have set the values there without a `user.js`. Do not clear a user's browsing data; target the malicious block/preference after backup and user confirmation.

## 2. Environment variable

```powershell
[Environment]::GetEnvironmentVariable('MOZ_REMOTE_ALLOW_SYSTEM_ACCESS','User')
[Environment]::GetEnvironmentVariable('MOZ_REMOTE_ALLOW_SYSTEM_ACCESS','Machine')
[Environment]::GetEnvironmentVariable('MOZ_REMOTE_ALLOW_SYSTEM_ACCESS','Process')

Get-ItemProperty 'HKCU:\Environment' -Name MOZ_REMOTE_ALLOW_SYSTEM_ACCESS -ErrorAction SilentlyContinue
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name MOZ_REMOTE_ALLOW_SYSTEM_ACCESS -ErrorAction SilentlyContinue
```

- Any non-empty value permits Firefox remote debugging more access to system-level APIs. In a typical home/business browser it is unexpected.
- Record the value and scope. Removal is a cleanup action requiring consent; export the value first.

## 3. Shortcuts and command lines

```powershell
$sh = New-Object -ComObject WScript.Shell
$searchRoots = @(
  "$env:USERPROFILE\Desktop",
  "$env:PUBLIC\Desktop",
  "$env:APPDATA\Microsoft\Windows\Start Menu",
  "$env:ProgramData\Microsoft\Windows\Start Menu",
  "$env:APPDATA\Microsoft\Internet Explorer\Quick Launch"
)
foreach ($root in $searchRoots) {
  if (-not (Test-Path -LiteralPath $root)) { continue }
  Get-ChildItem -LiteralPath $root -Filter *.lnk -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
    try {
      $lnk = $sh.CreateShortcut($_.FullName)
      $text = "$($lnk.TargetPath) $($lnk.Arguments)"
      if ($text -match '(?i)remote-debugging|remote-allow|cef-enable-debugging|User DataCDP') {
        [pscustomobject]@{ Shortcut = $_.FullName; Target = $lnk.TargetPath; Arguments = $lnk.Arguments }
      }
    } catch { }
  }
}

Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
  Where-Object { $_.CommandLine -match '(?i)remote-debugging|remote-allow|cef-enable-debugging|User DataCDP' } |
  Select-Object Name, ProcessId, CommandLine
```

- Inspect Desktop, Start Menu, Quick Launch, and browser/Steam shortcuts. A shortcut with `--remote-debugging-port`, `--remote-allow-origins`, `--remote-allow-hosts`, `-cef-enable-debugging`, or a debug-profile directory is a high-signal finding.
- Running processes may show the same switches. Process command lines are live state, not persistence evidence; compare with the shortcut that launches them.
- Check browser policies separately: unexpected policy keys under `HKLM\SOFTWARE\Policies` or `HKCU\SOFTWARE\Policies` can set debugging or launch arguments.

## 4. Edge/Chrome debug profiles

```powershell
foreach ($p in @(
  "$env:LOCALAPPDATA\Microsoft\Edge\User DataCDP",
  "$env:LOCALAPPDATA\Google\Chrome\User DataCDP"
)) {
  if (Test-Path -LiteralPath $p) {
    Write-Host "Found: $p"
    Get-ChildItem -LiteralPath $p -Force -ErrorAction SilentlyContinue | Select-Object -First 30 Name, Length, LastWriteTime
  }
}
```

- `User DataCDP` or another non-default `--user-data-dir` can hold a browser profile created for remote debugging, often with stolen cookies. Treat such a profile as potentially compromised.
- Do not launch a browser with that profile. Preserve it as evidence if needed, then remove malicious shortcuts/policies after confirmation. Revoke affected site sessions on a clean device.
- Legitimate automation tools also use custom user-data directories; check provenance and signatures.

## 5. Steam CEF debugging

- Check Steam shortcuts and launchers for `-cef-enable-debugging` (sometimes combined with a remote debugging port). A malicious shortcut may start Steam with a hidden debug port.
- The general shortcut scan in section 3 catches this. Review any Steam launcher in the Start Menu, on the Desktop, or in a custom folder.
- Do not delete the main Steam installation. Remove only malicious extra arguments, shortcuts, or debug-launch scripts after backup and user confirmation.

## 6. Listening debug ports

```powershell
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
  Where-Object { $_.LocalPort -in 9222, 9223, 9231 } |
  Select-Object LocalAddress, LocalPort, OwningProcess, @{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}}
```

- These ports are common for Chromium devtools, Firefox remote debugging, and CEF. A local listener on one of them is not automatically malicious, but it must be explained.
- Check which process owns the port and whether the matching shortcut contains debug switches. A local-only listener is still reachable by local malware or a remote attacker if combined with other access.
- Record the port, process, command line, and debug profile path.

## 7. Response and cleanup

1. Treat all browser sessions/cookies as potentially stolen. From a clean device, revoke sessions and change passwords for sites used in that browser; use [account recovery](account-recovery.md).
2. Preserve relevant files (shortcut, `user.js`, `prefs.js`, `mozilla.cfg`, `autoconfig.js`, policies, process command lines) in an evidence folder.
3. After explicit consent, remove the malicious shortcut, patcher block, policy, or environment setting. Do not delete a user's bookmarks, history, or entire browser profile unless they agree.
4. Close all browser processes, apply the change, reboot, and re-check ports/processes. If malicious policy or config returns, look for a parent persistence point (task, service, WMI, COM, or installer).
5. Update the report with what was found, what was removed, and whether accounts were rotated.

## 8. False positives

- Developers and QA engineers may intentionally use remote debugging, `User DataCDP`, or browser policies. Verify the tool, source, and user intent.
- Some automated testing tools create custom browser profiles. Check whether the tool is installed and signed; do not classify it as malware purely by name.
- A listening debug port may exist only temporarily. Re-check after rebooting and confirm ownership before making a verdict.
