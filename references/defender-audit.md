# Defender Audit

How to inspect Microsoft Defender's configuration and history without weakening it. All read commands below are safe; any command that changes a setting is marked **cleanup only** and requires explicit consent.

## Contents

- [1. Baseline status](#1-baseline-status)
- [2. Exclusions and blind spots](#2-exclusions-and-blind-spots)
- [3. PUA Protection](#3-pua-protection)
- [4. Network Protection](#4-network-protection)
- [5. SmartScreen](#5-smartscreen)
- [6. Tamper Protection](#6-tamper-protection)
- [7. Threat-detection history](#7-threat-detection-history)
- [8. Scanning and verification](#8-scanning-and-verification)
- [9. Common false conclusions](#9-common-false-conclusions)

## 1. Baseline status

```powershell
Get-MpComputerStatus | Select-Object `
  AMRunningMode, AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, `
  IoavProtectionEnabled, OnAccessProtectionEnabled, AntivirusSignatureVersion, `
  AntivirusSignatureLastUpdated, FullScanEndTime, QuickScanEndTime, `
  IsTamperProtected, TamperProtectionSource, SmartAppControlState
```

Record the values before touching anything. Also note whether a third-party antivirus manages the machine; Defender can run in passive mode or be disabled by policy. Do not uninstall security products to make a scan run.

## 2. Exclusions and blind spots

```powershell
Get-MpPreference | Select-Object `
  ExclusionPath, ExclusionExtension, ExclusionProcess, ExclusionIpAddress, `
  HideExclusionsFromLocalUsers, DisableAutoExclusions
```

- `ExclusionPath`: directories or drives that Defender skips. A broad entry such as a whole drive, `%USERPROFILE%`, `%TEMP%`, or a shared folder can make a "clean" scan meaningless.
- `ExclusionExtension`: extension-only exclusions. Attackers sometimes add common executable/script extensions so every file with those extensions is skipped. A list containing broad executable/script types is a high-signal blind spot. Review each entry and ask who added it.
- `ExclusionProcess`: process names whose activity is skipped. Review for unexpected executables.
- `ExclusionIpAddress`: IP addresses excluded from inspection. Unexpected entries need explanation.
- `HideExclusionsFromLocalUsers`: a policy that can hide the exclusion list from a non-elevated user. If enabled, re-check as an administrator.
- Standard `Get-MpPreference` may not show Microsoft Defender for Endpoint/ASR exclusions managed by policy. Check the console and event/verification data as well.
- **Cleanup only:** after explicit consent, back up the exclusion values and remove only entries that were confirmed to be attacker-added. Removing legitimate developer/tool exclusions can break the user's software. Do not delete the whole list.

## 3. PUA Protection

```powershell
(Get-MpPreference).PUAProtection
```

- `0` = disabled, `1` = enabled/blocking, `2` = audit. A disabled value is worth reporting, especially if it changed around the incident.
- Do not treat a legitimate third-party security product as malware just because it changes Defender behavior. Document the state and restore it with consent.

## 4. Network Protection

```powershell
(Get-MpPreference).EnableNetworkProtection
```

- `0` = disabled, `1` = enabled/blocking, `2` = audit. This blocks known malicious network destinations for supported applications; it is not the same as a third-party firewall.
- Be careful: a value of 2 (audit) may be a managed environment baseline, not evidence of compromise. Report the source.

## 5. SmartScreen

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Name EnableSmartScreen -ErrorAction SilentlyContinue
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -Name EnableSmartScreen -ErrorAction SilentlyContinue
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' -Name SmartScreenEnabled -ErrorAction SilentlyContinue
```

- SmartScreen warns about known malicious downloads, apps, and websites. Check system and browser policies; a policy value is not the only source of truth. The Windows Security UI may show the effective state.
- Do not disable SmartScreen or clear browser profiles to "test" a suspicious file. Test isolated in a VM only with permission.

## 6. Tamper Protection

```powershell
Get-MpComputerStatus | Select-Object IsTamperProtected, TamperProtectionSource, ConfigurationProtection
```

- If Tamper Protection is off while Defender is supposed to be active, treat it as a significant finding. Attackers often disable protection before running cleanup tools.
- Do not disable Tamper Protection to change settings. If a legitimate administrator turned it off, document who and why. Re-enable only with consent.
- Some settings can be changed by malware-protection commands without requiring Tamper Protection to be off; check the current state and change history before assuming anything.

## 7. Threat-detection history

```powershell
Get-MpThreatDetection |
  Sort-Object InitialDetectionTime -Descending |
  Select-Object -First 25 InitialDetectionTime, ThreatID, ThreatStatusID, ActionSuccess, Resources

Get-MpThreat |
  Select-Object ThreatName, SeverityID, Resources, IsActive
```

- Detection history helps identify previous samples, paths, and cleanup actions. A past detection does not prove the endpoint is clean now, and the absence of detections does not prove safety when exclusions are broad.
- Map ThreatID/ThreatName where possible. Preserve the textual history before the user clears it.
- Do not open or run detected files. If a detection resource still exists, treat it as evidence and use the audit procedure against its path.

## 8. Scanning and verification

After the read-only audit and confirmed cleanup:

```powershell
Update-MpSignature
Start-MpScan -ScanType FullScan
```

A Microsoft Defender Offline scan is performed from the Windows Security UI and normally requires a reboot. Schedule it only after warning the user and saving work. A clean result is a useful data point, not a guarantee of cleanliness.

For a result that is "clean" only because of exclusions, first remove the unauthorized blind spots (with consent), update signatures, and rescan.

## 9. Common false conclusions

| Claim | Why it is unsafe |
|---|---|
| "Defender found 0 threats, so it's clean." | It may not have scanned excluded paths or extensions, and dormant persistence may never execute during the scan. |
| "The scan is old but Windows probably updated signatures." | Record the signature version/date and scan end time; do not assume. |
| "I deleted the quarantined file, so the service is gone." | Quarantine removes a file, not necessarily the service, WMI subscription, COM key, or scheduled task that references it. |
| "Tamper Protection is off by default." | It is a security control; determine who changed it and when. |
| "A third-party AV replaces checking Defender settings." | Third-party tools may leave Defender exclusions, policies, or blind spots; inventory all security products. |

Report Defender state with exact values, signature dates, scan finish times, and any exclusions that could mask findings.
