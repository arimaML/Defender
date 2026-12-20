# Generic IOCs — FACEIT / BerserkGuard / ShelbyStream / Starland / "Ratnik" style campaigns

> **Generic IOCs, not from a specific host.** These indicators are historical examples for defensive triage. They contain no host, account, or victim information. Campaigns change file names, domains, hashes, WMI names, and service identifiers; use these as leads, never as the sole verdict.

## Contents

- [Domains](#domains)
- [File and directory indicators](#file-and-directory-indicators)
- [Persistence indicators](#persistence-indicators)
- [SHA-256 hashes](#sha-256-hashes)
- [Legitimate reference items](#legitimate-reference-items)
- [How to use these indicators](#how-to-use-these-indicators)

## Domains

Observed command-and-control or lure domains. Treat a match in the hosts file, DNS cache, proxy logs, or browser history as a lead; confirm it was not intentionally blocked by the user.

```text
zxczxxczczxczx.cfd
shelby-stream.com
randompanelinfo.online
update-faceit.help
faceitdota2verify.com
faceit-hubs.com
faceit-anti-cheat.com
facepunchclantable.com
mopsteam.cc
moooooooooooops.cv
```

## File and directory indicators

Names and paths observed in this campaign family. Legitimate software may reuse common words; correlate name, path, signature, and behavior.

| Indicator | Context and caution |
|---|---|
| `%ProgramFiles%\WindowsOptions` | Staging directory observed with a fake FACEIT-style installer. Not a normal Windows folder. |
| `%ProgramData%\WindowsOptions` | Alternate staging or executable location; check both program-data and Program Files. |
| `%ProgramData%\Microsoft DevDiv` | Abused by the campaign as a staging path. The `Microsoft DevDiv` folder is also used by legitimate Visual Studio Installer components (for example, an `Installation` folder); do not delete the whole directory blindly. |
| `%LOCALAPPDATA%\Microsoft\WindowsRuntime\RuntimeBrokerHost.exe` | Malicious process seen in this campaign. The legitimate OS file is `C:\Windows\System32\RuntimeBroker.exe`; look for `RuntimeBrokerHost.exe` in user-writable paths. |
| `%LOCALAPPDATA%\Microsoft\WindowsRuntime\RuntimeBroker.exe` | Malicious copy of a Microsoft-named process in a user-writable directory. |
| `%LOCALAPPDATA%\Service` and `%APPDATA%\Service` | Directories observed during the campaign. Verify content and provenance; "Service" alone is generic. |
| `%LOCALAPPDATA%\Microsoft\Edge\User DataCDP` | Non-default Edge profile used for remote debugging; not part of normal Windows or Edge installation. |
| `BerserkGuard.exe` | Process name associated with the fake FACEIT installer campaign. |
| `BerserkGuard.sys` and `BerserkGuardDll.dll` | Driver/DLL names seen in reports for this campaign. |
| `GameDriverX64.sys` | Known vulnerable signed driver (Hotta Studio, CVE-2025-61155) seen in reports for this campaign. Check loaded state, service path, and vendor-product presence. |
| `scvhost.exe` | Lookalike name for `svchost.exe`. Verify location and signature. |
| `FACEITInstaller_64.exe` | Installer name used as a lure. A legitimate installer from the official FACEIT site also uses this name; verify source, hash, signature, and install context before labeling it malicious. |
| `unrar.exe` | Bundled archive utility observed in the sample set. A matching hash alone does not prove compromise because legitimate unrar builds exist. |

## Persistence indicators

| Indicator | Notes |
|---|---|
| HKCU COM hijack: `HKCU\Software\Classes\CLSID\{42CBFAA7-A4A7-47BB-B422-BD10E9D02700}\InprocServer32` pointing to a user-writable path | The CLSID itself is a legitimate Windows Diagnostics Hub Standard Collector CLSID; the suspicious part is an HKCU override that redirects it to an unexpected binary. |
| WMI filter `Win32EvtFilter845b4a` and CommandLineEventConsumer `Win32EvtConsumerae5a77` | Names vary between infections. Any non-OS event filter/consumer pair that launches a process at logon is suspicious. |
| `MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1` in user or machine environment | Permits remote debugging of Firefox with system access. Normally absent for home users. |
| Debug arguments in shortcuts: `--remote-debugging-port=9222/9223/9231`, `--remote-allow-hosts=127.0.0.1`, `--remote-allow-origins=*`, `-cef-enable-debugging` | Observed for Firefox, Edge, and Steam shortcuts. Check target, arguments, and listening debug ports. |
| Service with a name made of private-use Unicode characters; disabled/stopped; image path missing | This campaign used a Unicode-obfuscated service. The exact name is not stable. Check service names and paths with scripts rather than by appearance in the Services GUI. |
| Defender exclusions for broad executable/script extensions or whole folders | A scan may report zero threats while skipping the malicious file types or directories. Inspect exclusions before trusting a scan. |

## SHA-256 hashes

Use hashes for reputation lookup; never upload samples without consent. See the labels: not every hash is for an executable, and a utility hash is not proof of malice by itself.

| File / label | SHA-256 | Context |
|---|---|---|
| `RuntimeBroker.exe` (malicious sample) | `14B2145C1E59D74577CD23F6874659889443620F877EA7A80DBFBD1C183C2797` | Malware sample from the campaign. Do not execute. |
| `FXP1_payload` (malicious payload) | `8731DE076EAD481147A2E90822416BD2C4557784B75EEF3349B93988D2422BBD` | Malicious payload; do not execute. |
| `unrar.exe` (bundled utility) | `E785A0C0DCF79385F0483C1EB2242E3937D0447F6B21DD158906E92757B46542` | Bundled archive utility; match alone is not proof of compromise. |

Additional incident-specific log/config hashes are intentionally omitted from this public reference. Do not treat the absence of a hash as absence of compromise.

## Legitimate reference items

These are not malicious by themselves. They help avoid false positives when names or hashes appear in a scan.

| Item | Reference information |
|---|---|
| `C:\Windows\System32\RuntimeBroker.exe` | Legitimate Windows OS process. A copy in a user-writable directory with the same or similar name needs review. |
| `C:\Windows\System32\SecurityHealthService.exe` | Legitimate Windows Security/Defender health service. Do not delete it because of its name. |
| `FACEIT_IOMMU.sys` | Legitimate FACEIT Anti-Cheat driver when installed by the official FACEIT AC installer; WHQL-signed by Microsoft Windows Hardware Compatibility Publisher. SHA-256 of the reference build: `C33CB496584065B45CF15FAC50E4F4E32484DEC28A85AC64ABC01FB90780CA71`. Its presence in `C:\Windows\System32\drivers` may be legitimate even without a running service. If FACEIT AC is not installed, treat it as an inactive leftover and remove only with consent. |
| Windows service DisplayNames in Cyrillic or another local language | Normal localization, not obfuscation. Filter service *Name* and PathName for non-ASCII characters, not localized display names. |
| `SCM Event Log Filter` / `SCM Event Log Consumer` | Expected WMI subscription on Windows. Any other WMI filter/consumer pair requires explanation. |
| `Microsoft DevDiv` folder | Can be part of Visual Studio tooling. Do not delete the entire folder; inspect unknown files and subfolders by provenance. |

## How to use these indicators

1. Correlate at least two independent signals: path plus persistence, path plus signature, or hash plus host event. A name or host entry alone is not proof.
2. Keep evidence and hashes before deleting anything. Prefer hash-only lookups to third-party services; do not upload samples without explicit permission.
3. Treat the list as historical and incomplete. New domains, hashes, WMI names, and service names are expected.
4. Never execute `.bin`, `.exe`, `.sys`, or scripts from these directories for "testing."
5. See [BYOVD and drivers](byovd-and-drivers.md) and [browser debug hijack](browser-debug-hijack.md) for the mechanisms behind some of these indicators.
