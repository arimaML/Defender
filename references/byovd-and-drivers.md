# BYOVD and Drivers

A signed driver is not automatically safe. Attackers use vulnerable, legitimately signed drivers for **Bring Your Own Vulnerable Driver (BYOVD)** attacks: they drop a known-vulnerable kernel driver, start its service, and use its bugs to disable security tools or read/write kernel memory. Conversely, an unsigned file is not automatically malicious. Verify the signer, WHQL status, path, hash, version, install context, and known-vulnerability data.

## Contents

- [1. Definitions](#1-definitions)
- [2. Legitimate and vulnerable examples](#2-legitimate-and-vulnerable-examples)
- [3. Inspection commands](#3-inspection-commands)
- [4. Signature and WHQL rules](#4-signature-and-whql-rules)
- [5. Decision guide](#5-decision-guide)
- [6. Safe handling](#6-safe-handling)

## 1. Definitions

| Term | Meaning |
|---|---|
| WHQL | Windows Hardware Quality Labs submission. A valid WHQL signature usually comes from `Microsoft Windows Hardware Compatibility Publisher` through a Microsoft CA. It proves Microsoft-signed provenance, not that the driver has no vulnerabilities. |
| Vendor-signed | Signed by the hardware/software vendor. Verify the signer chain, timestamp, and whether the publisher matches the expected product. |
| BYOVD | Abuse of a **legitimately signed but vulnerable** driver. The attacker writes the driver file and creates/loads a service, then exploits the driver's IOCTLs or memory mapping. |
| Vulnerable driver | A driver with a known security flaw. It may be legitimate software, but its known CVEs and public abuse make it a BYOVD candidate. |

## 2. Legitimate and vulnerable examples

- **`FACEIT_IOMMU.sys`** — a legitimate FACEIT Anti-Cheat driver example. It can be validly signed through Microsoft's WHQL program (signer subject typically includes `Microsoft Windows Hardware Compatibility Publisher`), and its presence can be legitimate when FACEIT AC is installed. Verify the signer, path, and official installer provenance; do not treat a valid anti-cheat driver as malware solely because its name or timestamp looks unusual.
- **`GameDriverX64.sys`** — a known vulnerable signed driver from Hotta Studio, associated with **CVE-2025-61155**. It can be abused for BYOVD. Presence on a machine that does not have the corresponding game/product, loading from an unexpected path, or an unexplained driver service raises the priority. Presence with the vendor's installed product is not automatically malicious, but the vulnerable driver still needs an update or removal per the vendor.
- These examples are not a whitelist or blocklist. Campaigns rename files, pack drivers, and use new CVEs. Always verify the actual hash, signer, path, and vendor context.

## 3. Inspection commands

```powershell
Get-CimInstance Win32_SystemDriver |
  Select-Object Name, DisplayName, State, StartMode, PathName

Get-CimInstance Win32_Service |
  Where-Object { $_.PathName -match '(?i)\.sys\b' } |
  Select-Object Name, State, StartMode, PathName

driverquery /v /fo csv

pnputil /enum-drivers
```

For each candidate file:

```powershell
$file = '<absolute path to driver file>'
Get-Item -LiteralPath $file | Select-Object FullName, Length, CreationTime, LastWriteTime, VersionInfo
Get-FileHash -LiteralPath $file -Algorithm SHA256
Get-AuthenticodeSignature -LiteralPath $file |
  Format-List Status, StatusMessage, SignerCertificate, TimeStamperCertificate

# If the Windows SDK is installed, WHQL verification:
signtool verify /kp /v $file
```

Read-only checks for BCD flags and loaded modules:

```powershell
bcdedit /enum '{current}'
Get-CimInstance Win32_SystemDriver | Where-Object State -eq 'Running'
```

- `testsigning`, `nointegritychecks`, and `disableelamdrivers` in `bcdedit` are high-signal configuration changes. Do not change them without understanding why.
- Check service event 7045 for a driver installation at the relevant time. Correlate with file timestamps and the user's software-install timeline.
- Compare a suspicious active file with any `.bak` copy by SHA-256; identical content and a legitimate installer event can explain a timestamp change.
- A missing file referenced by a driver service may be an old leftover. Preserve the service record and investigate before removing.

## 4. Signature and WHQL rules

- Use `Get-AuthenticodeSignature` for the basic chain/status and hash. **`signtool verify /kp /v`** verifies kernel-mode policy if the SDK is available; `/pa /v` verifies the default Authenticode policy. `Status=Valid` is necessary but not sufficient.
- Check the signer subject, issuer chain, and timestamp. A signer named like a security vendor is not enough; verify the actual file path, product, and official installer.
- A WHQL signature proves vendor submission to Microsoft; it does not mean the driver is vulnerability-free. Known-vulnerable drivers can be signed. Cross-check CVEs and known vulnerable driver lists.
- Unsigned or test-signed drivers are suspicious on a home/business PC unless the user is a developer and the test-signing configuration is intentional. Verify BCD and user intent.
- Do not judge a driver by its filename alone: a malicious file can reuse a legitimate name, and a legitimate file can have an unexpected filename. Correlate path, hash, signature, service, and install context.
- A driver dropped in a user-writable directory is suspicious. A driver with a valid signature but an unknown service name, missing vendor software, or cross-correlated BYOVD indicators needs review.

## 5. Decision guide

| Observation | Action |
|---|---|
| Valid WHQL/vendor-signed driver in the vendor's installed directory, expected product present, matching service, no CVE match | Likely legitimate; record evidence and keep unless the user wants it removed. |
| Known-vulnerable driver (for example, GameDriverX64.sys/CVE-2025-61155), even with a valid signature | Treat as vulnerable; check whether the product is installed, update the vendor software, and review for BYOVD abuse. Do not call it "clean" just because it is signed. |
| Validly signed driver in a user-writable directory, with no matching vendor product or suspicious service install | Suspicious; isolate network if active, preserve evidence, and review; a kernel-mode driver requires a high-trust remediation path. |
| Unsigned or hash-mismatched driver, or security features disabled/test signing on | Suspicious; involve the user and consider a rebuild. |
| Driver loaded and linked to a malicious service/WMI/COM chain | Treat as kernel compromise; a clean Windows reinstall is the safest path. |
| Disabled/unloaded driver service with missing file | Preserve registry/service evidence, classify as leftover, remove only with confirmation and backup. |

## 6. Safe handling

- Never execute or load a suspicious driver on the user's live system. Do not install a debugger or kernel tool to "test" it.
- Do not delete drivers or driver services blindly. Export the service registry key, parameters, file hash, and event history first.
- Do not remove Microsoft-signed drivers; this is a hard safety rule in this skill.
- If a malicious kernel driver is confirmed or suspected, recommend a clean Windows reinstall from official media. An in-place cleanup cannot reliably prove removal of kernel-level compromise.
- Do not upload samples to public services without consent; use hashes for lookups and preserve the original evidence.
- After any approved removal, reboot and re-check the service, driver list, 7045 events, and loaded modules. If the driver returns, do not repeat the same deletion; escalate to rebuild.
