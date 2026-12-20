# Defender

**AI Agent Skill for Windows incident response and anti-RAT cleanup.**

> **⚠️ Not a 100% guarantee / Не даёт 100% гарантии.** Defender is a defensive assistant, not a guarantee that a PC is clean. It can miss unknown, in-memory, kernel-level, or firmware-level compromise. An antivirus scan, AI audit, or in-place cleanup cannot replace a clean Windows installation from official media. Use at your own risk.

Defender ("Защитник") is a defensive, read-only-first Agent Skill for investigating a Windows 10/11 PC after a stealer, RAT, fake game/anti-cheat verification, suspicious installer, or account theft. It guides an AI agent through evidence collection, persistence checks, safe cleanup with explicit consent, reboot verification, account recovery, and reporting.

> **Not affiliated with Microsoft.** "Defender" is the name of this skill, not Microsoft Defender Antivirus. The skill audits Microsoft Defender settings but does not modify security products on its own.

## Who it is for

- Windows users who suspect a stealer/RAT after a suspicious download, installer, or "verification" step.
- People asking whether a PC is clean after antivirus scans or a partial cleanup.
- IT/security helpers and incident responders who want a structured checklist.
- AI agents and models (DeepSeek, GPT, Claude, local models, etc.) that need a consistent, safety-first Windows response procedure.

The skill is defensive. Use it only on your own machine or a machine you are explicitly authorized to inspect. For a company-managed PC, contact IT/EDR instead of changing controls.

## What it checks

- Microsoft Defender settings, exclusions, PUA Protection, Network Protection, SmartScreen, Tamper Protection, and threat-detection history.
- Services and drivers, including non-ASCII service names/paths, missing binaries, loaded-driver signatures, and service-install events (7045).
- WMI event subscriptions.
- COM hijacking in HKCU and HKLM.
- Scheduled tasks, Run/RunOnce keys, Startup folders, Winlogon, AppInit, IFEO, and AppCertDlls.
- Print Monitors, LSA packages, Netsh helpers, and BITS jobs.
- Firefox policy/profile files and user.js/prefs.js patcher settings; the `MOZ_REMOTE_ALLOW_SYSTEM_ACCESS` environment variable.
- Browser/Steam shortcut debug arguments (`remote-debugging`, `remote-allow`, `cef-enable-debugging`, `User DataCDP`) and listening debug ports.
- Driver signature and known-vulnerable-driver (BYOVD) checks.
- Account hygiene: Steam API key and Trade URL, session revocation, 2FA, and password changes from a clean device.

## Install

Defender is a standard Agent Skills directory: `SKILL.md` at the root with `name` and `description` frontmatter.

### DeepSeek Harness

The Harness discovers personal skills under `$DSH_HOME/skills/` (and project skills under the configured project skill roots). Clone or copy this repository as a folder:

```powershell
# Clone (use the repository URL shown on the GitHub page):
git clone <repository-url> "$env:DSH_HOME\skills\defender"

# Or copy an already downloaded folder:
Copy-Item -Recurse -Force . "$env:DSH_HOME\skills\defender"
```

If `DSH_HOME` is not set, use the skills directory shown by your Harness configuration. The resulting layout should be:

```text
defender/
  SKILL.md
  references/
    ...
  scripts/
    audit_readonly.ps1
    cleanup_safe.ps1
```

Restart or reload the runtime if needed. The skill can then be selected by name or matched from its description.

### Other agent runtimes

Place the folder in the runtime's skills directory (for example, a project's `.agents/skills/` or `.dsh/skills/` root, if supported). Any Agent Skills-compatible runtime can read `SKILL.md` and the referenced files. The PowerShell scripts are optional helpers and require Windows PowerShell 5.1+ on Windows 10/11.

## Example prompts

- "Defender, I fell for a fake FACEIT verification and installed something. Is my PC clean?"
- "Защитник, проверь ПК после вируса: я уже прогнал Defender и удалил подозрительную папку."
- "RAT cleanup: audit WMI, COM, services, browser debugging settings, and Defender exclusions, then report Found/Clean/Suspicious."
- "Похоже, я поймал ратника. Что проверить, что удалить и как вернуть аккаунты?"
- "Perform a read-only Windows incident triage and give me a verdict with next steps."
- "Проверь ПК после вируса, но ничего не удаляй без моего подтверждения."

## Scripts

Both scripts are built-in PowerShell helpers. The AI agent can also use the commands in `references/` directly. **Read a script before running it**, and never use it against a machine you do not control.

### `scripts/audit_readonly.ps1`

Read-only triage. It does not modify the registry, services, files, or security settings. It prints a checklist/table to the console and can also write a text report.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/audit_readonly.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/audit_readonly.ps1 -OutputPath "$env:TEMP\audit-report.txt"
```

Run elevated through normal UAC for complete WMI, Defender, and driver-signature coverage. Sections that cannot be read are reported as unverified, not as clean.

### `scripts/cleanup_safe.ps1`

Plan-driven cleanup. It does **nothing** until it is given a JSON plan, validates every target, and receives either `-Confirm` or an interactive `YES`. It requires an elevated PowerShell for execution (`-DryRun` can validate without elevation). It exports registry keys, services, Scheduled Task XML, WMI objects, and file hashes to a backup directory before removal, logs every action, refuses protected/system and Microsoft-signed targets, and prints `manual review required` when evidence is insufficient.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/cleanup_safe.ps1 `
  -PlanPath "$env:TEMP\cleanup-plan.json" `
  -BackupDir "$env:TEMP\DefenderBackup" `
  -Confirm
```

Use `-DryRun` to validate a plan without making changes. Read the comment-based help at the top of the script for the JSON plan format. The plan must list only artifacts already confirmed after review; the script is a safety wrapper around a user-approved cleanup, not an automatic detection tool.

#### Cleanup plan format

The cleanup script is plan-driven: it never guesses targets. All sections are optional. Use absolute paths in the plan; test with `-DryRun` first.

```json
{
  "services": [
    { "name": "ExactServiceName" }
  ],
  "scheduledTasks": [
    { "taskPath": "\\", "taskName": "Exact task name" }
  ],
  "wmi": {
    "filters": ["Exact __EventFilter Name"],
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
```

File targets require a matching SHA-256. Binaries are not copied into the backup; the script records metadata and hashes to avoid re-distributing live malware. Services, tasks, WMI objects, COM keys, and Run values require the exact name/path shown by the audit. See the comment-based help at the top of `cleanup_safe.ps1` for the constraints and exit codes.

The scripts do not download tools, upload samples, or need internet access. Generated reports may contain local paths and hostnames; review them before sharing, and never commit them to this repository (they are ignored by `.gitignore`).

## Safety and limitations

- **Read-only first.** The agent audits before changing anything.
- **Explicit consent.** Cleanup, deletion, security-setting changes, and driver removals require confirmation of the exact targets.
- **Backups first.** Registry keys, service parameters, task XML, WMI objects, and other evidence are exported before removal.
- **No blind driver deletion.** Valid WHQL/vendor signatures are not proof of safety, and a signed driver can be vulnerable; do not delete drivers based on a name alone.
- **Not a 100% guarantee.** No tool, antivirus scanner, or AI can prove a PC is clean. A clean Windows installation from official media is the only reliable guarantee after a RAT/stealer; in-place cleanup can raise confidence but leaves residual risk.
- **Not a replacement for antivirus or professional incident response.** It complements them. For business/managed machines, involve IT/EDR and follow policy.
- **No credential collection.** Never share passwords, 2FA codes, session cookies, API keys, or seed phrases with the agent or with third parties.
- **Use at your own risk.** The skill and scripts are provided "as is", without warranty of any kind, express or implied. You are responsible for reviewing commands, checking backups, and verifying the precise targets before allowing any cleanup.

## Repository layout

```text
Defender/
├── .gitignore
├── LICENSE
├── README.md
├── SKILL.md
├── references/
│   ├── account-recovery.md
│   ├── browser-debug-hijack.md
│   ├── byovd-and-drivers.md
│   ├── defender-audit.md
│   ├── iocs.md
│   └── persistence-checklist.md
└── scripts/
    ├── audit_readonly.ps1
    └── cleanup_safe.ps1
```

## License

[MIT](LICENSE)

## Disclaimer

Defender is a defensive documentation and automation skill. It may be incomplete or produce false positives/negatives. The authors are not responsible for data loss, system damage, account loss, or other harm from use or misuse. Backup important data, preserve evidence, and obtain expert help for high-risk incidents.
