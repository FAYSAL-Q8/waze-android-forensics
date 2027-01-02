# Ethics, Dual-Use Risks & Authorized Use Policy

This repository accompanies peer-reviewed digital forensics research on persistent local artifacts in **Waze v5.22+ for Android**. Because tools that parse deleted or unmerged location data carry legitimate dual-use concerns, this document defines the tool's authorized scope, misuse mitigations, vendor-disclosure posture, defensive user guidance, and dataset sanitization standards.

---

## 1. Intended Purpose & Lawful Authorization

`waze_forensic_parser.py` is designed **solely** for:

- **Authorized digital forensic investigations** conducted under valid legal authority (such as a warrant, subpoena, court order, or institutional incident-response mandate) or documented informed consent from the device owner.
- **Defensive academic research, education, and privacy auditing** on laboratory testbeds or owner-consented devices.

### Strict Technical Boundaries

- **Offline & read-only:** Operates exclusively on pre-acquired working copies of the app sandbox (`/data/user/0/com.waze` or `/data/data/com.waze`). Base SQLite files are opened using `?immutable=1`; write-ahead logs (`-wal`) are replayed only inside isolated temporary copies so source evidence is never altered.
- **No security bypass:** Does **not** bypass Android lock screens, File-Based Encryption (FBE), SELinux policies, app sandbox permissions, Verified Boot, or root protections. It provides no acquisition exploit, rooting script, or credential-harvesting capability.

Users are responsible for complying with all applicable laws, privacy statutes, evidentiary chain-of-custody requirements, and institutional review policies in their jurisdiction before examining any device data.

---

## 2. Dual-Use Risks & Misuse Mitigation

We explicitly acknowledge the **dual-use risk** of publishing a parser capable of recovering cleared search, destination, and movement remnants: if misused by an adversary who already possesses unlocked physical access or root privileges on someone else's device, the tool could facilitate unauthorized surveillance, stalking, or intimate-partner abuse.

### Built-In Platform Barriers Observed During Testing

Read-only verification against a retail Android 15 device (`uid=2000`, non-root ADB) running Waze `v5.22.90.123` confirmed that standard Android isolation continues to block unauthorized extraction:

- Direct sandbox access (`/data/user/0/com.waze`) returns `Permission denied` (`EACCES`).
- `run-as com.waze` is rejected because `DEBUGGABLE` is disabled in the release build.
- `ALLOW_BACKUP` is absent, preventing standard `adb backup` extraction.
- Across `5,067` inspected `logcat` lines, `0` location coordinates or trip records were exposed to unprivileged readers.

### Defensive User Privacy Guidance

Users seeking to prevent local trip retention on their **own** devices should understand the difference between UI-level privacy toggles and full local erasure:

| Action | Local Privacy Effect |
| :--- | :--- |
| **Invisible Mode** | Hides the driver's avatar from *other users on the live map* only. It does **not** disable local disk logging, WAL writes, or `spdlog` retention. |
| **Clear Cache** | Removes temporary cache files only. All five forensic storage layers (`user.db`, `shared_prefs`, `waze_config.db-wal`, `spdlog*.logdata`, and auxiliary DBs) remain intact. |
| **Delete Recent Searches / Favorites** | Removes active SQL rows and shifts B-tree pointers, but SQLite `secure_delete=OFF` and unmerged `-wal` frames can leave residual bytes recoverable until overwritten. |
| **Force Stop + Revoke Background Location + Clear Storage (or Uninstall)** | **Force Stop** halts sandbox writes during subsequent travel; revoking **"Allow all the time"** blocks background GPS polling; **Clear Storage** (or **Uninstall**) removes `/data/user/0/com.waze/`. Note that Android OS `dumpsys usagestats` still retains aggregate app-launch and usage timestamps. |

---

## 3. Responsible Disclosure & Vendor Scope

The artifacts analyzed by this project do not represent a remote vulnerability, authentication bypass, or privilege-escalation exploit. They arise from standard, documented behaviors of:

- **SQLite journaling and page management** (`secure_delete=OFF`, deferred WAL checkpointing, `sqlite_sequence` autoincrement metadata),
- **Crash-recovery state persistence** (`shared_prefs/com.waze.config.offline.xml`), and
- **Diagnostic ring-buffer logging** (`spdlog*.logdata`).

To reduce unintended local data persistence without impairing normal navigation recovery, we recommend that navigation app developers consider:

1. Enabling `PRAGMA secure_delete = ON` for user-history databases (`user.db`).
2. Executing a `TRUNCATE` WAL checkpoint when a user explicitly deletes Recent Searches or Favorites.
3. Clarifying in-app privacy wording so users clearly distinguish social visibility controls (*Invisible Mode*) from local on-device history deletion.

---

## 4. Experimental Ethics, Authorization & Dataset Sanitization

- **Emulator testbed:** All controlled navigation, privacy-toggle, and deletion scenarios were executed on an Android emulator using scripted synthetic routes in Kuwait City and disposable laboratory test accounts. No third-party user data or human-subjects data was collected.
- **Physical device verification:** Read-only, non-root validation on a retail **Infinix Smart 10 (`X6725D`, Android 15 / SDK 35)** was performed on an **author-owned** device. Published screenshots and summaries exclude raw GPS coordinates, device serial numbers, IMEIs, email addresses, and account identifiers.
- **Published repository artifacts:** All KML tracks (`maps/`), visual figures (`assets/`), and error/spacing summaries (`samples/`) are sanitized synthetic laboratory outputs. No raw user databases, private sandbox tarballs, or personal identifiers are distributed in this repository.

---

## 5. Contact & Responsible Reporting

If you identify any unintended personal data inside this repository, or if you have questions regarding responsible use or security disclosures, please open a repository issue (without posting sensitive or personal data).
