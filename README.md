# Waze Android Forensics

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies: None](https://img.shields.io/badge/Dependencies-Standard%20Library%20Only-1B4F72)](#quickstart)
[![Mode: Read-Only](https://img.shields.io/badge/Mode-Read--Only-2E7D32)](#ethics-dual-use-risks--lawful-authorization)
[![Target: Waze v5.22+](https://img.shields.io/badge/Waze-v5.22%2B%20(Android)-33CCFF?logo=waze&logoColor=white)](#five-layer-storage-architecture)
[![License: MIT](https://img.shields.io/badge/License-MIT-slate)](LICENSE)

Zero-dependency **Python 3.11+** read-only forensic parser (`waze_forensic_parser.py` v2.1) and interactive Google Earth KML 2.2 companion repository for reconstructing Waze navigation, background-location, deleted-record, and telemetry artifacts from an extracted Android sandbox (`/data/user/0/com.waze` or `/data/data/com.waze`).

> **Companion artifact repository for:**  
> **Faysal Alibrahim** and **Dr. Gandeva Bayu Satrya**, *"The Illusion of Waze Privacy: De-Anti-Forensic Recovery and Multi-Layer Reconstruction of Movement on Android,"* College of Computer and Systems Engineering, Abdullah Al Salem University, Kuwait, 2026.

> **Ethics & Authorized Use:** Strictly read-only, offline analysis tool for **authorized forensic investigations** (legal authority or documented owner consent) and defensive academic research only. It does **not** bypass Android lock screens, File-Based Encryption, or sandbox permissions. See [`ETHICS.md`](ETHICS.md) for dual-use risk safeguards, responsible disclosure posture, and defensive user privacy guidance.

---

## Why This Tool Exists

Closing Waze, turning on **Invisible Mode**, driving with no destination entered, clearing **Recent Searches**, deleting cloud-synced **Favorites**, or running Android's **Clear Cache** commonly leaves active `user.db` queries returning **0 rows**. Because Waze caches crash-recovery state, unmerged write-ahead logs (`-wal`), native C++ ring buffers (`spdlog`), and SQLite pages with `secure_delete` disabled, standard SQL-only tools miss trip evidence that still survives across five storage layers on disk.

This repository packages the read-only parser, validated Google Earth KML 2.2 maps, benchmark metrics, and examiner quick-reference tables supporting the study.

---

## Interactive Google Earth Maps & KML Files

<p align="center">
  <img src="assets/google_earth_kml_tracks.png" width="760" alt="Road-snapped OSRM replay tracks recovered from waze_config.db-wal in Google Earth Web"/>
</p>

All interactive satellite maps and downloadable KML 2.2 files are hosted here so the paper stays concise and readable:

| Map | Interactive Google Earth Web | Local KML File | What It Shows |
| :--- | :---: | :--- | :--- |
| **Road-Snapped OSRM Validation (Fig. 9)** | [Open in Google Earth Web](https://earth.google.com/earth/d/10S_VbPzvL2hJe9gu2dTuF-9qTvdUO6EX?usp=sharing) | [`maps/waze_smooth_all_scenarios.kml`](maps/waze_smooth_all_scenarios.kml) | High-contrast curved `waze_config.db-wal` tracks (`S3: 52 pts, 0.1 m median err.`; `S2: 81 pts, 3.2 m err.`; `S1B: 2 WAL + 3 dumpsys`) drawn atop color-coded OSRM road ground truth |
| **Road-Snapped Recovered Only** | — | [`maps/waze_smooth_recovered_only.kml`](maps/waze_smooth_recovered_only.kml) | Recovered curved WAL tracks and landmarks without ground-truth road overlays |
| **Original Multi-Scenario Corridor (S1B–S4)** | [Open in Google Earth Web](https://earth.google.com/earth/d/15YNJZ92aQpL5p0x54VG2zD4zJSYv1-qh?usp=sharing) | [`maps/waze_kuwait_all_scenarios.kml`](maps/waze_kuwait_all_scenarios.kml) | Kuwait City corridor (`S1B`, `S2`, `S3/S4`), speed-bump pins, carved destination, and `Last Vehicle GPS` |

> **Viewing a `.kml` file locally:** Open [Google Earth Web](https://earth.google.com/web/) → **New → Local KML file → Import** (or open directly in Google Earth Pro). Every KML uses plain single-geometry `<Placemark>` elements (zero `<MultiGeometry>`) and gap-splits legs over `500 m` for clean compatibility.

---

## Five-Layer Storage Architecture

<p align="center">
  <img src="assets/waze_artifact_hierarchy.png" width="680" alt="Post-mortem hierarchy of Waze artifacts across APK, private sandbox, and OS services"/>
</p>

1. **Layer 1 — `user.db` (Relational + Raw B-Tree Carving):** Active `PLACES`, `RECENTS`, and `FAVORITES`, `sqlite_sequence` wipe-anomaly indicators, cleanup-interval metadata, and byte-level carving of deleted `RECENTS`, `FAVORITES`, and sync-journal tombstones.
2. **Layer 2 — `shared_prefs/*.xml`:** Crash-recovery destination and last GPS state (`com.waze.config.offline.xml`), `INVISIBLE_MODE`, `CONFIG_VALUE_PLACES_TABLE_CLEANUP_INTERVAL_SEC`, parked-car sentinel/coordinates (`com.waze.parked.xml`), and app/device IDs (`com.waze.appuid.xml`, `Keys.xml`).
3. **Layer 3 — `waze_config.db` + `waze_config.db-wal`:** Immutable base-DB vs. isolated temporary-copy WAL replay, frame counts, `sessionLocationTime` epochs, and per-frame extraction of `sessionLocationPosition` (map-snapped), `sessionGPSPosition` (raw GNSS), and `sessionORIG_GPSPosition`.
4. **Layer 4 — Native C++ `spdlog*.logdata`:** Chronological ring-buffer parsing for `AutocompleteStateHolder` typed queries, `autocompleteDetails` preview JSON, Invisible Mode sync events, and protobuf `lon_times_1000000` / `lat_times_1000000` route fixes.
5. **Layer 5 — Auxiliary Databases:** Hazard encounters (`waze/insights.db`), corridor vector tiles (`waze/maps/tiles_nt.db`), telemetry batches (`databases/stats_db`), and WorkManager jobs (`no_backup/androidx.work.workdb`).

---

## Quickstart

<p align="center">
  <img src="assets/forensic_methodology.png" width="620" alt="Four-stage Android forensic methodology pipeline for Waze"/>
</p>

Always work on an **isolated working copy** of the extracted sandbox with unmerged `-wal` journals preserved beside their base `.db` files:

```bash
# 1. Pull private sandbox with unmerged WAL files (lab-rooted testbed)
adb root
adb shell "tar -cf - /data/user/0/com.waze" > waze.tar

# 2. Capture live OS state before/after reboot
adb shell dumpsys location > location.txt
adb shell dumpsys usagestats com.waze > usagestats.txt
adb shell dumpsys meminfo com.waze > meminfo.txt

# 3. Verify integrity on an isolated copy (immutable SQLite URI)
sqlite3 "file:user.db?immutable=1"

# 4. Run the zero-dependency multi-layer parser & export KML 2.2 tracks
python waze_forensic_parser.py --sandbox ./com.waze --out ./parser_output
```

### CLI Options

| Flag | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `--sandbox PATH` | Yes | — | Path to an extracted working copy of `/data/user/0/com.waze` (keep `-wal` files intact) |
| `--out PATH` | No | `./parser_output` | Output directory for the JSON report, GeoJSON, and KML 2.2 files |

### Generated Outputs

| Output File | Description |
| :--- | :--- |
| `waze_forensic_report.json` | Structured findings across all five layers, timestamps, and anomaly counters |
| `waze_recovered_route.geojson` | Standard GeoJSON `LineString` and landmark points for GIS tools (QGIS, geojson.io) |
| `waze_recovered_evidence.kml` | Plain `<Placemark>` KML 2.2 track map (gap-split `>500 m`) for Google Earth Web/Pro |

*Requirements: Python **3.11+** (standard library only — zero `pip install` needed).*

---

## Key Findings & Tool Coverage

| Scenario | User Action | Key Recovered Artifact(s) |
| :--- | :--- | :--- |
| **S1A** | Force Stop before travel | `0` created / `0` modified files across `2,139` sandbox files |
| **S1B / S1C** | Home-screen idle + full reboot | GPS re-registered (`+844 ms`, `161` fixes); `20` route fixes survived reboot in `waze_config.db-wal` |
| **S2** | `11.2 km` open-map drive (no destination) | `user.db` grew by `0 B`; `511.9 MB` RAM + `16` WAL frames persisted on disk |
| **S3** | Aborted search + `8.37 km` active route | `spdlog.logdata` logged query `29.1 s` pre-commit; `67` route fixes + `2` speed bumps (`insights.db`) |
| **S4** | Invisible Mode + wipe `RECENTS` + 12-day relaunch | `sqlite_sequence = 1`; Page 5 carved `34 B` cell (`0x4FDE`); `PLACES` survived `604,800 s` TTL |
| **S5** | Clear Cache, non-root `uid=2000`, Clear Storage | Clear Cache left all 5 layers intact; Clear Storage wiped `2,118` files while OS `usagestats` persisted |
| **S6** | Delete Google-synced `FAVORITES` | `sqlite_sequence = 2`; Page 4 carved `0x3FDD`/`0x3FB0` + `server_id` + flushed sync tombstones |

<p align="center">
  <img src="assets/recovery_comparison.png" width="600" alt="Recovery rate comparison across scenarios: legacy user.db-only queries vs. five-layer parser"/>
</p>

### Open-Source Tool Benchmark (Waze v5.22.90.123, Android 17 Extractions)

| Forensic Capability | DB Browser | ALEAPP v2026.5.1 | FQLite v5.41 | `waze_forensic_parser.py` v2.1 |
| :--- | :---: | :---: | :---: | :---: |
| Active `PLACES` & Account | Yes (manual) | Yes (Places) | Yes (34 live) | **Yes (`<0.4 s`)** |
| `sqlite_sequence` wipe check | Manual | No | No | **Yes** |
| Page 5 deleted `RECENTS` (`0x4FDE`) | No | No | No (0 del) | **Yes (`34 B`)** |
| Cloud `FAVORITES` p.4 & sync rows | No | No | Yes (del) | **Yes (p.4 + sync)** |
| Offline crash-recovery XML | No | No | No | **Yes (`1,753` keys)** |
| Raw `waze_config.db-wal` tracks | Hash risk | No (flat file) | Yes (`23,927 + 134`) | **Yes (`1,004` S6 fr)** |
| Aborted `spdlog` & route fixes | No | No (0 fixes) | No | **Yes (`67` fixes)** |
| Google Earth `.kml` export | No | No | No | **Yes (KML 2.2)** |

### Physical Device Validation (Retail Infinix Smart 10, Android 15)

<p align="center">
  <img src="assets/physical_device_validation.png" width="660" alt="Retail Infinix Smart 10 Android 15 validation showing background location permission and 120 MB User data intact after Clear Cache"/>
</p>

Read-only, non-root checks on a retail **Infinix Smart 10 (`X6725D`, Android 15 / SDK 35, XOS 15.1.2)** running the matched **Waze `v5.22.90.123`** build confirmed:
- `ALLOW_BACKUP` and `DEBUGGABLE` absent; sandbox returned `Permission denied`; `0` leaks across `5,067` `logcat` lines.
- After pressing Home (*Allow all the time*), Waze overrode Android's `@+10m0s0ms` throttle to `@0 HIGH_ACCURACY` in **`125 ms`** and stayed alive past `90 s` (`293.7 MB` PSS) before self-stopping at `3 min 20 s` stationary indoors; **Force Stop** left `0` processes/GPS.
- **Clear Cache** left **`120 MB` `User data`** intact (`Cache: 0 B`).
- **`44` `com.waze` `usagestats` entries** survived both **Clear Storage** and a full reboot.

---

<details>
<summary><b>Examiner Quick Reference — 18 Tested Waze Actions (Click to Expand)</b></summary>

| # | Activity | Artifact Location & Remnant | Method |
| :---: | :--- | :--- | :--- |
| 1 | Installation | `/data/app/.../com.waze/` (`base.apk`, `libwaze.so`, manifest); `ALLOW_BACKUP` absent | Offline |
| 2 | Guest / Google OAuth Sign-In | `waze/cached_data` + `user.db` sync tables | Offline & Online |
| 3 | Force-Stop Ghost Drive (S1A) | `0` created, `0` modified across `2,139` files | Offline SHA-256 Diff |
| 4 | Home-Idle Ghost Drive (S1B) | `dumpsys location` (`161` fixes, `+844 ms @0`) + `waze_config.db-wal` (`20` pts) | Online & Offline |
| 5 | Post-Reboot Persistence (S1C) | `dumpsys location` reset to `null`; `waze_config.db-wal` retains `20` fixes | Offline WAL Carving |
| 6 | Open-Map Free-Drive (S2) | `user.db` unchanged (`0 B`); RAM (`511.9 MB`) + `waze_config.db-wal` (`16` pts) | Online & Offline |
| 7 | Aborted Search Query (S3) | `spdlog*.logdata` (`AutocompleteStateHolder` + JSON `29.1 s` pre-commit) | Offline Log Parse |
| 8 | Active Navigation Route (S3) | `spdlog*.logdata` (`67` GPS fixes) + `shared_prefs/com.waze.config.offline.xml` | Offline Log & XML |
| 9 | Corridor Map Tiles (S3) | `waze/maps/tiles_nt.db` (`176` corridor vector tiles) | Offline SQLite |
| 10 | Road Hazard / Speed Bumps (S3) | `waze/insights.db` (`events` timestamps) | Offline SQLite |
| 11 | Invisible Mode Toggle (S4) | `shared_prefs/com.waze.config.offline.xml` (`INVISIBLE_MODE=true`); logs persist | Offline XML & WAL |
| 12 | Delete Recent Searches (S4) | `user.db` Page 5 `0x4008` ptr `0x0FDE` → `34 B` cell at `0x4FDE`; `seq=1` | Offline B-Tree Carve |
| 13 | 12-Day Relaunch TTL (S4) | `user.db` `PLACES` Row 1 (`604,800 s` TTL kept) + rotated `spdlog.1/.2` | Offline SQLite & Log |
| 14 | OS Clear Cache (S5) | `cache/` purged (`-99.7%`); all five forensic layers intact | Offline SHA-256 Diff |
| 15 | Non-Root `uid=2000` Audit (S5) | Sandbox `EACCES`, `0` `logcat` leaks; `dumpsys usagestats` (`5` runs, `15m 07s`) | Online |
| 16 | Full Clear Storage (S5) | `2,118` sandbox files wiped; OS `dumpsys usagestats` retains runtime counts | Online |
| 17 | Cloud-Synced Favorites (S6) | `user.db` p.4 `0x3FDD`/`0x3FB0` (`server_id`) + flushed sync-journal tombstones | Offline p.4 & Sync |
| 18 | Uninstall Waze | `/data/app/` & `/data/user/0/com.waze/` removed; OS `dumpsys usagestats` retains prior counts | Online |

</details>

---

## Repository Structure

```text
waze-android-forensics/
├── waze_forensic_parser.py                  # Zero-dependency read-only parser (v2.1)
├── assets/
│   ├── google_earth_kml_tracks.png          # Road-snapped OSRM WAL tracks (Paper Fig. 9)
│   ├── waze_artifact_hierarchy.png          # Five-layer artifact hierarchy (Paper Fig. 2)
│   ├── forensic_methodology.png             # Four-stage forensic pipeline (Paper Fig. 1)
│   ├── recovery_comparison.png              # Scenario recovery rate chart (Paper Fig. 8)
│   └── physical_device_validation.png       # Retail Infinix Smart 10 check (Paper Fig. 10)
├── maps/
│   ├── waze_smooth_all_scenarios.kml        # OSRM-snapped recovered tracks + road ground truth
│   ├── waze_smooth_recovered_only.kml       # OSRM-snapped recovered tracks only
│   └── waze_kuwait_all_scenarios.kml        # Multi-scenario Kuwait corridor KML
├── samples/
│   └── sample_smooth_metrics.json           # Road-error & spacing benchmark metrics
├── ETHICS.md                                # Dual-use, authorization & disclosure policy
├── LICENSE                                  # MIT License
└── README.md
```

---

## Ethics, Dual-Use Risks & Lawful Authorization

Full policy details are documented in [`ETHICS.md`](ETHICS.md). Key commitments:

- **Lawful Authorization & Read-Only Boundary:** Intended exclusively for authorized forensic examinations (valid legal authority or documented owner consent) and defensive academic research. Opens base SQLite databases with `?immutable=1`, replays `-wal` files only on isolated temporary copies, and does **not** bypass Android lock screens, File-Based Encryption (FBE), SELinux, or app sandbox permissions.
- **Dual-Use Risk Acknowledgment & Defensive User Privacy Guidance:** Recovering cleared location history creates potential misuse risks (such as covert tracking or stalking on unlocked/rooted devices). Standard non-root Android isolation remains intact (`uid=2000` returns `EACCES`, `ALLOW_BACKUP` and `DEBUGGABLE` are absent, `0` `logcat` leaks). Users protecting their own privacy should note that *Invisible Mode* hides social visibility only and *Clear Cache* leaves all five layers intact; genuine local removal requires **Force Stop**, revoking **"Allow all the time"** background location, and running **Clear Storage** (or **Uninstall**), while noting that OS `usagestats` retains aggregate launch counts.
- **Responsible Disclosure & Platform Scope:** The analyzed remnants stem from documented SQLite (`secure_delete=OFF`, WAL journaling), crash-recovery XML, and `spdlog` ring-buffer behaviors rather than a remote exploit. Defensive engineering recommendations include enabling `PRAGMA secure_delete=ON`, running `TRUNCATE` WAL checkpoints on explicit history deletion, and clarifying *Invisible Mode* vs. local erasure in UI copy.
- **Synthetic Data & Sanitization Attestation:** All emulator drives used controlled synthetic routes in Kuwait City and disposable lab accounts (zero third-party or human-subjects data). Physical device checks on the author-owned retail Infinix Smart 10 were read-only and non-root, with zero raw GPS coordinates, serial numbers, IMEIs, or personal identifiers published.

---

## Citation

```bibtex
@inproceedings{alibrahim2026waze,
  author    = {Alibrahim, Faysal and Satrya, Gandeva Bayu},
  title     = {The Illusion of Waze Privacy: De-Anti-Forensic Recovery and Multi-Layer Reconstruction of Movement on Android},
  booktitle = {College of Computer and Systems Engineering, Abdullah Al Salem University},
  year      = {2026}
}
```

## License

Released under the [MIT License](LICENSE).
