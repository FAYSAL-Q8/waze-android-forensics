# Waze Android Forensic Parser (`waze_forensic_parser.py` v2.1)

Zero-dependency Python 3.11+ read-only parser and interactive Google Earth KML companion repository for reconstructing Waze (`v5.22+`) navigation, background-location, deleted-record, and telemetry artifacts from an extracted Android sandbox directory (`/data/user/0/com.waze` or `/data/data/com.waze`).

Companion artifact repository for:

> **Faysal Alibrahim** and **Gandeva Bayu Satrya**, *"The Illusion of Waze Privacy: De-Anti-Forensic Recovery and Multi-Layer Reconstruction of Movement on Android,"* College of Computer and Systems Engineering, Abdullah Al Salem University, Kuwait, 2026.

## Interactive Google Earth Maps & KML Files

Instead of cluttering the paper with long Google Earth share URLs, all interactive satellite maps and downloadable Google Earth Web/Pro–compatible KML 2.2 files are hosted here:

| Map | Interactive Google Earth Web Link | Local KML File | Description |
| :--- | :--- | :--- | :--- |
| **Road-Snapped OSRM Validation (Paper Fig. 9)** | [Open in Google Earth Web](https://earth.google.com/earth/d/1QSMGw0sa_VysiOqcd0_LadpzyAVjfBZ4?usp=sharing) | [`maps/waze_smooth_all_scenarios.kml`](maps/waze_smooth_all_scenarios.kml) | Recovered curved `waze_config.db-wal` tracks (`S3: 52 pts, 0.1 m median err`; `S2: 81 pts, 3.2 m err`; `S1B: 2 WAL`) overlaid with faint OSRM road ground truth |
| **Road-Snapped Recovered Only** | — | [`maps/waze_smooth_recovered_only.kml`](maps/waze_smooth_recovered_only.kml) | Same recovered curved WAL tracks and landmarks without ground-truth road overlays |
| **Original Multi-Scenario Corridor (S1B–S4)** | [Open in Google Earth Web](https://earth.google.com/earth/d/15YNJZ92aQpL5p0x54VG2zD4zJSYv1-qh?usp=sharing) | [`maps/waze_kuwait_all_scenarios.kml`](maps/waze_kuwait_all_scenarios.kml) | Original Kuwait City corridor KML (`S1B`, `S2`, `S3/S4` tracks, hazard pins, carved destination, and `Last Vehicle GPS`) |

> To view any `.kml` locally in **Google Earth Web**: open https://earth.google.com/web/ → **New → Local KML file → Import**. All KML files use plain single-geometry `<Placemark>` elements (zero `<MultiGeometry>`) for 100% compatibility with Google Earth Web and Pro.

## Repository Structure

```text
waze-android-forensics/
├── waze_forensic_parser.py          # Zero-dependency read-only parser (v2.1)
├── maps/
│   ├── waze_smooth_all_scenarios.kml
│   ├── waze_smooth_recovered_only.kml
│   └── waze_kuwait_all_scenarios.kml
├── samples/
│   └── sample_smooth_metrics.json   # OSRM road-error & spacing benchmark metrics
├── LICENSE                          # MIT License
└── README.md
```

## Supported Forensic Layers

1. **Layer 1 — `user.db` (Relational + B-Tree Leaf Carving):** Active `PLACES`, `RECENTS`, `FAVORITES`, `sqlite_sequence` wipe anomaly checks, `METADATA`, and raw byte-level carving of deleted `RECENTS`, `FAVORITES`, and sync-journal tombstone rows (`abandoned_ptr` + SQLite freeblocks).
2. **Layer 2 — `shared_prefs/*.xml`:** Crash-recovery destination & last GPS state (`com.waze.config.offline.xml`), Invisible Mode and `CONFIG_VALUE_PLACES_TABLE_CLEANUP_INTERVAL_SEC`, parked-car coordinates (`com.waze.parked.xml`), and device/app identifiers (`com.waze.appuid.xml`, `Keys.xml`).
3. **Layer 3 — `waze_config.db` + `waze_config.db-wal`:** Immutable base-DB vs. isolated temporary-copy WAL replay, frame counts, `sessionLocationTime` epochs, and per-frame extraction of `sessionLocationPosition` (map-snapped), `sessionGPSPosition` (raw GNSS), and `sessionORIG_GPSPosition`.
4. **Layer 4 — Native C++ `spdlog*.logdata`:** Chronological ring-buffer parsing for `AutocompleteStateHolder` typed queries, `autocompleteDetails` preview JSON, Invisible Mode sync events, and protobuf `lon_times_1000000` / `lat_times_1000000` route coordinates.
5. **Layer 5 — Auxiliary Databases:** Hazard encounters (`waze/insights.db`), vector map tile counts (`waze/maps/tiles_nt.db`), telemetry counters (`databases/stats_db`), and WorkManager jobs (`no_backup/androidx.work.workdb`).

## Requirements & Usage

- Python **3.11+** (standard library only — zero external packages required)
- Always run against an isolated **working copy** of Waze's private sandbox with unmerged `-wal` journals preserved:

```bash
python waze_forensic_parser.py --sandbox /path/to/working_copy/com.waze --out ./parser_output
```

### Generated Outputs

| File | Description |
| :--- | :--- |
| `waze_forensic_report.json` | Full structured findings across all five layers |
| `waze_recovered_route.geojson` | Standard GeoJSON LineString of recovered trajectory points |
| `waze_recovered_evidence.kml` | Google Earth Web & Pro compatible **plain `<Placemark>` KML 2.2** (gap-split >500 m, zero `<MultiGeometry>`) |

## Forensic Soundness & Ethics Notice

This tool performs **strictly read-only** inspection on extracted files (`?immutable=1` for base SQLite files; isolated temp copies for WAL replay) and does **not** bypass Android security controls, lock screens, or encryption. All sample coordinates come from controlled, scripted emulator drives in Kuwait City and contain no personal user data. Physical device validation notes contain zero raw coordinates or device serial numbers.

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
