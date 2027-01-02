"""
waze_forensic_parser.py (v2.1) — Multi-Layer Forensic & Anti-Forensic Remnant Parser for Waze (v5.22+) on Android.

Capabilities:
  1. Layer 1 (user.db): Active PLACES/RECENTS/FAVORITES extraction, sqlite_sequence wipe anomaly detection,
     7-day cleanup timer metadata check, and raw byte-level B-tree leaf carving of deleted RECENTS/FAVORITES rows.
  2. Layer 2 (shared_prefs/*.xml): Offline crash-recovery destination & last GPS state (com.waze.config.offline.xml),
     Invisible Mode & Background Location flags, automatic/manual Parked Car state (com.waze.parked.xml),
     and persistent unauthenticated/device UUIDs (com.waze.appuid.xml, Keys.xml).
  3. Layer 3 (waze_config.db + waze_config.db-wal): Quantitative contrast between base .db alone (immutable)
     and isolated temporary-copy WAL replay (frame count, session.Navigation.*, and historical Location.Time series).
  4. Layer 4 (spdlog*.logdata): Chronological multi-generation C++ ring-buffer parsing for typed keystroke
     autocomplete terms (AutocompleteStateHolder), previewed venue coordinates (autocompleteDetails JSON),
     multi-line protobuf GPS trajectory (lon_times_1000000 / lat_times_1000000), and UI render proofs.
  5. Layer 5 (waze/insights.db, waze/maps/tiles_nt.db, databases/stats_db, no_backup/androidx.work.workdb):
     Physical road-hazard encounters (e.g., SpeedBump IDs), corridor vector tile cache counts, telemetry sequence
     counters, and Android WorkManager background task state.
  6. Exports:
     - waze_forensic_report.json   (structured forensic report)
     - waze_recovered_route.geojson (GIS standard route & pins)
     - waze_recovered_evidence.kml (Google Earth Pro / Web multi-folder visual evidence map)

Ethics & Authorized Use:
  This tool performs strictly offline, read-only analysis on pre-acquired working copies
  of /data/user/0/com.waze. It does not bypass Android lock screens, File-Based Encryption,
  or sandbox permissions. Use only for lawfully authorized forensic investigations,
  documented owner-consented devices, or defensive academic research. See ETHICS.md for
  dual-use risk mitigation and defensive user privacy guidance.
"""

from __future__ import annotations

import argparse
import datetime
import html
import json
import math
import re
import shutil
import sqlite3
import struct
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import quote

KUWAIT_TZ = datetime.timezone(datetime.timedelta(hours=3))


def fmt_tz(epoch_s: int | float) -> str:
    if not epoch_s or epoch_s <= 0:
        return "N/A"
    return datetime.datetime.fromtimestamp(float(epoch_s), KUWAIT_TZ).strftime("%Y-%m-%d %H:%M:%S +03")


def haversine_m(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def _parse_lon_lat_pair(val: str) -> tuple[float, float] | None:
    """Parse Waze 'lon_micro,lat_micro' string into (lat_deg, lon_deg)."""
    if not val or "," not in val:
        return None
    parts = val.split(",")
    if len(parts) < 2:
        return None
    try:
        lon_i, lat_i = int(parts[0].strip()), int(parts[1].strip())
        if lon_i in (0, -1) and lat_i in (0, -1):
            return None
        return (lat_i / 1e6, lon_i / 1e6)
    except ValueError:
        return None


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    v = 0
    for i in range(9):
        b = buf[pos + i]
        if i == 8:
            return (v << 8) | b, pos + 9
        v = (v << 7) | (b & 0x7F)
        if not (b & 0x80):
            return v, pos + i + 1
    return v, pos + 9


def _serial_len(st: int) -> int:
    if st in (0, 8, 9):
        return 0
    if st in (1, 2, 3, 4):
        return st
    if st == 5:
        return 6
    if st in (6, 7):
        return 8
    return (st - 12) // 2 if st % 2 == 0 else (st - 13) // 2


def _decode_serial(st: int, data: bytes):
    if st == 0:
        return None
    if st == 8:
        return 0
    if st == 9:
        return 1
    if st in (1, 2, 3, 4, 5, 6):
        return int.from_bytes(data, "big", signed=True)
    if st == 7:
        return struct.unpack(">d", data)[0]
    if st >= 12 and st % 2 == 0:
        return data.hex()
    return data.decode("utf-8", errors="replace")


def carve_btree_leaf_page(db_bytes: bytes, page_no: int, page_sz: int, columns: list[str]) -> list[dict]:
    """Carve deleted records from abandoned cell pointers or unallocated freeblocks in a Table B-Tree leaf page."""
    off = (page_no - 1) * page_sz
    if off + page_sz > len(db_bytes):
        return []
    page = db_bytes[off : off + page_sz]
    hdr_off = 100 if page_no == 1 else 0
    if page[hdr_off] != 0x0D:
        return []
    first_fb = struct.unpack(">H", page[hdr_off + 1 : hdr_off + 3])[0]
    active_cells = struct.unpack(">H", page[hdr_off + 3 : hdr_off + 5])[0]
    active_ptrs = {
        struct.unpack(">H", page[hdr_off + 8 + 2 * i : hdr_off + 10 + 2 * i])[0]
        for i in range(active_cells)
    }

    candidates: list[tuple[int, str]] = []
    # 1. Abandoned 2-byte pointers remaining immediately after active pointer array
    ptr_pos = hdr_off + 8 + 2 * active_cells
    while ptr_pos + 2 <= page_sz:
        cand_ptr = struct.unpack(">H", page[ptr_pos : ptr_pos + 2])[0]
        if cand_ptr == 0:
            break
        if hdr_off + 8 < cand_ptr < page_sz and cand_ptr not in active_ptrs:
            candidates.append((cand_ptr, f"abandoned_ptr_0x{cand_ptr:04X}@page_byte_{ptr_pos}"))
        ptr_pos += 2

    # 2. Chained SQLite freeblocks (if multiple deletes created a freeblock chain)
    fb = first_fb
    visited_fb: set[int] = set()
    while fb and fb not in visited_fb and fb + 4 <= page_sz:
        visited_fb.add(fb)
        nxt_fb = struct.unpack(">H", page[fb : fb + 2])[0]
        if fb not in active_ptrs and all(c[0] != fb for c in candidates):
            candidates.append((fb + 4, f"freeblock@0x{fb:04X}"))
        fb = nxt_fb

    carved: list[dict] = []
    for c_off, mechanism in candidates:
        try:
            pay_sz, p = _read_varint(page, c_off)
            rowid, p = _read_varint(page, p)
            h_start = p
            hdr_sz, p = _read_varint(page, p)
            if not (2 <= hdr_sz <= 96 and c_off + pay_sz <= page_sz + 2):
                continue
            stypes = []
            while p < h_start + hdr_sz:
                st, p = _read_varint(page, p)
                stypes.append(st)
            vals = []
            for st in stypes:
                ln = _serial_len(st)
                vals.append(_decode_serial(st, page[p : p + ln]))
                p += ln
            rec = {
                "_file_offset_hex": f"0x{off + c_off:04X}",
                "_page": page_no,
                "_page_offset": c_off,
                "_recovery_mechanism": mechanism,
                "_rowid": rowid,
                "_byte_length": p - c_off,
                "_raw_hex": page[c_off : p].hex(),
            }
            for col, val in zip(columns, vals):
                rec[col] = rowid if (col == "id" and val is None) else val
            carved.append(rec)
        except Exception:
            continue
    return carved




def _split_segments(pts: list[tuple[float, float]], max_gap_m: float = 500.0) -> list[list[tuple[float, float]]]:
    if not pts:
        return []
    segs: list[list[tuple[float, float]]] = [[pts[0]]]
    for p in pts[1:]:
        if haversine_m(segs[-1][-1][0], segs[-1][-1][1], p[0], p[1]) > max_gap_m:
            segs.append([p])
        else:
            segs[-1].append(p)
    return segs


def _kml_esc(text: str) -> str:
    # Keep plain ASCII-safe labels without unnecessary entities for Google Earth Web
    return html.escape(str(text), quote=False)


def export_google_earth_kml(summary: dict, dedup_wp: list[tuple[float, float]], out_kml: Path) -> None:
    """Export Google Earth Web & Pro compatible KML 2.2 using plain single-geometry Placemarks
    (no MultiGeometry, integer widths, http paddle icons, gap-split segments >500 m)."""

    def fmt_coords(pts: list[tuple[float, float]]) -> str:
        return "\n".join(f"            {lon:.6f},{lat:.6f},0" for lat, lon in pts)

    out: list[str] = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<kml xmlns="http://www.opengis.net/kml/2.2">',
        "  <Document>",
        "    <name>Waze Forensic Recovery Evidence</name>",
        "    <description>Recovered coordinates from waze_forensic_parser.py v2.1 (read-only analysis).</description>",
        "",
        '    <Style id="walLocLine">',
        "      <LineStyle><color>ff303bff</color><width>5</width></LineStyle>",
        "    </Style>",
        '    <Style id="walGpsLine">',
        "      <LineStyle><color>ff00b3ff</color><width>5</width></LineStyle>",
        "    </Style>",
        '    <Style id="spdLine">',
        "      <LineStyle><color>ffffe500</color><width>4</width></LineStyle>",
        "    </Style>",
        '    <Style id="pinRed">',
        "      <IconStyle><color>ff303bff</color><scale>1.25</scale>",
        "        <Icon><href>http://maps.google.com/mapfiles/kml/paddle/red-circle.png</href></Icon>",
        "      </IconStyle>",
        "      <LabelStyle><color>ffffffff</color><scale>0.95</scale></LabelStyle>",
        "    </Style>",
        '    <Style id="pinYellow">',
        "      <IconStyle><color>ff00d4ff</color><scale>1.05</scale>",
        "        <Icon><href>http://maps.google.com/mapfiles/kml/paddle/ylw-diamond.png</href></Icon>",
        "      </IconStyle>",
        "      <LabelStyle><color>ffffffff</color><scale>0.88</scale></LabelStyle>",
        "    </Style>",
        '    <Style id="pinCyan">',
        "      <IconStyle><color>ffffe500</color><scale>1.1</scale>",
        "        <Icon><href>http://maps.google.com/mapfiles/kml/paddle/ltblu-circle.png</href></Icon>",
        "      </IconStyle>",
        "      <LabelStyle><color>ffffffff</color><scale>0.9</scale></LabelStyle>",
        "    </Style>",
    ]

    # Folder 1: WAL recovered tracks (gap-split)
    l3 = summary.get("layer3_waze_config_wal", {})
    wal_by_key = l3.get("wal_positions_by_key", {})
    track_items: list[tuple[str, str, str, list[tuple[float, float]]]] = []
    if wal_by_key.get("LocationPosition"):
        pts = [(r["lat"], r["lon"]) for r in wal_by_key["LocationPosition"]]
        track_items.append(("WAL sessionLocationPosition", "walLocLine", "pinRed", pts))
    if wal_by_key.get("GPSPosition"):
        pts = [(r["lat"], r["lon"]) for r in wal_by_key["GPSPosition"]]
        track_items.append(("WAL sessionGPSPosition", "walGpsLine", "pinYellow", pts))
    if dedup_wp:
        track_items.append(("Native spdlog Trajectory", "spdLine", "pinCyan", dedup_wp))

    out.extend(["", "    <Folder>", "      <name>Recovered Waze Tracks</name>"])
    for base_name, lstyle, pstyle, pts in track_items:
        segs = _split_segments(pts, max_gap_m=500.0)
        line_segs = [s for s in segs if len(s) >= 2]
        pt_segs = [s for s in segs if len(s) == 1]
        for idx, seg in enumerate(line_segs, start=1):
            label = f"{base_name} ({len(seg)} pts, seg {idx})" if len(line_segs) > 1 else f"{base_name} ({len(seg)} pts)"
            out.extend([
                "      <Placemark>",
                f"        <name>{_kml_esc(label)}</name>",
                f"        <styleUrl>#{lstyle}</styleUrl>",
                "        <LineString><tessellate>1</tessellate><coordinates>",
                fmt_coords(seg),
                "        </coordinates></LineString>",
                "      </Placemark>",
            ])
        for idx, seg in enumerate(pt_segs, start=1):
            lat, lon = seg[0]
            label = f"{base_name} (point {idx})" if len(pt_segs) > 1 else f"{base_name} (point)"
            out.extend([
                "      <Placemark>",
                f"        <name>{_kml_esc(label)}</name>",
                f"        <styleUrl>#{pstyle}</styleUrl>",
                f"        <Point><coordinates>{lon:.6f},{lat:.6f},0</coordinates></Point>",
                "      </Placemark>",
            ])
    out.append("    </Folder>")

    # Folder 2: Key Pins (carved venues, offline XML last GPS, autocomplete previews, parked car)
    pins: list[tuple[str, str, float, float]] = []
    l1 = summary.get("layer1_user_db", {})
    for row in l1.get("places_active_rows", []):
        lat, lon = row.get("latitude"), row.get("longitude")
        if lat and lon:
            pins.append((f"Active Place: {row.get('name', 'Place')}", "pinRed", float(lat) / 1e6, float(lon) / 1e6))
    for row in l1.get("carved_deleted_recents", []):
        p_info = row.get("_resolved_place") or {}
        if p_info.get("lat") and p_info.get("lon"):
            pins.append((f"Carved Deleted Recent: {p_info.get('name', 'Venue')}", "pinRed", float(p_info["lat"]), float(p_info["lon"])))

    l2 = summary.get("layer2_shared_prefs", {})
    off = l2.get("offline_recovery_keys", {})
    dest_pt = _parse_lon_lat_pair(off.get("CONFIG_VALUE_DESTINATION_POSITION", ""))
    if dest_pt:
        pins.append((f"Offline XML Destination: {off.get('CONFIG_VALUE_NAVIGATION_LAST_DEST_VENUE_NAME', 'Dest')}", "pinRed", dest_pt[0], dest_pt[1]))
    last_pt = _parse_lon_lat_pair(off.get("CONFIG_VALUE_LOCATION_POSITION", ""))
    if last_pt:
        pins.append(("Offline XML Last GPS", "pinCyan", last_pt[0], last_pt[1]))

    parked = l2.get("parked_car_xml", {})
    if parked.get("is_set") and parked.get("lat") is not None and parked.get("lon") is not None:
        pins.append(("Parked Car Location (parked.xml)", "pinYellow", float(parked["lat"]), float(parked["lon"])))

    l4 = summary.get("layer4_native_spdlog", {})
    for ap in l4.get("autocomplete_previewed_venues", []):
        if ap.get("lat") is not None and ap.get("lon") is not None:
            pins.append((f"Autocomplete Preview: {ap.get('candidate_name') or ap.get('query')}", "pinYellow", float(ap["lat"]), float(ap["lon"])))

    out.extend(["", "    <Folder>", "      <name>Recovered Venues and Pins</name>"])
    for pname, pstyle, lat, lon in pins:
        out.extend([
            "      <Placemark>",
            f"        <name>{_kml_esc(pname)}</name>",
            f"        <styleUrl>#{pstyle}</styleUrl>",
            f"        <Point><coordinates>{lon:.6f},{lat:.6f},0</coordinates></Point>",
            "      </Placemark>",
        ])
    out.extend(["    </Folder>", "  </Document>", "</kml>", ""])
    out_kml.write_text("\n".join(out), encoding="utf-8")


def parse_waze_sandbox(com_waze_dir: Path, out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    summary: dict = {
        "parser_version": "2.1",
        "generated_at_kwt": fmt_tz(datetime.datetime.now(KUWAIT_TZ).timestamp()),
        "sandbox_root": str(com_waze_dir),
    }

    # 1. Layer 1: user.db (Relational + Wipe Detection + B-Tree Carving across RECENTS & FAVORITES)
    user_db = com_waze_dir / "user.db"
    if user_db.exists():
        raw_u = user_db.read_bytes()
        psz = struct.unpack(">H", raw_u[16:18])[0] or 65536
        uri = "file:///" + quote(str(user_db).replace("\\", "/")) + "?immutable=1"
        con = sqlite3.connect(uri, uri=True)
        con.row_factory = sqlite3.Row
        cur = con.cursor()
        tables = {r[0]: r[1] for r in cur.execute("SELECT name, rootpage FROM sqlite_master WHERE type='table'").fetchall()}
        places = [dict(r) for r in cur.execute("SELECT * FROM PLACES").fetchall()] if "PLACES" in tables else []
        recents = [dict(r) for r in cur.execute("SELECT * FROM RECENTS").fetchall()] if "RECENTS" in tables else []
        favorites = [dict(r) for r in cur.execute("SELECT * FROM FAVORITES").fetchall()] if "FAVORITES" in tables else []
        sync_journal = [dict(r) for r in cur.execute("SELECT * FROM PLACES_SYNC_JOURNAL").fetchall()] if "PLACES_SYNC_JOURNAL" in tables else []
        seq = {r["name"]: r["seq"] for r in cur.execute("SELECT name, seq FROM sqlite_sequence").fetchall()} if "sqlite_sequence" in tables else {}
        meta = {r["key"]: r["value"] for r in cur.execute("SELECT key, value FROM METADATA").fetchall()} if "METADATA" in tables else {}
        recents_cols = [r[1] for r in cur.execute("PRAGMA table_info(RECENTS)").fetchall()] if "RECENTS" in tables else []
        fav_cols = [r[1] for r in cur.execute("PRAGMA table_info(FAVORITES)").fetchall()] if "FAVORITES" in tables else []
        con.close()

        carved_recents = carve_btree_leaf_page(raw_u, tables["RECENTS"], psz, recents_cols) if "RECENTS" in tables else []
        carved_favorites = carve_btree_leaf_page(raw_u, tables["FAVORITES"], psz, fav_cols) if "FAVORITES" in tables else []
        carved_sync: dict = {}
        for st in ("FAVORITES_SYNC_DATA", "PLACES_SYNC_JOURNAL"):
            if st in tables:
                con2 = sqlite3.connect(uri, uri=True)
                cols2 = [r[1] for r in con2.execute(f"PRAGMA table_info({st})").fetchall()]
                con2.close()
                carved_sync[st] = carve_btree_leaf_page(raw_u, tables[st], psz, cols2)
        wipe_detected = len(recents) == 0 and seq.get("RECENTS", 0) > 0
        fav_wipe_detected = len(favorites) == 0 and seq.get("FAVORITES", 0) > 0
        summary["layer1_user_db"] = {
            "file_size_bytes": len(raw_u),
            "page_size_bytes": psz,
            "table_count": len(tables),
            "places_active_rows": places,
            "recents_active_count": len(recents),
            "favorites_active_count": len(favorites),
            "places_sync_journal_rows": len(sync_journal),
            "sqlite_sequence": seq,
            "metadata": meta,
            "anti_forensic_wipe_detected": wipe_detected,
            "favorites_wipe_detected": fav_wipe_detected,
            "carved_deleted_recents": carved_recents,
            "carved_deleted_favorites": carved_favorites,
            "carved_deleted_sync_rows": carved_sync,
        }

    # 2. Layer 2: shared_prefs (offline.xml, parked.xml, appuid.xml, Keys.xml)
    sp_dir = com_waze_dir / "shared_prefs"
    layer2: dict = {}
    off_xml = sp_dir / "com.waze.config.offline.xml"
    if off_xml.exists():
        root = ET.fromstring(off_xml.read_text(encoding="utf-8", errors="replace"))
        wanted = {
            "CONFIG_VALUE_NAVIGATION_LAST_DEST_VENUE_NAME",
            "CONFIG_VALUE_NAVIGATION_LAST_DEST_STREET",
            "CONFIG_VALUE_NAVIGATION_LAST_DEST_CITY",
            "CONFIG_VALUE_NAVIGATION_LAST_POSITION",
            "CONFIG_VALUE_DESTINATION_POSITION",
            "CONFIG_VALUE_LOCATION_POSITION",
            "CONFIG_VALUE_GPS_POSITION",
            "CONFIG_VALUE_LOCATION_TIME",
            "CONFIG_VALUE_PLACES_TABLE_CLEANUP_INTERVAL_SEC",
            "CONFIG_VALUE_REALTIME_INVISIBLE_MODE",
            "CONFIG_VALUE_PRIVACY_USE_LOCATION_IN_BG",
            "CONFIG_VALUE_PRIVACY_LOCATION_IN_BACKGROUND_SETTING_ENABLED",
            "CONFIG_VALUE_PARKED_POSITION",
            "CONFIG_VALUE_PARKED_TIME",
        }
        kv = {}
        for el in root:
            name = el.attrib.get("name", "")
            if name in wanted:
                kv[name] = el.attrib.get("value", el.text or "")
        layer2["offline_recovery_keys"] = kv

    parked_xml = sp_dir / "com.waze.parked.xml"
    if parked_xml.exists():
        proot = ET.fromstring(parked_xml.read_text(encoding="utf-8", errors="replace"))
        pkv = {el.attrib.get("name", ""): el.attrib.get("value", el.text or "") for el in proot}
        try:
            plat_f = float(pkv.get("lat", "-1"))
            plon_f = float(pkv.get("lon", "-1"))
            ptime_i = int(pkv.get("time", "-1"))
            if abs(plat_f) > 90:
                plat_f /= 1e6
            if abs(plon_f) > 180:
                plon_f /= 1e6
            is_set = plat_f not in (-1.0, 0.0) and plon_f not in (-1.0, 0.0)
        except ValueError:
            plat_f, plon_f, ptime_i, is_set = -1.0, -1.0, -1, False
        layer2["parked_car_xml"] = {
            "is_set": is_set,
            "lat": plat_f if is_set else None,
            "lon": plon_f if is_set else None,
            "time_epoch": ptime_i if is_set else None,
            "time_kwt": fmt_tz(ptime_i) if is_set and ptime_i > 0 else None,
            "raw": pkv,
        }

    uuids: dict = {}
    for xname in ("com.waze.appuid.xml", "Keys.xml"):
        xp = sp_dir / xname
        if xp.exists():
            xroot = ET.fromstring(xp.read_text(encoding="utf-8", errors="replace"))
            for el in xroot:
                nm = el.attrib.get("name", "")
                if any(tok in nm.upper() for tok in ("UUID", "UID", "USER_ID")):
                    uuids[f"{xname}:{nm}"] = el.attrib.get("value", el.text or "")
    layer2["device_and_guest_identifiers"] = uuids
    summary["layer2_shared_prefs"] = layer2

    # 3. Layer 3: Base waze_config.db (Immutable) vs. Isolated waze_config.db-wal Replay
    cfg_db = com_waze_dir / "waze_config.db"
    cfg_wal = com_waze_dir / "waze_config.db-wal"
    if cfg_db.exists():
        # Base DB without WAL
        base_uri = "file:///" + quote(str(cfg_db).replace("\\", "/")) + "?immutable=1"
        cb = sqlite3.connect(base_uri, uri=True)
        base_total = cb.execute("SELECT COUNT(*) FROM config_values").fetchone()[0]
        base_session_nav = cb.execute(
            "SELECT COUNT(*) FROM config_values WHERE domain='session' AND category IN ('Navigation','Destination','Location')"
        ).fetchone()[0]
        cb.close()

        # Isolated Temp-Copy WAL Replay
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            shutil.copy2(cfg_db, td_p / "waze_config.db")
            wal_frames = 0
            distinct_wal_ts: list[int] = []
            wal_hist_coords: list[tuple[float, float]] = []
            wal_by_key: dict[str, list[dict]] = {"LocationPosition": [], "GPSPosition": [], "ORIG_GPSPosition": []}
            if cfg_wal.exists():
                shutil.copy2(cfg_wal, td_p / "waze_config.db-wal")
                wb = cfg_wal.read_bytes()
                if len(wb) >= 32:
                    w_psz = struct.unpack(">I", wb[8:12])[0]
                    if w_psz > 0:
                        wal_frames = (len(wb) - 32) // (24 + w_psz)
                distinct_wal_ts = sorted({int(m.group(1)) for m in re.finditer(rb"sessionLocationTime(1\d{9})", wb)})
                wal_by_key: dict[str, list[dict]] = {
                    "LocationPosition": [],
                    "GPSPosition": [],
                    "ORIG_GPSPosition": [],
                }
                seen_by_key: dict[str, set[tuple[float, float]]] = {k: set() for k in wal_by_key}
                pos_re = re.compile(r"session(GPSPosition|LocationPosition|ORIG_GPSPosition)(-?\d{7,9}),(-?\d{7,9})")
                ep_re = re.compile(r"(17\d{8})")
                w_psz_eff = w_psz if (len(wb) >= 32 and w_psz > 0) else 4096
                frame_sz = 24 + w_psz_eff
                n_frames_eff = max(0, (len(wb) - 32) // frame_sz)
                for fi in range(n_frames_eff):
                    off = 32 + fi * frame_sz
                    ftxt = wb[off + 24 : off + frame_sz].decode("latin-1", errors="ignore")
                    eps = [int(x) for x in ep_re.findall(ftxt)]
                    ep_hint = max(eps) if eps else None
                    for m_pos in pos_re.finditer(ftxt):
                        ktype, lon_s, lat_s = m_pos.group(1), m_pos.group(2), m_pos.group(3)
                        lon_m, lat_m = int(lon_s), int(lat_s)
                        if lon_m in (0, -1) and lat_m in (0, -1):
                            continue
                        pt_w = (round(lat_m / 1e6, 6), round(lon_m / 1e6, 6))
                        if not (-90.0 <= pt_w[0] <= 90.0 and -180.0 <= pt_w[1] <= 180.0):
                            continue
                        if abs(pt_w[0]) < 0.01 and abs(pt_w[1]) < 0.01:
                            continue
                        if pt_w not in seen_by_key[ktype]:
                            seen_by_key[ktype].add(pt_w)
                            wal_by_key[ktype].append({
                                "frame": fi,
                                "lat": pt_w[0],
                                "lon": pt_w[1],
                                "epoch_hint": ep_hint,
                            })
                        if not wal_hist_coords or pt_w != wal_hist_coords[-1]:
                            wal_hist_coords.append(pt_w)
            c2 = sqlite3.connect(str(td_p / "waze_config.db"))
            nav_cfg = {
                f"{d}.{c}.{n}": v
                for d, c, n, v in c2.execute(
                    "SELECT domain, category, name, value FROM config_values "
                    "WHERE domain='session' AND category IN ('Navigation','Destination','Location','GPS','General','Realtime')"
                ).fetchall()
            }
            c2.close()
        dedup_wal_coords = list(dict.fromkeys(wal_hist_coords))
        summary["layer3_waze_config_wal"] = {
            "base_db_only_total_rows": base_total,
            "base_db_single_snapshot_nav_rows": base_session_nav,
            "wal_size_bytes": cfg_wal.stat().st_size if cfg_wal.exists() else 0,
            "wal_frame_count": wal_frames,
            "wal_historical_location_timestamps_count": len(distinct_wal_ts),
            "wal_historical_coordinates_count": len(dedup_wal_coords),
            "wal_historical_coordinates": dedup_wal_coords,
            "wal_positions_by_key": wal_by_key,
            "wal_key_counts": {k: len(v) for k, v in wal_by_key.items()},
            "wal_time_span": [fmt_tz(distinct_wal_ts[0]), fmt_tz(distinct_wal_ts[-1])] if distinct_wal_ts else [],
            "replayed_latest_session_rows_count": len(nav_cfg),
            "replayed_session_navigation": nav_cfg,
        }

    # 4. Layer 4: Native C++ spdlog*.logdata (Chronological: .2 -> .1 -> current)
    ml_micro = re.compile(r"lon_times_1000000:\s*(-?\d+)\s*\n\s*lat_times_1000000:\s*(-?\d+)")
    ac_re = re.compile(r"\[(\d{2}:\d{2}:\d{2}\.\d{3})\s+\d+\s+[A-Z]\]\s+AutocompleteStateHolder:\s+AutoComplete term:\s+([^\[:]+)")
    ac_json_re = re.compile(
        r'autocompleteDetails\s*\{\s*type:\s*\w+\s*query:\s*"([^"]+)"\s*response:\s*"((?:\\.|[^"])*)"',
        re.DOTALL,
    )
    invis_log_re = re.compile(r"\[(\d{2}:\d{2}:\d{2}\.\d{3})\s+\d+\s+[A-Z]\].*?Realtime\.Invisible mode\]\s*val=\[(\d+)\]")

    waypoints: list[tuple[float, float]] = []
    autocomplete_queries: list[dict] = []
    autocomplete_previews: list[dict] = []
    invisible_log_events: list[dict] = []

    for sname in ("spdlog.2.logdata", "spdlog.1.logdata", "spdlog.logdata"):
        sp = com_waze_dir / sname
        if not sp.exists():
            continue
        txt = sp.read_text(encoding="utf-8", errors="replace")
        for m in ac_re.finditer(txt):
            autocomplete_queries.append({"file": sname, "time": m.group(1), "query": m.group(2).strip()})
        for m in ac_json_re.finditer(txt):
            q_str = m.group(1)
            unesc = m.group(2).replace('\\"', '"').replace("\\\\", "\\")
            cand_name, addr, vid, clat, clon = None, None, None, None, None
            try:
                parsed_resp = json.loads(unesc)
                if isinstance(parsed_resp, list) and len(parsed_resp) >= 4 and isinstance(parsed_resp[3], dict):
                    cand_name = parsed_resp[0]
                    meta_d = parsed_resp[3]
                    addr = meta_d.get("a")
                    vid = meta_d.get("v")
                    clon = float(meta_d["x"]) if "x" in meta_d else None
                    clat = float(meta_d["y"]) if "y" in meta_d else None
            except Exception:
                pass
            autocomplete_previews.append(
                {
                    "file": sname,
                    "query": q_str,
                    "candidate_name": cand_name,
                    "address": addr,
                    "venue_id": vid,
                    "lat": clat,
                    "lon": clon,
                }
            )
        for m in invis_log_re.finditer(txt):
            invisible_log_events.append({"file": sname, "time": m.group(1), "invisible_mode_val": int(m.group(2))})
        for m in ml_micro.finditer(txt):
            pt = (int(m.group(2)) / 1e6, int(m.group(1)) / 1e6)
            if not waypoints or pt != waypoints[-1]:
                if -90.0 <= pt[0] <= 90.0 and -180.0 <= pt[1] <= 180.0 and (abs(pt[0]) > 0.01 or abs(pt[1]) > 0.01):
                    waypoints.append(pt)

    raw_dedup = list(dict.fromkeys(waypoints))
    # Filter out bounding-box summary jumps (>850 m single-step jump) to keep sequential driven corridor clean
    dedup_wp: list[tuple[float, float]] = []
    for pt in raw_dedup:
        if not dedup_wp or haversine_m(dedup_wp[-1][0], dedup_wp[-1][1], pt[0], pt[1]) <= 850.0:
            dedup_wp.append(pt)
    cum_m = sum(
        haversine_m(dedup_wp[i - 1][0], dedup_wp[i - 1][1], dedup_wp[i][0], dedup_wp[i][1])
        for i in range(1, len(dedup_wp))
    )
    summary["layer4_native_spdlog"] = {
        "autocomplete_keystroke_events": autocomplete_queries,
        "autocomplete_previewed_venues": autocomplete_previews,
        "invisible_mode_sync_logs": invisible_log_events,
        "raw_unique_coordinate_pairs": len(raw_dedup),
        "unique_route_waypoints": len(dedup_wp),
        "origin_lat_lon": dedup_wp[0] if dedup_wp else None,
        "terminal_lat_lon": dedup_wp[-1] if dedup_wp else None,
        "reconstructed_route_km": round(cum_m / 1000.0, 3),
    }

    # 5. Layer 5: Road Hazards (insights.db), Map Tiles (tiles_nt.db), Telemetry (stats_db), WorkManager (workdb)
    ins_db = com_waze_dir / "waze" / "insights.db"
    tiles_db = com_waze_dir / "waze" / "maps" / "tiles_nt.db"
    stats_db = com_waze_dir / "databases" / "stats_db"
    work_db = com_waze_dir / "no_backup" / "androidx.work.workdb"
    layer5: dict = {}
    if ins_db.exists():
        ci = sqlite3.connect("file:///" + quote(str(ins_db).replace("\\", "/")) + "?immutable=1", uri=True)
        layer5["insights_events"] = [
            {"key": k, "hazard_id": hid, "event_type": et, "timestamp": ts, "time_kwt": fmt_tz(ts)}
            for k, hid, et, ts in ci.execute("SELECT key, id, event_type, timestamp FROM events").fetchall()
        ]
        ci.close()
    if tiles_db.exists():
        ct = sqlite3.connect("file:///" + quote(str(tiles_db).replace("\\", "/")) + "?immutable=1", uri=True)
        cnt, min_ts, max_ts = ct.execute("SELECT COUNT(*), MIN(timestamp), MAX(timestamp) FROM tiles_table").fetchone()
        ct.close()
        layer5["cached_vector_tiles"] = {
            "tile_count": cnt,
            "first_cached": fmt_tz(min_ts) if min_ts else None,
            "last_cached": fmt_tz(max_ts) if max_ts else None,
        }
    if stats_db.exists():
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            shutil.copy2(stats_db, td_p / "stats_db")
            if (com_waze_dir / "databases" / "stats_db-wal").exists():
                shutil.copy2(com_waze_dir / "databases" / "stats_db-wal", td_p / "stats_db-wal")
            cs = sqlite3.connect(str(td_p / "stats_db"))
            s_seq = dict(cs.execute("SELECT name, seq FROM sqlite_sequence").fetchall())
            cs.close()
            layer5["stats_db_telemetry_sequence"] = s_seq
    if work_db.exists():
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            shutil.copy2(work_db, td_p / "workdb")
            if (com_waze_dir / "no_backup" / "androidx.work.workdb-wal").exists():
                shutil.copy2(com_waze_dir / "no_backup" / "androidx.work.workdb-wal", td_p / "workdb-wal")
            cw_con = sqlite3.connect(str(td_p / "workdb"))
            jobs = [
                {"worker": w.split(".")[-1], "state": st, "last_enqueue_ms": leq}
                for w, st, leq in cw_con.execute(
                    "SELECT worker_class_name, state, last_enqueue_time FROM WorkSpec"
                ).fetchall()
            ]
            cw_con.close()
            layer5["workmanager_background_jobs"] = jobs
    summary["layer5_auxiliary_dbs"] = layer5

    # Export GeoJSON
    if dedup_wp:
        geojson = {
            "type": "FeatureCollection",
            "features": [
                {
                    "type": "Feature",
                    "properties": {
                        "source": "Waze spdlog*.logdata",
                        "waypoints": len(dedup_wp),
                        "distance_km": round(cum_m / 1000.0, 3),
                    },
                    "geometry": {"type": "LineString", "coordinates": [[lon, lat] for lat, lon in dedup_wp]},
                }
            ],
        }
        (out_dir / "waze_recovered_route.geojson").write_text(json.dumps(geojson, indent=2), encoding="utf-8")

    # Export Google Earth KML
    export_google_earth_kml(summary, dedup_wp, out_dir / "waze_recovered_evidence.kml")

    # Export JSON Report
    (out_dir / "waze_forensic_report.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary




def main() -> None:
    ap = argparse.ArgumentParser(
        description="Multi-Layer Waze (v5.22+) Forensic Parser & Google Earth KML Exporter (v2.1)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Authorized & Read-Only Use Notice:\n"
            "  For lawfully authorized forensic investigations, owner-consented devices,\n"
            "  or defensive academic research only. Operates strictly offline/read-only on\n"
            "  pre-acquired sandbox copies and does not bypass OS locks, FBE, or permissions.\n"
            "  See ETHICS.md for dual-use safeguards and defensive user privacy guidance."
        ),
    )
    ap.add_argument(
        "--sandbox",
        type=Path,
        required=True,
        help="Path to an extracted working copy of /data/user/0/com.waze (with unmerged -wal files)",
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=Path("./parser_output"),
        help="Output folder for JSON, GeoJSON, and Google Earth KML artifacts (default: ./parser_output)",
    )
    args = ap.parse_args()
    res = parse_waze_sandbox(args.sandbox, args.out)
    l1 = res.get("layer1_user_db", {})
    l3 = res.get("layer3_waze_config_wal", {})
    l4 = res.get("layer4_native_spdlog", {})
    l5 = res.get("layer5_auxiliary_dbs", {})
    print("Waze Forensic Parser v2.1 Summary:")
    print(f"  Anti-Forensic Wipe Detected : {l1.get('anti_forensic_wipe_detected')}")
    print(f"  Carved Deleted RECENTS Rows : {len(l1.get('carved_deleted_recents', []))}")
    print(f"  Favorites Wipe Detected     : {l1.get('favorites_wipe_detected')}")
    print(f"  Carved Deleted FAVORITES    : {[(c.get('name'), c.get('server_id'), c.get('_file_offset_hex')) for c in l1.get('carved_deleted_favorites', [])]}")
    print(f"  Carved Deleted Sync Rows    : { {k: len(v) for k, v in l1.get('carved_deleted_sync_rows', {}).items()} }")
    print(f"  Config WAL Frames           : {l3.get('wal_frame_count')} ({l3.get('wal_historical_location_timestamps_count')} timestamps; key counts={l3.get('wal_key_counts')})")
    print(f"  Autocomplete Previews Found : {len(l4.get('autocomplete_previewed_venues', []))} JSON venue previews, {len(l4.get('autocomplete_keystroke_events', []))} keystroke queries")
    print(f"  Reconstructed spdlog Route  : {l4.get('unique_route_waypoints')} waypoints, {l4.get('reconstructed_route_km')} km")
    print(f"  Road Hazard & WorkManager   : {len(l5.get('insights_events', []))} hazard events, {len(l5.get('workmanager_background_jobs', []))} background workers")
    print(f"  Exported Artifacts          : {args.out / 'waze_forensic_report.json'}, {args.out / 'waze_recovered_route.geojson'}, {args.out / 'waze_recovered_evidence.kml'}")


if __name__ == "__main__":
    main()
