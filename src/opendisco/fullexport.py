"""Export > Full Export…: everything one scan found, and what the app keeps beside it, in one .zip
of plain files that open on any computer: HTML to read, JSON and CSV for scripts, pcapng for
Wireshark. index.html (first in the .zip) says what's inside and links all of it; manifest.json
lists every file with its size and SHA-256, and what was left out and why.

    index.html  manifest.json  site-report.html  scan.json  scan.csv  security.html  security.csv
    notes.html  notes.json  log.txt  wire/wire.txt  wire/wire.json
    packets/all.pcapng  packets/unreadable.txt
    devices/<ip>-<name>/  report.html  device.json  packets.txt  packets.pcapng  activity.txt  backups/
    firmware/  (the firmware the app downloaded for upgrades)
    app/  settings.json (without logins)  firmware-latest.json  cve-list.json  about.json  update.log
          activity.log  (auditlog: the logins the app tried and the changes it made)

It's the customer's data: it stays a file the user saves (a save dialog, a phone's share sheet).
Saved SSH passwords, the update key, signing material and the logins in settings.json never go
in; the config backups do, without their secrets (records.redact_config: password hashes, Wi-Fi
and RADIUS keys, SNMP communities). Export > Config backups saves them whole.

Also keeps what each device tool did, by device (keep_activity), so the export has it after the
tool's window has closed. Standard library only.

    write_full_export(path, res, notes, log_text, site, extras, demo, progress)
    file_name(site)                 opendisco-full-<site>-<YYYYMMDD-HHMM>.zip
    keep_activity(app, d, task, line)   activity(app)
    chooser_extra(devices, cache)   Export's line for it: the size of the backups and firmware
"""
from __future__ import annotations

import collections
import hashlib
import json
import os
import platform
import re
import sys
import tempfile
import threading
import time
import zipfile
from html import escape
from pathlib import Path

from opendisco import __version__, auditlog, core, i18n, pcapng, records, util, vulns
from opendisco.i18n import _, N_, tr

ACTIVITY_KEPT = 2000  # lines kept per device, the oldest dropped first
ACTIVITY_WIDTH = 4000  # a line's characters kept
FIRMWARE_FOLDER = "firmware"  # in the app's cache folder (devicegui's and phonetools' downloads)
FIRMWARE_FILE = "firmware-latest.json"  # health.FIRMWARE_FILE, in the data folder
STORED = (".pcapng", ".bin", ".tar", ".gz", ".zip", ".img")  # kept as they are: compressing gains little
# settings.json keys that hold logins, dropped whole (the rest is checked key by key, CREDENTIAL)
LOGIN_SETTINGS = ("device_logins", "factory_logins", "ssh_user", "cred_checked", "cred_attempts")
CREDENTIAL = re.compile(r"(?i)pass|secret|token|cred|login|auth|user|private|(?<![a-z])key(?![a-z])|_key\b|^key")
PRIVATE = N_("Its config backups leave out passwords, password hashes and Wi-Fi keys (Config backups saves them "
             "whole). It still maps the network: keep it private.")
# What's never in it, and why (manifest.json's "left_out", in English like the rest of the data)
NEVER = [("Saved SSH passwords", "kept in the system's credential store (Keychain, Credential Manager...): never exported"),
         ("The update key and signing material", "they guard the app's updates: never exported"),
         ("SSH terminal output", "not kept by the app: it can be large, and it isn't saved anywhere to export"),
         ("Secrets in the config backups (passwords and their hashes, Wi-Fi and RADIUS keys, SNMP communities)",
          "each value is replaced by REMOVED: Export > Config backups saves the backups whole")]
_ACTIVITY_LOCK = threading.Lock()


# -- what the device tools did, by device -------------------------------------------------------
def activity(app) -> dict:
    """{device key: deque of (time, task, line)}, kept on the app while it runs."""
    with _ACTIVITY_LOCK:
        found = getattr(app, "device_activity", None)
        if found is None:
            found = {}
            try:
                app.device_activity = found
            except AttributeError:  # (an object that takes no new attributes: kept for this call only)
                pass
        return found


def keep_activity(app, d, task: str, line: str) -> None:
    """Keep a line a device tool showed for d (a device, or its key) for the Full Export: a
    progress window's log, a phone's step."""
    if app is None or d is None or not str(line).strip():
        return
    key = d if isinstance(d, str) else d.key
    with _ACTIVITY_LOCK:
        found = getattr(app, "device_activity", None)
        if found is None:
            found = {}
            try:
                app.device_activity = found
            except AttributeError:
                pass
        kept = found.setdefault(key, collections.deque(maxlen=ACTIVITY_KEPT))
        kept.append((time.time(), str(task), str(line).rstrip()[:ACTIVITY_WIDTH]))


def activity_snapshot(kept: dict, key: str) -> list:
    """Thread-safe snapshot of one device's activity deque."""
    with _ACTIVITY_LOCK:
        dq = kept.get(key)
        return list(dq) if dq else []


def activity_text(lines) -> str:
    return "".join(f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(at))}  [{task}]  {line}\n"
                   for at, task, line in lines)


# -- names and sizes --------------------------------------------------------------------------
def file_name(site: str = "") -> str:
    """opendisco-full-<site>-<YYYYMMDD-HHMM>.zip, a site's letters and digits in any language kept."""
    name = util.safe_filename(site, "", limit=40, sep="-")
    return f"opendisco-full-{f'{name}-' if name else ''}{time.strftime('%Y%m%d-%H%M')}.zip"


def _folder_name(d, taken: set) -> str:
    """devices/<ip>-<name>: only characters every file system takes, never twice."""
    who = d.name or d.model or ""
    base = util.safe_filename(f"{d.ip or (d.mac or '').replace(':', '-') or 'no-address'}-{who}",
                              "device", limit=60, sep="-")
    name, n = base, 1
    while name.lower() in taken:
        n += 1
        name = f"{base}-{n}"
    taken.add(name.lower())
    return name


def firmware_files(cache) -> list:
    """The firmware files the app downloaded (<cache>/firmware), unfinished ones left out."""
    if not cache:
        return []
    top = Path(cache) / FIRMWARE_FOLDER
    if not top.is_dir():
        return []
    return sorted(p for p in top.rglob("*") if p.is_file() and not p.name.endswith((".part", ".tmp")))


def _bytes(paths) -> int:
    total = 0
    for p in paths:
        try:
            total += p.stat().st_size
        except OSError:
            pass
    return total


def size_text(size: int) -> str:
    return (tr("{size:.1f} GB", size=size / 1e9) if size >= 1e9 else tr("{size:.1f} MB", size=size / 1e6)
            if size >= 1e5 else tr("{size} KB", size=max(1, round(size / 1e3))) if size else tr("{size} KB", size=0))


def _backup_timestamp(p: Path) -> float:
    meta = records._sidecar(p)
    if meta is not None:
        try:
            saved = json.loads(meta.read_text(encoding="utf-8")).get("saved")
            if isinstance(saved, str) and saved.strip():
                from datetime import datetime, timezone
                s = saved.strip()
                if s.endswith("Z"):
                    s = s[:-1] + "+00:00"
                dt = datetime.fromisoformat(s)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.timestamp()
        except (OSError, ValueError, TypeError, AttributeError):
            pass
    try:
        return p.stat().st_mtime
    except OSError:
        return 0.0


def _device_backups(d, by_mac: dict) -> list:
    """Resolve all config backups across d's primary and secondary MACs, deduplicated and sorted newest first."""
    out, seen = [], set()
    for mac in util.device_macs(d):
        for p in by_mac.get(mac, ()):
            key = str(p.resolve()) if p.exists() else str(p)
            if key not in seen:
                seen.add(key)
                out.append(p)
    if len(out) > 1:
        out.sort(key=_backup_timestamp, reverse=True)
    return out


def chooser_extra(devices, cache) -> str:
    """Export's words on the Full Export: how big its config backups and firmware are."""
    by_mac = dict(records.all_backups())
    seen, unique = set(), []
    for d in devices:
        for p in _device_backups(d, by_mac):
            key = str(p.resolve()) if p.exists() else str(p)
            if key not in seen:
                seen.add(key)
                unique.append(p)
    backups = _bytes(_with_sidecars(unique))
    return tr("backups {backups}, firmware {firmware}", backups=size_text(backups),
              firmware=size_text(_bytes(firmware_files(cache))))


def _with_sidecars(paths):
    for p in paths:
        yield p
        meta = records._sidecar(p)
        if meta:
            yield meta


# -- settings without logins ---------------------------------------------------------------------
def scrub_settings(settings) -> tuple:
    """(settings.json without anything credential-like, the keys dropped). Hidden devices, the sweep
    list, the site name and the options stay."""
    dropped = []

    def clean(value, where):
        if isinstance(value, dict):
            out = {}
            for k, v in value.items():
                path = f"{where}.{k}" if where else str(k)
                if (not where and k in LOGIN_SETTINGS) or CREDENTIAL.search(str(k)):
                    dropped.append(path)
                    continue
                out[k] = clean(v, path)
            return out
        if isinstance(value, list):
            return [clean(v, where) for v in value]
        return value

    return clean(dict(settings or {}), ""), dropped


# -- the packets ---------------------------------------------------------------------------------
def _local_ip(res, rec) -> str | None:
    """This computer's address on the interface a packet came in on, or on the sender's subnet."""
    host = str(rec.src).rpartition(":")[0]
    for i in res.ifaces if res else ():
        if rec.iface and i.name == rec.iface:
            return i.ip
    for i in res.ifaces if res else ():
        try:
            if host and core._in_any(host, [i.network]):
                return i.ip
        except ValueError:
            pass
    return None


def device_records(d) -> list:
    """Every packet kept for d: its UBNT packets, then the first of each other kind."""
    return list(d.packets) + list(d.samples)


def _label(d) -> str:
    return " ".join(x for x in (d.ip or d.mac or "", d.name or d.model or "") if x) or "device"


def _vlans(records_) -> dict:
    seen = {}
    for rec in records_:
        seen.setdefault(rec.iface or "", set()).add(rec.vlan)
    return seen


def write_pcapng(f, res, entries) -> int:
    """entries: [(PacketRecord, device or None)], written in time order; returns how many."""
    entries = sorted(entries, key=lambda e: e[0].at)
    writer = pcapng.Writer(f, _vlans(rec for rec, _d in entries))
    for rec, d in entries:
        writer.packet(rec, d.mac if d else None,
                      f"from {_label(d)}" if d else "unreadable: too damaged to tell which device sent it",
                      _local_ip(res, rec))
    return writer.count


def packets_text(d, res) -> str:
    """render_packets' listing, then every packet kept, field by field with its hex dump."""
    out = [records._plain(core.render_packets, d, res.inv if res else None, res.counters if res else None)]
    every = device_records(d)
    if every:
        out.append(f"\n\n== Every packet kept, decoded ({len(every)}) " + "=" * 30)
    for rec in every:
        where = (f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(rec.at))} from {rec.src} via {rec.via}"
                 + (f" on {rec.iface}" if rec.iface else "") + (f", VLAN {rec.vlan}" if rec.vlan else ""))
        out.append(f"\n  {rec.proto} #{rec.n} {rec.kind}, {len(rec.data)} bytes, {where}")
        if rec.proto == "UBNT":
            out += core.packet_lines(rec.data, rec.problems)
        else:
            out += [f"   !! {msg}" for _code, msg in rec.problems] + [core.hexdump(rec.data)]
        if rec.frame and rec.frame != rec.data:
            out += ["   The whole frame as captured:", core.hexdump(rec.frame)]
    return "\n".join(out) + "\n"


def unreadable_text(res) -> str:
    """The damaged UDP 10001 packets no device could be matched to, and who else asked for discovery."""
    inv = res.inv
    out = ["Unreadable packets: on UDP 10001, too damaged to tell which device sent them", ""]
    for ip, recs in sorted(inv.garbled.items()):
        for rec in recs:
            out.append(f"  {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(rec.at))} from {rec.src} via {rec.via}"
                       + (f" on {rec.iface}" if rec.iface else "") + f", {len(rec.data)} bytes")
            out += core.packet_lines(rec.data, rec.problems)
            if rec.frame:
                out += ["   The whole frame as captured:", core.hexdump(rec.frame)]
            out.append("")
    if not inv.garbled:
        out.append("  none")
    out += ["", "Other discovery tools: addresses that sent UBNT discovery requests, and from which ports", ""]
    out += [f"  {ip}  ports {', '.join(map(str, sorted(ports)))}" for ip, ports in sorted(inv.requesters.items())]
    if not inv.requesters:
        out.append("  none")
    return "\n".join(out) + "\n"


# -- the .zip ------------------------------------------------------------------------------------
class _Zip:
    """The .zip as it's written: each file's size and SHA-256 noted for manifest.json, the demo's
    reports stamped as they go in (so the hashes are of what's in it)."""

    def __init__(self, z: zipfile.ZipFile, demo: bool):
        self.z, self.files, self.stamp = z, [], None
        if demo:
            from opendisco import demo as demo_module
            self.stamp = demo_module.stamp_bytes
            self.put("DEMO.txt", f"{demo_module.STAMP}. Nothing in this archive is real.\n")

    def _kind(self, name):
        return zipfile.ZIP_STORED if name.lower().endswith(STORED) else zipfile.ZIP_DEFLATED

    def put(self, name: str, data, csv: bool = False) -> None:
        raw = (("﻿" if csv else "") + data).encode("utf-8") if isinstance(data, str) else bytes(data)
        if self.stamp is not None and name != "DEMO.txt":
            raw = self.stamp(name, raw)
        self.z.writestr(zipfile.ZipInfo(name, time.localtime()[:6]), raw, compress_type=self._kind(name))
        self.files.append({"path": name, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})

    def copy(self, name: str, source: Path) -> None:
        """A file from disk as it is (a backup, firmware), read in pieces: firmware can be large."""
        info = zipfile.ZipInfo.from_file(source, name)
        info.compress_type = self._kind(name)
        digest, size = hashlib.sha256(), 0
        with open(source, "rb") as src, self.z.open(info, "w", force_zip64=True) as out:
            for chunk in iter(lambda: src.read(1 << 20), b""):
                digest.update(chunk)
                size += len(chunk)
                out.write(chunk)
        self.files.append({"path": name, "bytes": size, "sha256": digest.hexdigest()})

    def pcapng(self, name: str, res, entries) -> int:
        info = zipfile.ZipInfo(name, time.localtime()[:6])
        info.compress_type = zipfile.ZIP_STORED
        with self.z.open(info, "w", force_zip64=True) as out:
            hashing = _Hashing(out)
            count = write_pcapng(hashing, res, entries)
        self.files.append({"path": name, "bytes": hashing.size, "sha256": hashing.digest.hexdigest(),
                           "packets": count})
        return count


class _Hashing:
    def __init__(self, f):
        self.f, self.digest, self.size = f, hashlib.sha256(), 0

    def write(self, data: bytes) -> None:
        self.digest.update(data)
        self.size += len(data)
        self.f.write(data)


def _json(value) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False, default=str) + "\n"


def write_full_export(path, res, notes=None, log_text: str = "", site: str = "", extras=None, demo: bool = False,
                      progress=None) -> dict:
    """Write the Full Export of a scan to path (a .zip), whole or not at all: it's written beside
    path and renamed over it only once complete, so a full disk never leaves half a file.

    notes: records.Notes (every device's note); log_text: the Log tab; site: the Site Report's
    heading. extras (all optional): "devices" (every device, hidden ones too; res.devices),
    "hidden" (keys of devices hidden from the list), "activity" (activity(app)), "settings"
    (settings.json as the app keeps it), "data" and "cache" (the app's folders), "firmware" (False
    leaves the downloaded firmware out). progress(text): what it's doing, from this thread.
    Returns manifest.json's contents."""
    path = Path(path)
    fd, tmp = tempfile.mkstemp(prefix=".opendisco-full-", suffix=".part", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f, zipfile.ZipFile(f, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as z:
            manifest = _fill(_Zip(z, demo), res, notes, log_text, site, dict(extras or {}), demo,
                             progress or (lambda text: None))
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return manifest


def _fill(out: _Zip, res, notes, log_text, site, extras, demo, progress) -> dict:
    devices = list(extras.get("devices") or res.devices)
    hidden = set(extras.get("hidden") or ())
    kept = extras.get("activity") or {}
    cache, data = extras.get("cache"), extras.get("data")
    firmware = firmware_files(cache) if extras.get("firmware", True) else []
    left_out = [{"what": what, "why": why} for what, why in NEVER]
    taken = set()
    folders = [(d, _folder_name(d, taken)) for d in devices]
    all_b = records.all_backups()
    by_mac = dict(all_b)
    backups = {d.key: _device_backups(d, by_mac) for d in devices}
    in_scan = {mac for d in devices for mac in util.device_macs(d)}
    others = [(mac, paths) for mac, paths in all_b if mac not in in_scan]
    if others:
        left_out.append({"what": f"Config backups of {len(others)} device(s) not in this scan",
                         "why": "not from this scan: Export > Config backups saves every backup"})
    if not extras.get("firmware", True) and firmware_files(cache):
        left_out.append({"what": "Downloaded firmware", "why": "left out when the export was made"})
    if notes is None:
        left_out.append({"what": "Device notes (notes.html, notes.json)",
                         "why": "not available here (the command line has no notes window); each device's report "
                                "has its note"})
    settings, dropped = scrub_settings(extras.get("settings"))
    if dropped:
        left_out.append({"what": "settings.json: " + ", ".join(dropped), "why": "logins and other credentials"})
    has_wire = bool(res.trunks)

    progress(_("Full Export: the index and reports…"))
    fw_names = [p.relative_to(Path(cache) / FIRMWARE_FOLDER).as_posix() for p in firmware]
    out.put("index.html", _index(res, site, demo, folders, hidden, backups, list(zip(firmware, fw_names)),
                                 notes is not None, has_wire, extras.get("settings") is not None,
                                 bool(data and auditlog.log_path(data).is_file())))
    out.put("site-report.html", records.site_report(res, site, demo))
    out.put("scan.json", _json(core.result_to_dict(res, full=True)))
    out.put("scan.csv", core.export_csv(res), csv=True)
    out.put("security.html", records.security_report(devices))
    out.put("security.csv", records.security_csv(devices), csv=True)
    if notes is not None:
        out.put("notes.html", records.notes_html(notes, devices))
        out.put("notes.json", records.notes_json(notes, devices) + "\n")
    out.put("log.txt", log_text or "")
    if has_wire:
        out.put("wire/wire.txt", res.wire_text(verbose=True) + "\n")
        out.put("wire/wire.json", _json({"title": res.wire_title(),
                                         "trunks": [] if res.opts.direct else [core.trunk_to_dict(t) for t in res.trunks],
                                         "direct": [core.direct_to_dict(t, res.inv, every=True) for t in res.trunks]
                                         if res.opts.direct else []}))

    progress(_("Full Export: the packets…"))
    every = [(rec, d) for d in devices for rec in device_records(d)]
    every += [(rec, None) for recs in res.inv.garbled.values() for rec in recs]
    out.pcapng("packets/all.pcapng", res, every)
    out.put("packets/unreadable.txt", unreadable_text(res))

    for n, (d, folder) in enumerate(folders, 1):
        progress(tr("Full Export: device {done} of {total}…", done=n, total=len(folders)))
        top = f"devices/{folder}"
        paths = [Path(p) for p in backups[d.key]]
        names = records._unique_names(paths)
        listed = [(name, records._reason(p)) for p, name in zip(paths, names)]
        noted = notes.entry(d).get("updated", "") if notes is not None else ""
        out.put(f"{top}/report.html", records.device_report(d, res, listed, noted))
        out.put(f"{top}/device.json", _json(dict(core.device_to_dict(d, full=True), hidden=d.key in hidden)))
        out.put(f"{top}/packets.txt", packets_text(d, res))
        out.pcapng(f"{top}/packets.pcapng", res, [(rec, d) for rec in device_records(d)])
        lines = activity_snapshot(kept, d.key)
        if lines:
            out.put(f"{top}/activity.txt", activity_text(lines))
        for p, name in zip(paths, names):
            removed = _put_backup(out, f"{top}/backups/{name}", p)
            meta = records._sidecar(p)
            if meta:
                try:
                    info = json.loads(meta.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    info = None
                if isinstance(info, dict):
                    info["secrets_removed"] = removed  # (its sha256 is the whole backup's)
                    out.put(f"{top}/backups/{name}.json", _json(info))
                else:
                    out.copy(f"{top}/backups/{name}.json", meta)

    for n, (p, name) in enumerate(zip(firmware, fw_names), 1):
        progress(tr("Full Export: firmware {done} of {total}…", done=n, total=len(firmware)))
        out.copy(f"firmware/{name}", p)

    progress(_("Full Export: the app's files…"))
    if extras.get("settings") is not None:
        out.put("app/settings.json", _json(settings))
    if data and (Path(data) / FIRMWARE_FILE).is_file():
        out.copy("app/firmware-latest.json", Path(data) / FIRMWARE_FILE)
    out.put("app/cve-list.json", _json(vulns.list_info()))
    update = (extras.get("settings") or {}).get("update") or {}
    log = Path(update["folder"]) / "update.log" if isinstance(update, dict) and update.get("folder") else None
    if log is not None and log.is_file():
        out.copy("app/update.log", log)
    if data and auditlog.log_path(data).is_file():
        out.copy("app/activity.log", auditlog.log_path(data))
    out.put("app/about.json", _json(about(res)))

    manifest = {"tool": "opendisco", "version": __version__, "kind": "full export",
                "exported_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(getattr(res, "finished", 0)
                                                                                   or time.time())),
                "site": site or None, "demo": bool(demo), "devices": len(devices),
                "files": out.files, "left_out": left_out,
                "private": "Config backups are without their secrets; the rest still maps the network: keep this "
                           "file private."}
    out.put("manifest.json", _json(manifest))
    return manifest


def _put_backup(out, name: str, path: Path) -> int:
    """A config backup without its secrets (records.redact_config); returns how many were removed."""
    try:
        text = path.read_bytes().decode("utf-8", "surrogateescape")
    except OSError:
        return 0
    text, removed = records.redact_config(text)
    out.put(name, text.encode("utf-8", "surrogateescape"))
    return removed


def about(res) -> dict:
    return {"app": f"OpenDisco {__version__}", "platform": core.platform_name(), "system": platform.platform(),
            "python": sys.version.split()[0], "language": i18n.language,
            "scan_mode": records.scan_mode(res.opts), "scan_seconds": round(res.elapsed, 2),
            "interrupted": res.interrupted}


def _index(res, site, demo, folders, hidden, backups, firmware, has_notes, has_wire, has_settings,
           has_activity=False) -> str:
    """index.html: what's in the .zip, linked."""
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(getattr(res, "finished", None) or time.time()))

    def link(path, text, what=""):
        return (f'<li><a href="{escape(path)}">{escape(text)}</a>'
                + (f" <span class=\"muted\">{escape(what)}</span>" if what else "") + "</li>")

    facts = [(_("Site"), site), (_("Scanned"), when), (_("Mode"), records.scan_mode(res.opts)),
             (_("Devices"), str(len(folders))), (_("Made by"), f"OpenDisco {__version__}")]
    out = [f"<h1>{escape(_('Full Export'))}</h1>",
           *([f"<p><b>{escape(_(records.DEMO_STAMP))}</b></p>"] if demo else []),
           records._table(None, [[escape(k), escape(v)] for k, v in facts if v]),
           f"<p class=\"warn\">{escape(_(PRIVATE))}</p>",
           f"<h2>{escape(_('Reports'))}</h2><ul>",
           link("site-report.html", _("Site Report")),
           link("security.html", _("Security report"), "security.csv"),
           *([link("notes.html", _("Device notes"), "notes.json")] if has_notes else []),
           link("log.txt", _("Log")),
           *([link("wire/wire.txt", _(res.wire_title()), "wire/wire.json")] if has_wire else []),
           "</ul>",
           f"<h2>{escape(_('Data and packets'))}</h2><ul>",
           link("scan.json", _("Scan data (JSON)"), _("every device, every packet kept")),
           link("scan.csv", _("Scan data (CSV)")),
           link("packets/all.pcapng", _("Every packet (pcapng, for Wireshark)")),
           link("packets/unreadable.txt", _("Unreadable packets and other discovery tools")),
           link("manifest.json", _("Every file, with its size and SHA-256, and what was left out")),
           "</ul>"]
    rows = []
    for d, folder in folders:
        top = f"devices/{folder}"
        files = [("report.html", _("report")), ("device.json", "JSON"), ("packets.txt", _("packets")),
                 ("packets.pcapng", "pcapng")]
        cells = " · ".join(f'<a href="{escape(top)}/{name}">{escape(text)}</a>' for name, text in files)
        rows.append([f'<a href="{escape(top)}/report.html">{escape(d.ip or d.mac or "-")}</a>',
                     escape(d.name or ""), escape(d.model or ""), str(len(device_records(d))),
                     str(len(backups.get(d.key) or ())),
                     escape(_("hidden")) if d.key in hidden else "", cells])
    out.append(f"<h2>{escape(tr('Devices ({count})', count=len(folders)))}</h2>"
               + records._table(["IP", _("Name"), _("Model"), _("Packets"), _("Config backups"), "", _("Files")], rows))
    if firmware:
        out.append(f"<h2>{escape(_('Firmware'))}</h2><ul>"
                   + "".join(link(f"firmware/{name}", name, size_text(_bytes([p]))) for p, name in firmware) + "</ul>")
    out.append(f"<h2>{escape(_('The app'))}</h2><ul>"
               + (link("app/settings.json", _("Settings (without logins)")) if has_settings else "")
               + link("app/cve-list.json", _("The CVE list used"))
               + link("app/about.json", _("Version and platform"))
               + (link("app/activity.log", _("Activity log: the logins the app tried and the changes it made"))
                  if has_activity else "") + "</ul>")
    return records._page(_("OpenDisco Full Export"), "\n".join(out))
