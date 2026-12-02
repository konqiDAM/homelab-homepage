#!/usr/bin/env python3
"""Minimal LAN-only "lab status" JSON feeder for the homelab landing page.

Security invariants enforced here:
  * The ProxMenux bearer token is read ONLY from
    $CREDENTIALS_DIRECTORY/menux (systemd LoadCredential). There is no
    fallback path and the value is never printed, logged, echoed, or
    returned to clients.
  * Exactly one anonymous and twelve authenticated Menux GET endpoints are
    called; every response is field-whitelisted before it is stored.
  * Menux upstream TLS is verified against the PVE cluster CA and the
    connection is made to the node IP directly, never through a public vhost.
    Two additional fixed-host reads (Immich version, GitHub latest release)
    use default CA verification, never follow redirects, and only parsed
    numbers/tags leave this module.
"""

import json
import math
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import requests

# --- fixed configuration -----------------------------------------------------

BASE_URL = "https://192.168.1.10:8008"
CA_BUNDLE = "/etc/nginx/tls/pve-root-ca.pem"
BIND_HOST = "127.0.0.1"
BIND_PORT = 8090

TIMEOUT = (3, 8)          # every upstream request, connect/read
REFRESH_INTERVAL = 30     # seconds between refresh-cycle starts
FRESH_FOR = 90            # a section older than this is served as ok:false
AUTH_BACKOFF = 300        # pause a path after 401/403 (no retry storm)
MAX_WORKERS = 15          # 13 Menux jobs + 2 external fetches
MAX_BODY = 4 * 1024 * 1024
MAX_LIST = 5000

# Fixed-host external sources. No redirects, no proxy env, default CA.
IMMICH_VERSION_URL = "http://192.168.1.17:2283/api/server/version"
GITHUB_LATEST_URL = (
    "https://api.github.com/repos/immich-app/immich/releases/latest"
)
EXTERNAL_CACHE_TTL = 3600       # successful Immich/GitHub reads
EXTERNAL_FAIL_BACKOFF = 600     # do not hammer a failing upstream

# Exact-path allowlist. No prefixes, no other routes, no writes.
PATH_VMS = "/api/vms"
PATH_UPDATE = "/api/proxmenux/update-status"
PATH_PVE_UPDATE = "/api/system/pve-update/status"
PATH_SYSTEM_INFO = "/api/system-info"          # anonymous
PATH_SYSTEM = "/api/system"
PATH_HEALTH = "/api/health/status"
PATH_HEALTH_ERRORS = "/api/health/active-errors"
PATH_PROMETHEUS = "/api/prometheus"
PATH_STORAGE = "/api/storage/summary"
PATH_NETWORK = "/api/network/summary"
PATH_BACKUPS = "/api/backups"
PATH_BACKUP_STORAGES = "/api/backup-storages"
PATH_HEALTH_DETAILS = "/api/health/details"

SECTION_ORDER = (
    "guests", "updates", "host", "health",
    "storage", "network", "backups", "prometheus",
)

PROM_SUM = {
    "proxmox_vms_total": "vms_total",
    "proxmox_vms_running": "vms_running",
    "proxmox_vms_stopped": "vms_stopped",
}
PROM_MAX = {
    "proxmox_cpu_usage": "cpu_usage_percent",
    "proxmox_memory_usage_percent": "memory_usage_percent",
}
PROM_UPS_RE = re.compile(
    r"^(?:ups|nut|apcupsd|nupower)_.*(?:battery|charge).*(?:percent|charge)$"
)

STORAGE_LABEL_RE = re.compile(
    r"^(?:sd[a-z]+|nvme[0-9]+n[0-9]+|vd[a-z]+|local|local-lvm|local-zfs)$"
)
IFACE_NAME_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,32}$")
GROUP_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
SAMPLE_RE = re.compile(
    r"^([A-Za-z_:][A-Za-z0-9_:]*)(?:\{(.*)\})?\s+(\S+)(?:\s+\S+)?\s*$"
)
LABEL_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)="((?:[^"\\]|\\.)*)"')
VERSION_RE = re.compile(r"^[0-9][0-9A-Za-z.+_-]{0,39}$")

_TOKEN = None
_AUTH_BLOCKS = {}
_AUTH_LOCK = threading.Lock()
_REFRESH_LOCK = threading.Lock()
_RECORDS_LOCK = threading.Lock()
_RECORDS = {
    name: {"data": None, "fetched_at": None, "ok": False}
    for name in SECTION_ORDER
}
_EXTERNAL_CACHE = {}
_EXTERNAL_CACHE_AT = {}
_EXTERNAL_FAILED_AT = {}
_EXTERNAL_LOCK = threading.Lock()
_EXECUTOR = ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="fetch")


def log(message):
    """Journal-friendly log line. Callers must never pass token/header data."""
    sys.stderr.write(str(message) + "\n")
    sys.stderr.flush()


# --- scalar sanitizers -------------------------------------------------------

def _str(value, limit=64):
    if not isinstance(value, str):
        return None
    cleaned = CTRL_RE.sub(" ", value).strip()
    return cleaned[:limit]


def _int(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return int(value)
    return None


def _count(value):
    num = _int(value)
    if num is None or num < 0:
        return None
    return min(num, 1_000_000_000)


def _float(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
    elif isinstance(value, str):
        try:
            number = float(value.strip())
        except ValueError:
            return None
    else:
        return None
    return number if math.isfinite(number) else None


def _percent(value):
    num = _float(value)
    if num is None:
        return None
    return round(num, 1)


def _timestamp(value):
    """Epoch seconds (number) or a short ISO-ish string; never free text."""
    num = _float(value)
    if num is not None:
        return num
    return _str(value, 40)


def _safe_list(value):
    return value if isinstance(value, list) else []


# --- upstream access ---------------------------------------------------------

def load_token():
    """Read the token from the systemd credentials directory only."""
    directory = os.environ.get("CREDENTIALS_DIRECTORY")
    if not directory or not os.path.isdir(directory):
        raise RuntimeError("credentials directory unavailable")
    with open(os.path.join(directory, "menux"), "r", encoding="utf-8") as handle:
        value = handle.read().strip()
    if not value or len(value) > 8192 or any(c.isspace() for c in value):
        raise RuntimeError("credential malformed")
    return value


def _auth_allowed(path):
    with _AUTH_LOCK:
        until = _AUTH_BLOCKS.get(path)
    return until is None or time.time() >= until


def _http_get(path, auth):
    headers = {"Accept": "application/json"}
    if auth:
        if _TOKEN is None:
            return None, "no-token"
        if not _auth_allowed(path):
            return None, "auth-backoff"
        headers["Authorization"] = "Bearer " + _TOKEN
    try:
        with requests.Session() as session:
            session.trust_env = False
            response = session.get(
                BASE_URL + path,
                headers=headers,
                verify=CA_BUNDLE,
                timeout=TIMEOUT,
            )
    except requests.exceptions.Timeout:
        log("fetch " + path + " timeout")
        return None, "timeout"
    except Exception as exc:  # class name only: no headers/URLs in messages
        log("fetch " + path + " error " + type(exc).__name__)
        return None, "error"
    status = response.status_code
    if status == 200:
        return response, None
    if status in (401, 403):
        with _AUTH_LOCK:
            first = path not in _AUTH_BLOCKS or time.time() >= _AUTH_BLOCKS[path]
            _AUTH_BLOCKS[path] = time.time() + AUTH_BACKOFF
        if first:
            log("auth failed: " + path + " status=" + str(status)
                + " (retry paused " + str(AUTH_BACKOFF) + "s)")
        return None, "auth"
    log("fetch " + path + " status=" + str(status))
    return None, "status"


def _get_json(path, auth=True):
    response, _error = _http_get(path, auth)
    if response is None:
        return None
    if len(response.content) > MAX_BODY:
        log("fetch " + path + " oversized body dropped")
        return None
    try:
        return response.json()
    except Exception:
        log("fetch " + path + " invalid json")
        return None


def _get_text(path, auth=True):
    response, _error = _http_get(path, auth)
    if response is None:
        return None
    if len(response.content) > MAX_BODY:
        log("fetch " + path + " oversized body dropped")
        return None
    try:
        return response.text
    except Exception:
        log("fetch " + path + " undecodable body")
        return None


def _http_get_external(url, headers=None):
    """GET a fixed external URL; parse JSON or return None.

    Deliberately separate from `_http_get`: no BASE_URL, no PVE CA bundle.
    Uses the system trust store, ignores proxy environment variables and
    never follows redirects. Only status codes and exception class names are
    logged; request/response headers are never logged.
    """
    request_headers = {"Accept": "application/json"}
    if headers:
        request_headers.update(headers)
    try:
        with requests.Session() as session:
            session.trust_env = False
            response = session.get(
                url,
                headers=request_headers,
                allow_redirects=False,
                timeout=TIMEOUT,
            )
    except requests.exceptions.Timeout:
        log("external GET timeout")
        return None
    except Exception as exc:  # class name only: no headers/URLs in messages
        log("external GET error " + type(exc).__name__)
        return None
    status = response.status_code
    if status != 200:
        log("external GET status=" + str(status))
        return None
    if len(response.content) > MAX_BODY:
        log("external GET oversized body dropped")
        return None
    try:
        return response.json()
    except Exception:
        log("external GET invalid json")
        return None


# --- cached external sources -------------------------------------------------

def _external_lookup(key):
    """Return (payload, skip): cached payload, or skip after a failure."""
    now = time.time()
    with _EXTERNAL_LOCK:
        cached = _EXTERNAL_CACHE.get(key)
        stored_at = _EXTERNAL_CACHE_AT.get(key, 0.0)
        failed_at = _EXTERNAL_FAILED_AT.get(key)
    if cached is not None and now - stored_at <= EXTERNAL_CACHE_TTL:
        return cached, False
    if failed_at is not None and now - failed_at < EXTERNAL_FAIL_BACKOFF:
        return None, True
    return None, False


def _external_store(key, payload):
    """Remember a successful payload for one hour; failures only back off."""
    now = time.time()
    with _EXTERNAL_LOCK:
        if payload is None:
            _EXTERNAL_FAILED_AT[key] = now
            _EXTERNAL_CACHE.pop(key, None)
            _EXTERNAL_CACHE_AT.pop(key, None)
        else:
            _EXTERNAL_CACHE[key] = payload
            _EXTERNAL_CACHE_AT[key] = now
            _EXTERNAL_FAILED_AT.pop(key, None)


def _external_fetched_at(key):
    """When the cached payload was actually fetched (None if not cached).

    Cached payloads are reused for up to EXTERNAL_CACHE_TTL, so callers must
    report this time rather than the refresh-cycle rebuild time.
    """
    with _EXTERNAL_LOCK:
        return _EXTERNAL_CACHE_AT.get(key)


def _fetch_external(key, url, headers=None):
    cached, skip = _external_lookup(key)
    if cached is not None:
        return cached
    if skip:
        return None
    payload = _http_get_external(url, headers=headers)
    if isinstance(payload, dict):
        _external_store(key, payload)
        return payload
    _external_store(key, None)
    return None


def fetch_immich_version():
    """Current Immich version from the fixed LAN host (HTTP, no CA needed)."""
    return _fetch_external("immich_version", IMMICH_VERSION_URL)


def fetch_github_latest():
    """Latest Immich release tag from GitHub; failures return None + backoff.

    403/429 (rate limit or blocked) are logged by the HTTP helper and are
    treated like any other failure: no payload is cached, a retry waits for
    EXTERNAL_FAIL_BACKOFF.
    """
    return _fetch_external(
        "github_latest",
        GITHUB_LATEST_URL,
        headers={"Accept": "application/vnd.github+json"},
    )


# --- whitelisted section builders -------------------------------------------

def build_guests(payload):
    if not isinstance(payload, list):
        return None
    guests = []
    for item in payload[:MAX_LIST]:
        if not isinstance(item, dict):
            continue
        vmid = _int(item.get("vmid"))
        if vmid is None:
            continue
        guests.append({
            "vmid": vmid,
            "name": _str(item.get("name"), 128) or "",
            "status": _str(item.get("status"), 32) or "",
            "type": _str(item.get("type"), 32) or "",
        })
    guests.sort(key=lambda guest: guest["vmid"])
    return {"count": len(guests), "guests": guests}


def _parse_errors(payload):
    """Return (total, update-category count, per-category counts)."""
    if not isinstance(payload, dict) or not isinstance(payload.get("errors"), list):
        return None
    by_category = {}
    total = 0
    for item in payload["errors"][:MAX_LIST]:
        if not isinstance(item, dict):
            continue
        category = _str(item.get("category"), 32)
        if not category or not GROUP_NAME_RE.match(category):
            category = "other"
        by_category[category] = by_category.get(category, 0) + 1
        total += 1
    update_count = 0
    for name, count in by_category.items():
        if "update" in name.lower():
            update_count += count
    return total, update_count, by_category


def parse_host_updates(details):
    """Pure parser for Menux /api/health/details update counters.

    Accepts the real payload shape (root keys `details`, `overall`,
    `summary`, `timestamp`, with counters at `details.updates`) and the older
    flat shape (`updates` at the root). `checked_at` always comes from the
    root `timestamp`, which is the upstream check time in both shapes.

    `status` is preserved verbatim: count == 0 does NOT mean "current",
    because the upstream check itself may be UNKNOWN or WARNING.
    """
    result = {
        "ok": False,
        "checked_at": None,
        "status": None,
        "count": None,
        "security_count": None,
        "kernel_count": None,
        "pve_count": None,
    }
    if not isinstance(details, dict):
        return result
    updates = None
    nested = details.get("details")
    if isinstance(nested, dict) and isinstance(nested.get("updates"), dict):
        updates = nested["updates"]
    elif isinstance(details.get("updates"), dict):
        updates = details["updates"]
    if updates is None:
        return result
    result.update({
        "ok": True,
        "checked_at": _timestamp(details.get("timestamp")),
        "status": _str(updates.get("status"), 32),
        "count": _count(updates.get("count")),
        "security_count": _count(updates.get("security_count")),
        "kernel_count": _count(updates.get("kernel_count")),
        "pve_count": _count(updates.get("pve_count")),
    })
    return result


def parse_proxmenux(payload, fetched_at=None):
    """Pure parser for Menux /api/proxmenux/update-status.

    ProxMenux exposes no current version, so there is deliberately no
    `current` key. `stable=false` means "no update reported", not "current":
    it cannot distinguish a clean check from a failed remote check.
    """
    result = {
        "ok": False,
        "fetched_at": fetched_at,
        "reported": False,
        "latest": None,
    }
    if not isinstance(payload, dict):
        return result
    flag = payload.get("update_available")
    source = flag if isinstance(flag, dict) else payload
    stable = source.get("stable") is True
    beta = source.get("beta") is True
    latest = None
    if stable:
        latest = _str(source.get("stable_version"), 40)
    elif beta:
        latest = _str(source.get("beta_version"), 40)
    if latest is not None and not VERSION_RE.match(latest):
        latest = None
    result.update({
        "ok": True,
        "reported": stable or beta,
        "latest": latest,
    })
    return result


def parse_immich(version_payload, release_payload, fetched_at=None):
    """Pure parser combining Immich /api/server/version with a GitHub release."""
    result = {
        "ok": False,
        "fetched_at": fetched_at,
        "current": None,
        "latest": None,
        "available": False,
    }
    current = None
    if isinstance(version_payload, dict):
        parts = [_int(version_payload.get(key))
                 for key in ("major", "minor", "patch")]
        if all(part is not None and part >= 0 for part in parts):
            current = ".".join(str(part) for part in parts)
    latest = None
    if isinstance(release_payload, dict):
        tag = _str(release_payload.get("tag_name"), 40)
        if tag:
            tag = tag[1:] if tag[:1] in ("v", "V") else tag
            if VERSION_RE.match(tag):
                latest = tag
    result.update({
        "ok": current is not None and latest is not None,
        "current": current,
        "latest": latest,
        "available": current is not None
        and latest is not None
        and current != latest,
    })
    return result


def build_updates(details, proxmenux, pve_update, immich_version, github_release,
                  immich_fetched_at=None, github_fetched_at=None):
    """Combine host/PVE update numbers with per-service update chips.

    `services` is never blanked by one failing source: each entry carries its
    own `ok`, and the section-level `ok` is gated only on the Menux
    /api/health/details fetch by the caller.

    `immich_fetched_at`/`github_fetched_at` are the real upstream fetch times
    (the payloads are cached for up to an hour); the immich service reports
    the older of the two so a cached pair is not presented as freshly checked.
    """
    now = time.time()
    host = parse_host_updates(details)

    update_available = None
    if host["ok"] and host["count"] is not None:
        update_available = host["count"] > 0

    pve_state = None
    if isinstance(pve_update, dict):
        pve_state = _str(pve_update.get("state"), 32)

    immich_stamps = [
        stamp for stamp in (immich_fetched_at, github_fetched_at)
        if stamp is not None
    ]
    immich_at = min(immich_stamps) if immich_stamps else now

    return {
        "host": host,
        "services": {
            "proxmenux": parse_proxmenux(proxmenux, fetched_at=now),
            "immich": parse_immich(
                immich_version, github_release, fetched_at=immich_at
            ),
            "pve": {
                "ok": isinstance(pve_update, dict),
                "fetched_at": now,
                "state": pve_state,
                "update_available": update_available,
                "count": host["count"],
            },
        },
    }


def build_health(status_payload, errors_payload):
    if not isinstance(status_payload, dict):
        return None
    if not isinstance(errors_payload, dict):
        return None
    parsed = _parse_errors(errors_payload)
    if parsed is None:
        return None
    total, _update_count, by_category = parsed
    by_severity = {}
    for item in errors_payload["errors"][:MAX_LIST]:
        if not isinstance(item, dict):
            continue
        severity = _str(item.get("severity"), 32)
        if not severity or not GROUP_NAME_RE.match(severity):
            severity = "other"
        by_severity[severity] = by_severity.get(severity, 0) + 1
    return {
        "status": _str(status_payload.get("status"), 32),
        "summary": _str(status_payload.get("summary"), 200),
        "ok_count": _count(status_payload.get("ok_count")),
        "warning_count": _count(status_payload.get("warning_count")),
        "critical_count": _count(status_payload.get("critical_count")),
        "active_errors": {
            "total": total,
            "by_severity": by_severity,
            "by_category": by_category,
        },
    }


def _system_aggregates(payload):
    if not isinstance(payload, dict):
        return None
    load = payload.get("load_average")
    load_values = []
    if isinstance(load, list):
        for value in load[:3]:
            num = _float(value)
            load_values.append(num)
    return {
        "cpu_usage": _float(payload.get("cpu_usage")),
        "cpu_cores": _count(payload.get("cpu_cores")),
        "cpu_threads": _count(payload.get("cpu_threads")),
        "memory_total": _float(payload.get("memory_total")),
        "memory_used": _float(payload.get("memory_used")),
        "memory_usage": _float(payload.get("memory_usage")),
        "load_average": load_values,
    }


def build_host(info_payload, system_payload):
    if not isinstance(info_payload, dict):
        return None
    health = info_payload.get("health")
    health_status = health.get("status") if isinstance(health, dict) else None
    return {
        "hostname": _str(info_payload.get("hostname"), 64),
        "uptime": _str(info_payload.get("uptime"), 40),
        "uptime_seconds": _int(info_payload.get("uptime_seconds")),
        "health_status": _str(health_status, 32),
        "aggregates": _system_aggregates(system_payload),
    }


def _storage_entry(item):
    if not isinstance(item, dict):
        return None
    label = item.get("label") or item.get("name") or item.get("device")
    if not isinstance(label, str) or not STORAGE_LABEL_RE.match(label):
        return None
    percent = _percent(item.get("used_percent"))
    if percent is None:
        used = _float(item.get("used"))
        total = _float(item.get("total"))
        if used is not None and total:
            percent = round(used / total * 100.0, 1)
    return {"label": label, "used_percent": percent}


def build_storage(payload):
    if not isinstance(payload, dict):
        return None
    # ProxMenux units: total is TiB (physical block devices), used/available
    # are GiB (mounted partitions + ZFS pools). Only a bounded percentage is
    # exposed; raw capacities are not part of this contract.
    total = _float(payload.get("total"))
    used = _float(payload.get("used"))
    available = _float(payload.get("available"))
    percent = None
    if used is not None and available is not None and used + available > 0:
        percent = round(used / (used + available) * 100.0, 1)
    elif used is not None and total:
        percent = round(used / (total * 1024.0) * 100.0, 1)
    disks = []
    entries = None
    for key in ("disks", "devices", "pools"):
        if isinstance(payload.get(key), list):
            entries = payload[key]
            break
    for item in (entries or [])[:MAX_LIST]:
        entry = _storage_entry(item)
        if entry is not None:
            disks.append(entry)
    return {
        "used_percent": percent,
        "disks": disks,
    }


def build_network(payload):
    if not isinstance(payload, dict):
        return None
    interfaces = []
    seen = set()
    for key in ("physical_interfaces", "bridge_interfaces"):
        for item in _safe_list(payload.get(key))[:MAX_LIST]:
            if not isinstance(item, dict):
                continue
            name = _str(item.get("name"), 32)
            if not name or not IFACE_NAME_RE.match(name) or name in seen:
                continue
            speed = _int(item.get("speed"))
            if speed is None:
                speed = _int(item.get("speed_mbps"))
            interfaces.append({
                "name": name,
                "state": _str(item.get("status"), 24),
                "speed": speed,
            })
            seen.add(name)
    return {"interfaces": interfaces}


def build_backups(payload, storages_payload):
    if not isinstance(payload, dict):
        return None
    items = payload.get("backups")
    items = items if isinstance(items, list) else []
    count = _count(payload.get("total"))
    if count is None:
        count = len(items)
    newest = None
    for item in items[:MAX_LIST]:
        if not isinstance(item, dict):
            continue
        stamp = _float(item.get("timestamp"))
        if stamp is None or stamp < 100_000_000 or stamp > 10_000_000_000:
            continue
        if newest is None or stamp > newest:
            newest = stamp
    age = None
    if newest is not None:
        age = max(0, int(time.time() - newest))
    storage_count = None
    if isinstance(storages_payload, dict):
        storages = storages_payload.get("storages")
        if isinstance(storages, list):
            storage_count = len(storages)
        else:
            storage_count = _count(storages_payload.get("total"))
    return {
        "count": count,
        "last_backup_age_seconds": age,
        "storage_count": storage_count,
    }


def build_prometheus(text):
    if not isinstance(text, str):
        return None
    values = {}
    ups = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = SAMPLE_RE.match(line)
        if not match:
            continue
        name, label_blob, raw_value = match.group(1), match.group(2), match.group(3)
        labels = {m.group(1) for m in LABEL_RE.finditer(label_blob or "")}
        # A disk label can be an arbitrary mount path: drop the series.
        if "disk" in labels:
            continue
        target = PROM_SUM.get(name) or PROM_MAX.get(name)
        is_ups = bool(PROM_UPS_RE.match(name))
        if target is None and not is_ups:
            continue
        value = _float(raw_value)
        if value is None:
            continue
        if is_ups:
            ups.append(value)
            continue
        values.setdefault(target, []).append(value)

    def total(key):
        series = values.get(key)
        if not series:
            return None
        return int(sum(series))

    def peak(key):
        series = values.get(key)
        if not series:
            return None
        return round(max(series), 1)

    return {
        "vms_total": total("vms_total"),
        "vms_running": total("vms_running"),
        "vms_stopped": total("vms_stopped"),
        "cpu_usage_percent": peak("cpu_usage_percent"),
        "memory_usage_percent": peak("memory_usage_percent"),
        "ups_battery_percent": round(max(ups), 1) if ups else None,
    }


# --- refresh loop ------------------------------------------------------------

def _store(name, ok, data):
    with _RECORDS_LOCK:
        record = _RECORDS[name]
        if ok:
            record["data"] = data
            record["fetched_at"] = time.time()
            record["ok"] = True
        else:
            record["ok"] = False


def snapshot():
    now = time.time()
    with _RECORDS_LOCK:
        records = {name: dict(_RECORDS[name]) for name in SECTION_ORDER}
    sections = {}
    for name in SECTION_ORDER:
        record = records[name]
        fetched_at = record.get("fetched_at")
        fresh = fetched_at is not None and (now - fetched_at) <= FRESH_FOR
        sections[name] = {
            "ok": bool(record.get("ok")) and fresh,
            "fetched_at": fetched_at,
            "data": record.get("data") if fresh else None,
        }
    return {"generated_at": int(now), "sections": sections}


def _refresh_once():
    jobs = (
        ("vms", PATH_VMS, True, "json"),
        ("update", PATH_UPDATE, True, "json"),
        ("pve_update", PATH_PVE_UPDATE, True, "json"),
        ("system_info", PATH_SYSTEM_INFO, False, "json"),
        ("system", PATH_SYSTEM, True, "json"),
        ("health", PATH_HEALTH, True, "json"),
        ("health_errors", PATH_HEALTH_ERRORS, True, "json"),
        ("health_details", PATH_HEALTH_DETAILS, True, "json"),
        ("prometheus", PATH_PROMETHEUS, True, "text"),
        ("storage", PATH_STORAGE, True, "json"),
        ("network", PATH_NETWORK, True, "json"),
        ("backups", PATH_BACKUPS, True, "json"),
        ("backup_storages", PATH_BACKUP_STORAGES, True, "json"),
    )
    results = {}
    futures = {}
    for key, path, auth, kind in jobs:
        if kind == "text":
            future = _EXECUTOR.submit(_get_text, path, auth)
        else:
            future = _EXECUTOR.submit(_get_json, path, auth)
        futures[future] = key
    futures[_EXECUTOR.submit(fetch_immich_version)] = "immich_version"
    futures[_EXECUTOR.submit(fetch_github_latest)] = "github_latest"
    try:
        for future in as_completed(futures, timeout=25):
            key = futures[future]
            try:
                results[key] = future.result()
            except Exception as exc:
                log("refresh job " + key + " error " + type(exc).__name__)
                results[key] = None
    except Exception as exc:
        log("refresh cycle incomplete " + type(exc).__name__)

    guests = build_guests(results.get("vms"))
    _store("guests", guests is not None, guests)

    details = results.get("health_details")
    updates = build_updates(
        details,
        results.get("update"),
        results.get("pve_update"),
        results.get("immich_version"),
        results.get("github_latest"),
        immich_fetched_at=_external_fetched_at("immich_version"),
        github_fetched_at=_external_fetched_at("github_latest"),
    )
    _store("updates", isinstance(details, dict), updates)

    host = build_host(results.get("system_info"), results.get("system"))
    _store("host", host is not None, host)

    health = build_health(results.get("health"), results.get("health_errors"))
    _store("health", health is not None, health)

    storage = build_storage(results.get("storage"))
    _store("storage", storage is not None, storage)

    network = build_network(results.get("network"))
    _store("network", network is not None, network)

    backups = build_backups(results.get("backups"), results.get("backup_storages"))
    backups_ok = (
        isinstance(results.get("backups"), dict)
        and isinstance(results.get("backup_storages"), dict)
    )
    _store("backups", backups_ok, backups)

    prometheus = build_prometheus(results.get("prometheus"))
    prometheus_ok = (
        prometheus is not None
        and prometheus["vms_total"] is not None
        and prometheus["vms_running"] is not None
        and prometheus["vms_stopped"] is not None
    )
    _store("prometheus", prometheus_ok, prometheus)


def _refresh_loop():
    while True:
        started = time.monotonic()
        if not _REFRESH_LOCK.acquire(blocking=False):
            log("refresh already running; cycle skipped")
        else:
            try:
                _refresh_once()
            except Exception as exc:  # never leak details that could hold data
                log("refresh cycle error " + type(exc).__name__)
            finally:
                _REFRESH_LOCK.release()
        elapsed = time.monotonic() - started
        time.sleep(max(1.0, REFRESH_INTERVAL - elapsed))


# --- HTTP server -------------------------------------------------------------

def _json_bytes(payload):
    return json.dumps(
        payload, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    server_version = "labstatus"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        # Default format is request line + status/size; headers never logged.
        sys.stderr.write("http " + (fmt % args) + "\n")

    def _send(self, status, body, include_body=True):
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        if include_body:
            self.wfile.write(body)

    def _handle(self, include_body):
        path = urlsplit(self.path).path
        if path == "/lab-status":
            try:
                body = _json_bytes(snapshot())
            except Exception as exc:
                log("snapshot error " + type(exc).__name__)
                self._send(500, b'{"error":"internal"}', include_body)
                return
            self._send(200, body, include_body)
        elif path == "/healthz":
            body = _json_bytes({"ok": True, "service": "labstatus"})
            self._send(200, body, include_body)
        else:
            self._send(404, b'{"error":"not found"}', include_body)

    def do_GET(self):
        self._handle(True)

    def do_HEAD(self):
        self._handle(False)

    def _reject(self):
        self._send(405, b'{"error":"method not allowed"}')

    do_POST = do_PUT = do_DELETE = do_PATCH = _reject


def main():
    global _TOKEN
    try:
        _TOKEN = load_token()
        log("credential loaded")
    except Exception as exc:
        _TOKEN = None
        log("credential unavailable: " + type(exc).__name__)

    thread = threading.Thread(target=_refresh_loop, name="refresher", daemon=True)
    thread.start()

    server = ThreadingHTTPServer((BIND_HOST, BIND_PORT), Handler)
    server.daemon_threads = True
    log("listening on http://" + BIND_HOST + ":" + str(BIND_PORT))
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
