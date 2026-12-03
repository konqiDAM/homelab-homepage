#!/usr/bin/env python3
"""Static checks for the shared live header and per-card update chips.

Run from anywhere:

    python3 backend/tests/check_header.py

The checker is intentionally dependency-free and read-only. It compares the
nine LAN anchors with the committed copies in HEAD so a redesign cannot
silently drop or retarget a service link.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SITE = ROOT / "site"
FILES = [
    "index.html",
    "home-card.html",
]

# The homepage was consolidated to these two pages on 2026-12-02. The per-theme
# copies were redundant because the in-page theme switcher already provides all
# three palettes, so any surviving link to them is a dead link.
REMOVED_FILES = (
    "home-card-nocturne.html",
    "home-card-ember.html",
    "home-card-verdant.html",
    "home-hybrid-nocturne.html",
    "home-hybrid-ember.html",
    "home-hybrid-verdant.html",
)

# The design-swap pill must bounce only between the two surviving pages.
SWAP_TARGETS = {
    "index.html": "/home-card.html",
    "home-card.html": "/index.html",
}

LANDMARKS = {
    "https://pve.homelab.konqi.fyi/": "Proxmox VE",
    "https://menux.homelab.konqi.fyi/": "ProxMenux",
    "https://pihole.homelab.konqi.fyi/admin/": "Pi-hole",
    "https://syncthing.homelab.konqi.fyi/": "Syncthing",
    "https://immich.homelab.konqi.fyi/": "Immich",
    "https://motioneye.homelab.konqi.fyi/": "MotionEye",
    "https://termix.homelab.konqi.fyi/": "Termix",
    "https://home.homelab.konqi.fyi/": "Home Assistant",
    "https://md.homelab.konqi.fyi/": "MD Viewer",
}

TAILSCALE = "https://console.tailscale.com/admin/machines"
CAPY = "https://capy.ai/new"

# Off-LAN vendor consoles: linked, but not lab-hosted vhosts. They are checked
# separately so the nine LAN anchors stay pinned to the committed set.
EXTERNAL = (TAILSCALE, CAPY)

FORBIDDEN_SINKS = (
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
)

TOKEN_MARKERS = (
    "CREDENTIALS_DIRECTORY",
    "Authorization:",
    "Bearer ",
    "X-Auth-Token",
    "api_key",
    "api-key",
    "password",
    "secret",
)

STALE_STRINGS = (
    "09 endpoints",
    "08 up",
    "08/09 reachable",
    "08 reachable",
    "01 stopped (502)",
    "Snapshot",
    "10 linked",
    "2 unlinked",
    "other eight LAN services",
)

HEADER_RE = re.compile(r'<section id="live-header".*?</section>', re.S)
PANEL_RE = re.compile(r'<section id="lab-status".*?</section>', re.S)
THEME_RE = re.compile(
    r'<!-- theme switcher:start -->.*?<!-- theme switcher:end -->', re.S
)
ANCHOR_RE = re.compile(
    r'<a\b[^>]*href="(https://[^"]+)"[^>]*>(.*?)</a>', re.S
)
POD_RE = re.compile(
    r'<li[^>]*data-pod-vmid="(\d+)"[^>]*aria-label="([^"]+)"', re.S
)

errors: list[str] = []


def fail(message: str) -> None:
    errors.append(message)


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def strip_tags(value: str) -> str:
    return re.sub(r"<[^>]+>", "", value).strip()


def lan_anchors(text: str) -> list[tuple[str, str]]:
    found = []
    for href, label in ANCHOR_RE.findall(text):
        if href in EXTERNAL:
            continue
        found.append((href, strip_tags(label)))
    return sorted(found)


def head_copy(name: str) -> str | None:
    try:
        result = subprocess.run(
            ["git", "show", f"HEAD:site/{name}"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
            timeout=20,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout


def check_file(name: str) -> str:
    path = SITE / name
    if not path.is_file():
        fail(f"{name}: missing")
        return ""
    text = read(path)

    committed = head_copy(name)
    working_anchors = lan_anchors(text)
    if len(working_anchors) != len(LANDMARKS):
        fail(f"{name}: expected {len(LANDMARKS)} LAN anchors, found {len(working_anchors)}")
    if sorted(href for href, _ in working_anchors) != sorted(LANDMARKS):
        fail(f"{name}: LAN anchor URLs changed")
    for href, label in working_anchors:
        expected = LANDMARKS.get(href)
        if expected is not None and label != expected:
            fail(f"{name}: LAN anchor label changed for {href}: {label!r}")
    if committed is not None and lan_anchors(committed) != working_anchors:
        fail(f"{name}: LAN anchors differ from HEAD")

    expected_hrefs = set(LANDMARKS) | set(EXTERNAL)
    actual_hrefs = {href for href, _ in ANCHOR_RE.findall(text)}
    if actual_hrefs != expected_hrefs:
        fail(
            f"{name}: anchor set changed (missing "
            f"{sorted(expected_hrefs - actual_hrefs)}, unexpected "
            f"{sorted(actual_hrefs - expected_hrefs)})"
        )

    for href in EXTERNAL:
        if text.count(f'href="{href}"') != 1:
            fail(f"{name}: {href} must appear exactly once")

    capy_anchor = re.search(
        rf'<a\b[^>]*href="{re.escape(CAPY)}"[^>]*>(.*?)</a>', text, re.S
    )
    if not capy_anchor or "Capy Dock" not in strip_tags(capy_anchor.group(1)):
        fail(f"{name}: Capy Dock external anchor label missing")

    for vmid, service in (("107", "BeamMP"),):
        block = re.search(
            rf'<li[^>]*data-vmid="{vmid}"[^>]*>(.*?)</li>', text, re.S
        )
        if not block:
            fail(f"{name}: unlinked {service} entry (CT {vmid}) missing")
            continue
        if "href=" in block.group(1):
            fail(f"{name}: CT {vmid} ({service}) must not contain an href")

    capy_block = re.search(r'<li[^>]*data-vmid="108"[^>]*>(.*?)</li>', text, re.S)
    if not capy_block:
        fail(f"{name}: Capy Dock entry (CT 108) missing")
    else:
        if capy_block.group(1).count(f'href="{CAPY}"') != 1:
            fail(f"{name}: CT 108 (Capy Dock) must link to {CAPY} exactly once")
        if capy_block.group(1).count("href=") != 1:
            fail(f"{name}: CT 108 (Capy Dock) must not link anywhere else")

    headers = HEADER_RE.findall(text)
    if len(headers) != 1:
        fail(f"{name}: expected exactly one live-header section, found {len(headers)}")
        return ""

    header = headers[0]
    for hook in (
        "data-live-count",
        "data-live-stopped",
        "data-live-indicator",
        "data-host-updates",
        "data-host-checked",
        "data-service-update",
    ):
        if hook not in header:
            fail(f"{name}: live header is missing {hook}")
    if "<style>" not in header or "<script>" not in header:
        fail(f"{name}: live header must carry its own style and script")
    if "/api/lab-status" not in header:
        fail(f"{name}: live header does not poll /api/lab-status")
    for phrase in (
        "section.ok === true",
        "status unavailable",
        "— updates unavailable",
        "no update reported",
        "⬆ update reported",
        "⬆ update available",
    ):
        if phrase not in header:
            fail(f"{name}: live header is missing required state {phrase!r}")

    panels = PANEL_RE.findall(text)
    if len(panels) != 1:
        fail(f"{name}: expected exactly one lab-status panel, found {len(panels)}")
    elif "d.host" not in panels[0] or "d.services" not in panels[0]:
        fail(f"{name}: updates panel does not read host/services")

    for hook in ("services.proxmenux", "services.immich", "services.pve"):
        if hook not in text:
            fail(f"{name}: updates panel does not reference {hook}")

    if committed is not None:
        committed_theme = THEME_RE.findall(committed)
        working_theme = THEME_RE.findall(text)
        if working_theme != committed_theme:
            fail(f"{name}: theme switcher block changed")

    pods = POD_RE.findall(header)
    pod_ids = {int(vmid) for vmid, _ in pods}
    expected_ids = set(range(100, 110))
    if not expected_ids.issubset(pod_ids):
        fail(
            f"{name}: header pods missing VMIDs "
            f"{sorted(expected_ids - pod_ids)}"
        )
    for vmid, label in pods:
        lowered = label.lower()
        if "status" not in lowered and not any(
            state in lowered
            for state in ("running", "stopped", "unknown", "unavailable", "paused")
        ):
            fail(f"{name}: pod {vmid} has no state in its accessible name")

    updates = re.findall(
        r'data-update="(proxmenux|pve|immich)"', text
    )
    for service in ("proxmenux", "pve", "immich"):
        if updates.count(service) != 1:
            fail(f"{name}: expected one data-update=\"{service}\" card")
        card = re.search(
            rf'<li[^>]*data-update="{service}"[^>]*>(.*?)</li>', text, re.S
        )
        if not card:
            fail(f"{name}: card with data-update=\"{service}\" not found")
        elif f'data-service-update="{service}"' not in card.group(1):
            fail(f"{name}: {service} card has no update chip")
    if len(updates) != 3:
        fail(f"{name}: update chips must only exist on three cards")
    if text.count('class="lh-chip" data-service-update=') != 3:
        fail(f"{name}: expected exactly three update chip elements")

    for sink in FORBIDDEN_SINKS:
        if sink in text:
            fail(f"{name}: forbidden DOM sink {sink!r}")

    lowered = text.lower()
    for marker in TOKEN_MARKERS:
        if marker.lower() in lowered:
            fail(f"{name}: possible token/secret marker {marker!r}")

    for stale in STALE_STRINGS:
        if stale in text:
            fail(f"{name}: stale static count {stale!r} still present")

    for old_markup in ("<h1", 'class="lede"', 'class="snapshot"',
                       'class="facts"', 'class="legend"'):
        if old_markup in text:
            fail(f"{name}: old header markup {old_markup!r} still present")

    if text.count('class="swap"') + text.count('class="switch"') != 1:
        fail(f"{name}: design-swap pill must appear exactly once")

    pill_tag = re.search(r'<a\b[^>]*class="(?:swap|switch)"[^>]*>', text)
    if not pill_tag:
        fail(f"{name}: design-swap pill anchor not found")
    else:
        pill_href = re.search(r'href="([^"]+)"', pill_tag.group(0))
        expected_target = SWAP_TARGETS.get(name)
        if not pill_href:
            fail(f"{name}: design-swap pill has no href")
        elif expected_target and pill_href.group(1) != expected_target:
            fail(
                f"{name}: design-swap pill points at {pill_href.group(1)!r}, "
                f"expected {expected_target!r}"
            )

    for removed in REMOVED_FILES:
        if removed in text:
            fail(f"{name}: stale reference to removed page {removed}")

    theme = THEME_RE.search(text)
    if not theme or not (theme.end() < text.find(header)
                         < text.find('<section id="lab-status"')):
        fail(f"{name}: live header is not between the theme switcher and #lab-status")

    if "updates.proxmenux" in text or "pve_update" in text:
        fail(f"{name}: old updates panel keys still referenced")
    if "health_update_errors" in text:
        fail(f"{name}: health_update_errors still referenced")

    return header


def check_page_set() -> None:
    """site/ must hold exactly the two reviewed pages, nothing else.

    Extra HTML in the docroot is published to the whole LAN, so an accidental
    preview, backup or theme draft is both a link target and a stale copy that
    can drift from the checked pages. Fail closed on any surplus file.
    """
    present = sorted(p.name for p in SITE.glob("*.html") if p.is_file())
    allowed = sorted(FILES)
    if present != allowed:
        missing = sorted(set(allowed) - set(present))
        extra = sorted(set(present) - set(allowed))
        fail(
            f"site/ must contain exactly {allowed}; "
            f"missing {missing}, unexpected {extra}"
        )


def main() -> int:
    check_page_set()
    for name in FILES:
        if not (SITE / name).is_file():
            fail(f"{name}: missing")

    hashes: dict[str, str] = {}
    panel_hashes: dict[str, str] = {}
    theme_hashes: dict[str, str] = {}
    for name in FILES:
        header = check_file(name)
        if header:
            hashes[name] = hashlib.sha256(header.encode("utf-8")).hexdigest()
        path = SITE / name
        if path.is_file():
            text = read(path)
            panels = PANEL_RE.findall(text)
            if len(panels) == 1:
                panel_hashes[name] = hashlib.sha256(
                    panels[0].encode("utf-8")
                ).hexdigest()
            themes = THEME_RE.findall(text)
            if len(themes) == 1:
                theme_hashes[name] = hashlib.sha256(
                    themes[0].encode("utf-8")
                ).hexdigest()
            else:
                fail(f"{name}: expected exactly one theme switcher block")

    if len(set(hashes.values())) > 1:
        fail("live-header block is not byte-identical across both pages")
    elif hashes:
        print(f"live-header sha256: {next(iter(hashes.values()))}")

    if len(set(panel_hashes.values())) > 1:
        fail("#lab-status panel is not byte-identical across both pages")
    elif panel_hashes:
        print(f"lab-status sha256: {next(iter(panel_hashes.values()))}")

    if len(theme_hashes) != len(FILES):
        fail("theme switcher block missing from at least one page")
    if len(set(theme_hashes.values())) > 1:
        fail("theme switcher block is not byte-identical across both pages")
    elif theme_hashes:
        print(f"theme-switcher sha256: {next(iter(theme_hashes.values()))}")

    if errors:
        print("FAIL")
        for message in errors:
            print(f"  - {message}")
        return 1

    print(f"OK: {len(FILES)} pages checked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
