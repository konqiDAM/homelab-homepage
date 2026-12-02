# homelab homepage

Versioned copy of the static landing page published at **<https://homelab.konqi.fyi/>**
on the homelab LAN. The page is plain HTML + CSS + a little inline JavaScript:
no build step, no framework, no bundler.

The repository is published at **<https://github.com/konqiDAM/homelab-homepage>**
(public). It exists so the pages can be diffed, reviewed and rolled back outside
the web server. Do not put credentials or private configuration in this repo.

## Pages

| File | Role |
|---|---|
| `index.html` | **The live page** — the hybrid-family design in the nocturne theme. This is what `https://homelab.konqi.fyi/` serves. |
| `home-card-nocturne.html` | Card-family design preview, nocturne theme |
| `home-card-ember.html` | Card-family design preview, ember theme |
| `home-card-verdant.html` | Card-family design preview, verdant theme |
| `home-hybrid-nocturne.html` | Preview twin of the live page (hybrid-family, nocturne theme) |
| `home-hybrid-ember.html` | Hybrid-family design preview, ember theme |
| `home-hybrid-verdant.html` | Hybrid-family design preview, verdant theme |

The six `home-*` files are **theme/design previews**, not the live page. They
exist so a layout can be opened directly and compared before it is promoted to
`index.html`. `home-hybrid-nocturne.html` is the preview twin of the live page:
same design and markup, so the promoted copy can be diffed against it. The live
page carries one design-swap pill linking to `/home-card-nocturne.html`; apart
from that pill, nothing in `index.html` links to the previews. Each preview is
self-contained — it repeats the shared theme switcher and the live-status block,
so a preview can be opened on its own without pulling in extra assets.

Two layout families × three themes:

- **card** — compact per-service cards
- **hybrid** — mixed card/tile layout
- **nocturne** — dark blue/neutral palette
- **ember** — warm dark palette
- **verdant** — deep green palette

The theme is chosen with the on-page switcher and remembered in the browser
under the `localStorage` key `homelab-theme`. It is a per-browser preference;
nothing about it is stored server-side.

## Reaching the gateway

- The gateway is **LAN-only**. All vhosts share an access rule that permits
  `192.168.1.0/24` and denies everything else, so requests from outside the LAN
  get `403` — including requests that arrive over loopback on the server itself.
- Because the network scope *is* the access boundary, the frontend carries **no
  tokens, no cookies and no credentials**, and asks for none. If a token ever
  appears in these files, that is a bug, not a feature.

## Live status panel (token-free)

Every page renders a compact **live header** and a "lab status" section, both
polling a same-origin JSON endpoint:

- `GET /api/lab-status` — fetched every **30 s**, with a **10 s** timeout,
  `cache: "no-store"` and `Accept: application/json`.
- nginx serves the pages straight from the docroot and proxies
  `/api/lab-status` to a backend bound to loopback, so the browser only ever
  talks to the same origin. No API key is involved.
- The payload is used for `status`, `health_status`, `generated_at`, `sections`
  and `guests` (containers/services and their up/down state).
- If the endpoint is slow, unreachable or returns a non-2xx status, the panel
  degrades to a muted "unavailable" state instead of blocking the page; it
  retries on the next poll and immediately when the tab becomes visible again.
- The tab is also re-polled when it regains focus, so a long-idle tab does not
  show stale state.

The **live header** shows one pod per expected guest (union of the page's
`data-vmid` values and the returned guests), green when running, amber + the
word "stopped" when down, grey "unknown" when missing. If `sections.guests.ok`
is not true, every pod is grey and the count line reads "status unavailable" —
no stale or false counts. Pods use a fixed 5-column grid at narrow widths so the
header height does not change when a guest stops; a union larger than expected
is capped at 12 items with a `+N` chip.

Update indicators are deliberately limited to real sources:

- **Host/PVE:** `sections.updates.data.host` from Menux `/api/health/details`
  (`count`, `status`, security/kernel/PVE counts, upstream `checked_at`). The
  header badge is host-only; `✓ host current` requires `status == "OK"` **and**
  `count == 0`. A missing count or `UNKNOWN` renders "check unavailable";
  `WARNING` with count 0 renders "attention" — never a false current.
- **ProxMenux:** its own update status, reported as "update reported (version)"
  or "no update reported (last check ≤24 h)" — it has no current-version API.
- **Immich:** server version vs the latest GitHub release, cached for an hour.
- Other cards have no update source and therefore no update chip.

Everything else on the page is static markup. Eleven entries are links: the nine
LAN vhosts (`pve`, `pihole`, `syncthing`, `motioneye`, `immich`, `termix`,
`menux`, `md`, `home`) — the only service links under `*.homelab.konqi.fyi` —
plus two **external and off-LAN** consoles: the Tailscale admin console at
`https://console.tailscale.com/admin/machines` and the Capy Dock console at
`https://capy.ai/new`. Both are public vendor pages, not lab-hosted vhosts, and
the only links that leave `*.homelab.konqi.fyi`. On all seven pages, BeamMP
(CT 107) is the only unlinked status-only entry with no `href`. All eleven
targets are public URLs, so linking them from this public repository exposes no
credentials.

## Deploying safely

The docroot on CT 104 is `/var/www/homelab/`, and it is served to the **whole
LAN**. Two rules follow from that:

1. **Never** place a `.git` directory, a backup, a dump, a config or a token in
   the docroot. Backups belong outside it.
2. Deploy only the reviewed files from `site/` — nothing else.

`deploy.sh` implements that:

```bash
./deploy.sh --dry-run   # report what would happen; makes no remote writes
./deploy.sh             # actually deploy
```

For each file in `site/` it:

1. refuses to proceed if any local file contains credential-like content
   (bearer tokens, JWT payloads, token-file references);
2. copies the current live file to a **timestamped backup outside the docroot**
   (`<backup dir>/<name>.bak-<UTC timestamp>`) and verifies the backup hash
   matches the live file — so every deploy has a matching rollback copy;
3. uploads the file into the docroot;
4. verifies the remote `sha256sum` equals the local one;
5. verifies the published URL answers **HTTP 200**.

It prints a per-file summary and exits non-zero if anything failed. It never
reloads or restarts nginx — these are static files, served on the next request.

Notes:

- `--dry-run` performs read-only checks only (current live hash, planned backup
  path, planned upload) and writes nothing.
- Requires root SSH to CT 104, plus `ssh`, `scp`, `sha256sum` and `curl`.
  Target host, ports, key and URLs can be overridden through environment
  variables; the defaults match this lab.
- **Rollback:** copy the wanted `<name>.bak-<timestamp>` from the backup
  directory back over the file in the docroot and re-check its hash. The backup
  names sort chronologically.
- Because access is restricted by source network, the HTTP check must run from a
  LAN address; from loopback the gateway correctly answers `403`.

## Repository layout

```
deploy.sh        safe publisher (backup → upload → verify → HTTP check)
site/            the seven public HTML files, byte-identical to the live docroot
README.md        this file
.gitignore       backups, OS/editor noise, temp files
```

## Provenance

`site/` was copied byte-for-byte from the live docroot on CT 104
(`/var/www/homelab/`) and checked with `sha256sum` on both sides; the hashes in
the initial commit are the live ones. The files contain no credentials.
