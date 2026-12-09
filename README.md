# unisense

One offline HTML file with two tabs:

- **pfSense**: view a `config.xml` backup, or compare two backups (from `pfsense-config-viewer` v4).
- **UniFi**: view a UniFi Network controller backup (`.unf`) (browser port of `unf2json`).

Open `unisense.html` in Chrome, Edge or Firefox. Drag and drop a file, or click **Choose file…**.
Nothing is uploaded. The page makes no network requests.

## Tabs and browser tabs

- Click a tab name to switch tabs. Loaded files stay loaded.
- Click **↗** to open that tab in a new browser tab, with the files you loaded. Use this to put
  pfSense and UniFi side by side. Middle-click or drag the **↗** link to the tab strip also works.
- The new tab gets a copy of the files at the time it opens. After that the tabs are separate.
- Opening `unisense.html` from disk again starts empty.

Theme follows the OS light/dark setting. Both tabs share one design (`src/theme.css`).

## Copying values to a new device

Values you would re-type into a new pfSense or UniFi box have a copy icon: addresses,
networks, hostnames, ports, alias entries, DHCP mappings, VPN networks, endpoints and keys.

- Lists (alias entries, allowed IPs, DNS servers, network list members) have one icon per entry
  and a **Copy all** button that copies one entry per line.
- An address with a prefix copies as two values (`192.168.1.1` and `24`), because the pfSense
  form has an address field and a CIDR dropdown.
- Descriptions are copied as typed. pfSense stores them HTML-escaped (`&amp;`); the viewer decodes them.
- Secrets (WireGuard private and pre-shared keys, OpenVPN TLS keys and passwords, IPsec PSKs)
  are hidden. Turn on **Show secrets** on that page to see and copy them.

## Export for LLM

**Export for LLM** (top right of the pfSense and UniFi pages) makes a sanitized summary of the
loaded config as Markdown and JSON, to give to an LLM. Both files come from the same data.

- Pick the sections to include, or use a preset: **All**, **Firewall only** (rules, NAT, aliases),
  **Network only** (interfaces, routing, DHCP, DNS). The preview and size update as you change them.
- **Download .md**, **Download .json** or **Copy Markdown**.
- Passwords, password hashes, private and pre-shared keys, certificates, API keys and SNMP
  communities are always removed. The exporter reads only the fields it knows (an allowlist), and
  a last check replaces anything that still looks like key material with `[redacted]`.
- **Mask identifying data** (off by default) replaces public IPs, MAC addresses, serial numbers
  and domain names with placeholders (`PUBLIC_IP_1`, `MAC_1`, `domain1.example`). The same value
  always gets the same placeholder. Private IPs are kept.
- Descriptions are exported as typed. Read the file before you share it.
- In pfSense compare mode the export uses the config in the open pane (Config B while the
  Changes tab is open).

**Export combined** (in the tab bar) shows only when a pfSense config and a UniFi backup are both
loaded. You must confirm that the two run the same network before it builds anything. The
report has both exports and a cross-reference: UniFi networks matched to pfSense interfaces by
VLAN ID and subnet (match, mismatch, only on one side), and each SSID's pfSense interface.

## pfSense pages

Overview, System (General Setup, Advanced), Interfaces, Firewall (Rules, NAT, Aliases),
Services (DHCP Server, DNS Resolver with General / Advanced / Access Lists tabs),
VPN (OpenVPN, WireGuard, IPsec), Raw XML, and Raw sections for everything else.
A settings page also lists stored fields it has no label for, under "Other stored settings".

## Build

The source is in `src/`. `build.py` (Python 3.10+, standard library only) inlines the
stylesheet and scripts and makes `unisense.html`:

```bash
python build.py            # writes unisense.html
python build.py --dry-run  # builds in memory, writes nothing
```

| File | Purpose |
|---|---|
| `src/shell.html` | Tab bar, iframes, state hand-off between browser tabs |
| `src/theme.css` | Shared design system: colors, layout, panels, tables, copy buttons |
| `src/common.js` | Shared helpers: copy buttons, "Copy all", secret toggle |
| `src/export.js` | LLM export: secret scrub, identity masking, Markdown/JSON, cross-reference, dialog |
| `src/pfsense-export.js` | pfSense `config.xml` to export data (allowlist of fields) |
| `src/pfsense.html` | pfSense viewer (from v4): pages, compare/diff, state hooks |
| `src/unifi.html` | UniFi loader and pages (from `unf2json/report_template.html`) |
| `src/unifi-core.js` | `.unf` decrypt, zip, BSON and summary. Port of `unf2json.py` |

For development you can open `src/shell.html` directly. It loads the tool pages from `src/`
instead of the embedded copies. Copying files to a new browser tab may not work in that mode.

Each tool runs in its own `srcdoc` iframe, so the CSS and JS of the two tools do not collide.
A tool exposes `window.unisenseTool = { getState(), setState(s) }` for the shell.
A new browser tab asks the old one for its state over `BroadcastChannel`, with
`window.opener` as a fallback.

## UniFi notes

- The JS port gives the same summary as `unf2json.py` (checked on a 10.1.85 backup).
- Secrets (`x_*` fields, PSKs, keys) are redacted before the summary is built. The report never
  shows them.
- `.unifi` console backups (UDM, UCG, Cloud Key Gen2+) are not supported. Same as `unf2json`.
- A `.unf` file is not protected. Every controller uses the same fixed key. Keep backups
  out of git (`examples/` is gitignored).
