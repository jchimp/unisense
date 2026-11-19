/* UniFi .unf backup reader: browser port of unf2json.py (decrypt, unzip, BSON, summary).
 * Runs in the browser and in Node 18+ (tests). Uses only WebCrypto and DecompressionStream.
 */
"use strict";
const UnfCore = (() => {
  // Fixed key/IV used by every UniFi Network controller for .unf backups.
  const UNF_KEY = new TextEncoder().encode("bcyangkmluohmars");
  const UNF_IV = new TextEncoder().encode("ubntenterpriseap");
  const SECRET_KEYS = new Set(["psk", "syslog_key", "fingerbank_key", "private_preshared_keys"]);
  const REDACTED = "<redacted>";
  const LAN_PURPOSES = new Set(["corporate", "vlan-only", "guest"]);
  const utf8 = new TextDecoder("utf-8");

  // ---------- Python-semantics helpers (keeps the port faithful to unf2json.py) ----------
  const hasOwn = (o, k) => o != null && Object.prototype.hasOwnProperty.call(o, k);
  /** dict.get(k, d): a stored null is returned as null, a missing key gives d. */
  const get = (o, k, d = null) => (hasOwn(o, k) ? o[k] : d);
  /** Python truthiness: [] and {} are false, unlike in JS. */
  function truthy(v) {
    if (v === null || v === undefined) return false;
    if (Array.isArray(v)) return v.length > 0;
    if (typeof v === "object") return Object.keys(v).length > 0;
    return Boolean(v);
  }
  /** Python `a or b or c`. */
  function or(...xs) {
    for (let i = 0; i < xs.length - 1; i++) if (truthy(xs[i])) return xs[i];
    return xs[xs.length - 1];
  }
  const pystr = v => (v === null || v === undefined ? "None" : String(v));
  const mapGet = (m, k, d = null) => (m.has(k) ? m.get(k) : d);

  /** Python datetime.fromtimestamp(ms / 1000, utc).isoformat(). */
  function isoFromMs(ms) {
    const d = new Date(ms);
    if (Number.isNaN(d.getTime())) return ms;
    const [base, frac] = d.toISOString().replace("Z", "").split(".");
    return `${base}${frac && frac !== "000" ? `.${frac}000` : ""}+00:00`;
  }

  // ---------- decrypt ----------
  /**
   * AES-128-CBC decrypt with no padding check.
   * WebCrypto always strips PKCS7 padding and fails if it is not there. The backup is not
   * guaranteed to end in valid padding, so we append one block that decrypts to a full
   * padding block (16 x 0x10). WebCrypto strips it and returns exactly the raw plaintext.
   */
  async function decryptUnf(buf) {
    let data = new Uint8Array(buf);
    if (data.length % 16) data = data.subarray(0, data.length - (data.length % 16));
    if (!data.length) throw new Error("File is empty.");
    const subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) throw new Error("WebCrypto is not available in this browser context.");
    const key = await subtle.importKey("raw", UNF_KEY, { name: "AES-CBC" }, false,
                                       ["encrypt", "decrypt"]);
    const lastBlock = data.subarray(data.length - 16);
    const pad = new Uint8Array(16).fill(16);
    // encrypt(P, iv=C_last) gives E(P xor C_last) as its first block: the block we need.
    const enc = new Uint8Array(await subtle.encrypt({ name: "AES-CBC", iv: lastBlock }, key, pad));
    const full = new Uint8Array(data.length + 16);
    full.set(data);
    full.set(enc.subarray(0, 16), data.length);
    const out = new Uint8Array(await subtle.decrypt({ name: "AES-CBC", iv: UNF_IV }, key, full));
    if (!(out[0] === 0x50 && out[1] === 0x4b && out[2] === 3 && out[3] === 4)) {
      throw new Error("Decrypted data is not a zip. Is this a UniFi Network .unf backup?");
    }
    return out;
  }

  // ---------- decompress ----------
  /** Run bytes through DecompressionStream. With tolerant=true, keep the output when the
   *  only problem is trailing data after the end of the stream. */
  async function decompress(bytes, format, tolerant = false) {
    const ds = new DecompressionStream(format);
    const writer = ds.writable.getWriter();
    const reader = ds.readable.getReader();
    const chunks = [];
    let total = 0;
    // Errors surface on both sides; the reader's error is the one we report.
    writer.write(bytes).catch(() => {});
    writer.close().catch(() => {});
    let err = null;
    for (;;) {
      let r;
      try { r = await reader.read(); } catch (e) { err = e; break; }
      if (r.done) break;
      chunks.push(r.value);
      total += r.value.length;
    }
    if (err && !(tolerant && total > 0 && /junk|trailing|extra/i.test(String(err.message)))) {
      throw err;
    }
    const out = new Uint8Array(total);
    let o = 0;
    for (const c of chunks) { out.set(c, o); o += c.length; }
    return out;
  }

  function indexOfSig(data, b2, b3, from) {
    for (let i = from; i + 3 < data.length; i++) {
      if (data[i] === 0x50 && data[i + 1] === 0x4b && data[i + 2] === b2 && data[i + 3] === b3) {
        return i;
      }
    }
    return -1;
  }

  /**
   * Extract zip entries by walking local file headers.
   * UniFi zips often have a broken central directory, so it is not used. When the local
   * header has no size (data descriptor flag), the entry runs to the next PK signature.
   */
  async function readZipEntries(data) {
    const entries = new Map();
    const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
    let pos = 0;
    while ((pos = indexOfSig(data, 3, 4, pos)) >= 0) {
      if (pos + 30 > data.length) break;
      const flags = dv.getUint16(pos + 6, true);
      const method = dv.getUint16(pos + 8, true);
      const csize = dv.getUint32(pos + 18, true);
      const nlen = dv.getUint16(pos + 26, true);
      const xlen = dv.getUint16(pos + 28, true);
      const name = utf8.decode(data.subarray(pos + 30, pos + 30 + nlen));
      const start = pos + 30 + nlen + xlen;
      let body;
      let consumed;
      const sized = csize > 0 && !(flags & 8) && start + csize <= data.length;
      if (method === 0) {
        body = data.slice(start, start + csize);
        consumed = csize;
      } else if (method === 8) {
        if (sized) {
          body = await decompress(data.subarray(start, start + csize), "deflate-raw");
          consumed = csize;
        } else {
          // No reliable size: try each following signature as the end of the stream.
          let end = start;
          body = null;
          let lastErr = null;
          while (body === null) {
            const next = [[3, 4], [7, 8], [1, 2], [5, 6]]
              .map(([a, b]) => indexOfSig(data, a, b, end + 1))
              .filter(i => i >= 0);
            end = next.length ? Math.min(...next) : data.length;
            try {
              body = await decompress(data.subarray(start, end), "deflate-raw", true);
            } catch (e) {
              lastErr = e;
              if (end >= data.length) {
                throw new Error(`Corrupt zip entry "${name}": ${lastErr.message}`);
              }
            }
          }
          consumed = end - start;
        }
      } else {
        throw new Error(`Unsupported zip compression method ${method} for "${name}"`);
      }
      entries.set(name, body);
      pos = start + Math.max(consumed, 1);
    }
    return entries;
  }

  // ---------- BSON ----------
  const hex = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");

  /** Parse one BSON document at offset i. Returns [doc, nextOffset]. */
  function bsonDoc(b, dv, i) {
    const size = dv.getInt32(i, true);
    const end = i + size - 1;
    i += 4;
    // Null prototype: a key named "__proto__" is stored as data, not as the prototype.
    const doc = Object.create(null);
    while (i < end) {
      const t = b[i];
      const kEnd = b.indexOf(0, i + 1);
      const key = utf8.decode(b.subarray(i + 1, kEnd));
      i = kEnd + 1;
      let v;
      switch (t) {
        case 0x01: v = dv.getFloat64(i, true); i += 8; break;
        case 0x02: case 0x0d: case 0x0e: {
          const n = dv.getInt32(i, true);
          v = utf8.decode(b.subarray(i + 4, i + 3 + n));
          i += 4 + n;
          break;
        }
        case 0x03: case 0x04: {
          const [sub, ni] = bsonDoc(b, dv, i);
          v = t === 0x04 ? Object.values(sub) : sub;
          i = ni;
          break;
        }
        case 0x05: {
          const n = dv.getInt32(i, true);
          v = hex(b.subarray(i + 5, i + 5 + n));
          i += 5 + n;
          break;
        }
        case 0x07: v = hex(b.subarray(i, i + 12)); i += 12; break;
        case 0x08: v = Boolean(b[i]); i += 1; break;
        case 0x09: v = isoFromMs(Number(dv.getBigInt64(i, true))); i += 8; break;
        case 0x06: case 0x0a: case 0x7f: case 0xff: v = null; break;
        case 0x0b: {
          const pEnd = b.indexOf(0, i);
          const oEnd = b.indexOf(0, pEnd + 1);
          v = `/${utf8.decode(b.subarray(i, pEnd))}/${utf8.decode(b.subarray(pEnd + 1, oEnd))}`;
          i = oEnd + 1;
          break;
        }
        case 0x10: v = dv.getInt32(i, true); i += 4; break;
        case 0x11: case 0x12: v = Number(dv.getBigInt64(i, true)); i += 8; break;
        case 0x13: v = hex(b.subarray(i, i + 16)); i += 16; break;
        default:
          throw new Error(`Unsupported BSON type 0x${t.toString(16).padStart(2, "0")} ` +
                          `for key "${key}" at offset ${i}`);
      }
      doc[key] = v;
    }
    return [doc, end + 1];
  }

  /** Split the db.gz BSON stream into collections, using the "select" marker documents. */
  function parseDbDump(raw) {
    const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    const colls = new Map();
    let current = null;
    let i = 0;
    while (i < raw.length) {
      const [doc, ni] = bsonDoc(raw, dv, i);
      i = ni;
      if (doc.__cmd === "select") {
        current = pystr(doc.collection);
        if (!colls.has(current)) colls.set(current, []);
      } else if (current !== null) {
        colls.get(current).push(doc);
      }
    }
    return colls;
  }

  // ---------- redact ----------
  function redact(obj) {
    if (Array.isArray(obj)) return obj.map(redact);
    if (obj !== null && typeof obj === "object") {
      const out = Object.create(null);
      for (const [k, v] of Object.entries(obj)) {
        const secret = k.startsWith("x_") || SECRET_KEYS.has(k);
        const empty = v === null || v === "" || (Array.isArray(v) && v.length === 0);
        out[k] = secret && !empty && typeof v !== "boolean" ? REDACTED : redact(v);
      }
      return out;
    }
    return obj;
  }

  // ---------- summary (port of build_summary) ----------
  /** Compress [1,2,3,5] into "1-3, 5". */
  function ranges(nums) {
    const s = [...new Set(nums)].sort((a, b) => a - b);
    const out = [];
    let i = 0;
    while (i < s.length) {
      let j = i;
      while (j + 1 < s.length && s[j + 1] === s[j] + 1) j++;
      out.push(i === j ? String(s[i]) : `${s[i]}-${s[j]}`);
      i = j + 1;
    }
    return out.join(", ");
  }

  /** UniFi stores intent (forward mode + exclusions); expand it to the networks carried. */
  function effectiveVlans(cfg, lanIds, netName) {
    let native = or(get(cfg, "native_networkconf_id"), null);
    const fwd = get(cfg, "forward");
    let tagged;
    if (fwd === "disabled") {
      native = null;
      tagged = [];
    } else if (fwd === "all") {
      tagged = lanIds.filter(i => i !== native);
    } else if (fwd === "customize") {
      if (truthy(get(cfg, "tagged_networkconf_ids"))) {  // older controllers: include list
        tagged = [...cfg.tagged_networkconf_ids];
      } else {
        const excl = new Set(get(cfg, "excluded_networkconf_ids", []));
        tagged = lanIds.filter(i => !excl.has(i) && i !== native);
      }
    } else {
      tagged = [];
    }
    const voice = or(get(cfg, "voice_networkconf_id"), null);
    const nm = i => mapGet(netName, i, i);
    return {
      native: truthy(native) ? nm(native) : null,
      tagged: tagged.map(nm),
      voice: truthy(voice) ? nm(voice) : null,
    };
  }

  function portSettings(cfg) {
    const out = {
      forward: get(cfg, "forward"),
      poe_mode: get(cfg, "poe_mode"),
      lldpmed_enabled: get(cfg, "lldpmed_enabled"),
      isolation: get(cfg, "isolation"),
      port_security_enabled: get(cfg, "port_security_enabled"),
      dot1x_ctrl: get(cfg, "dot1x_ctrl"),
      stormctrl: ["bcast", "mcast", "ucast"].some(t => truthy(get(cfg, `stormctrl_${t}_enabled`))),
      stp_port_mode: get(cfg, "stp_port_mode"),
      op_mode: get(cfg, "op_mode"),
      speed: truthy(get(cfg, "autoneg", true)) ? null : get(cfg, "speed"),
    };
    return dropNulls(out);
  }
  const dropNulls = o => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== null && v !== undefined));

  function buildSummary(colls, meta) {
    const C = name => colls.get(name) || [];
    const sites = new Map(C("site").map(s => [s._id, or(get(s, "desc"), get(s, "name"))]));
    const siteOf = o => mapGet(sites, get(o, "site_id"));
    const nets = C("networkconf");
    const netName = new Map(nets.map(n => [n._id, get(n, "name", n._id)]));
    const netVlan = new Map(nets.map(n => [get(n, "name"),
      truthy(get(n, "vlan_enabled")) ? get(n, "vlan") : null]));
    const lanIdsBySite = new Map();
    for (const n of nets) {
      if (LAN_PURPOSES.has(get(n, "purpose")) && truthy(get(n, "enabled", true))) {
        const s = get(n, "site_id", "");
        if (!lanIdsBySite.has(s)) lanIdsBySite.set(s, []);
        lanIdsBySite.get(s).push(n._id);
      }
    }
    const lanIds = o => mapGet(lanIdsBySite, get(o, "site_id", ""), []);
    const profiles = new Map(C("portconf").map(p => [p._id, p]));
    const devicesRaw = C("device");
    const devByMac = new Map(devicesRaw.map(d => [get(d, "mac"), d]));
    const userGroups = new Map(C("usergroup").map(g => [g._id, get(g, "name")]));

    const networks = nets.map(n => ({
      site: siteOf(n),
      name: get(n, "name"),
      purpose: get(n, "purpose"),
      vlan: truthy(get(n, "vlan_enabled")) ? get(n, "vlan") : null,
      subnet: get(n, "ip_subnet"),
      dhcp: truthy(get(n, "dhcpd_enabled"))
        ? `${pystr(get(n, "dhcpd_start"))} - ${pystr(get(n, "dhcpd_stop"))}` : null,
      domain: or(get(n, "domain_name"), null),
      igmp_snooping: get(n, "igmp_snooping"),
      enabled: get(n, "enabled", true),
    }));

    // Devices first, so port profiles can list where they are used.
    const devices = [];
    const usedOn = new Map();  // portconf id -> Map(device name -> [port idx])
    for (const d of devicesRaw) {
      const lan = lanIds(d);
      const overrides = new Map(get(d, "port_overrides", []).map(o => [get(o, "port_idx"), o]));
      const table = new Map(get(d, "port_table", []).map(p => [get(p, "port_idx"), p]));
      const idxs = [...new Set([...table.keys(), ...overrides.keys()])]
        .filter(i => i !== null && i !== undefined).sort((a, b) => a - b);
      const ports = [];
      // port_table lists every physical port; overrides only list changed ones.
      for (const idx of idxs) {
        const o = mapGet(overrides, idx, {});
        const phys = mapGet(table, idx, {});
        const entry = {
          port: idx,
          name: or(get(o, "name"), get(phys, "name"), `Port ${idx}`),
          media: get(phys, "media"),
          poe_capable: get(phys, "port_poe"),
        };
        if (truthy(get(o, "portconf_id"))) {
          const pid = o.portconf_id;
          const prof = mapGet(profiles, pid, {});
          entry.profile = get(prof, "name", pid);
          entry.vlans = effectiveVlans(prof, lan, netName);
          entry.settings = portSettings(prof);
          if (!usedOn.has(pid)) usedOn.set(pid, new Map());
          const dn = or(get(d, "name"), get(d, "mac"));
          const m = usedOn.get(pid);
          if (!m.has(dn)) m.set(dn, []);
          m.get(dn).push(idx);
        } else if (truthy(o)) {
          entry.profile = "(custom)";
          entry.vlans = effectiveVlans(o, lan, netName);
          entry.settings = portSettings(o);
        } else {
          entry.profile = "(controller default)";
        }
        if (truthy(get(o, "poe_mode"))) {
          if (!entry.settings) entry.settings = {};
          entry.settings.poe_mode = o.poe_mode;
        }
        ports.push(dropNulls(entry));
      }
      devices.push({
        site: siteOf(d),
        name: get(d, "name"),
        model: get(d, "model"),
        type: get(d, "type"),
        mac: get(d, "mac"),
        ip: get(d, "ip"),
        serial: get(d, "serial"),
        firmware: get(d, "version"),
        adopted: get(d, "adopted"),
        ports,
      });
    }

    const portProfiles = [...profiles].map(([pid, p]) => ({
      site: siteOf(p),
      name: get(p, "name"),
      vlans: effectiveVlans(p, lanIds(p), netName),
      settings: portSettings(p),
      used_on: Object.fromEntries([...mapGet(usedOn, pid, new Map())]
        .map(([dev, ix]) => [pystr(dev), ranges(ix)])),
    }));

    // Network Lists (UI name) are stored as firewall groups.
    const networkLists = C("firewallgroup").map(g => ({
      site: siteOf(g),
      name: get(g, "name"),
      type: get(g, "group_type"),
      members: get(g, "group_members", []),
    }));

    const apGroupDocs = C("apgroup");
    const apGroupName = new Map(apGroupDocs.map(g => [g._id, get(g, "name")]));
    const allAps = devicesRaw.filter(d => get(d, "type") === "uap")
      .map(d => or(get(d, "name"), get(d, "mac")));

    const wlans = [];
    const ssidsByGroup = new Map();
    for (const w of C("wlanconf")) {
      const net = mapGet(netName, get(w, "networkconf_id", ""), get(w, "networkconf_id"));
      const groupIds = get(w, "ap_group_ids", []);
      for (const gid of groupIds) {
        if (!ssidsByGroup.has(gid)) ssidsByGroup.set(gid, []);
        ssidsByGroup.get(gid).push(get(w, "name"));
      }
      wlans.push({
        site: siteOf(w),
        ssid: get(w, "name"),
        enabled: get(w, "enabled"),
        network: net,
        vlan: mapGet(netVlan, net),
        security: get(w, "security"),
        wpa_mode: get(w, "wpa_mode"),
        wpa3: get(w, "wpa3_support"),
        wpa3_transition: get(w, "wpa3_transition"),
        pmf_mode: get(w, "pmf_mode"),
        bands: get(w, "wlan_bands"),
        hidden: get(w, "hide_ssid"),
        guest: get(w, "is_guest"),
        l2_isolation: get(w, "l2_isolation"),
        fast_roaming: get(w, "fast_roaming_enabled"),
        mac_filter: truthy(get(w, "mac_filter_enabled"))
          ? `${pystr(get(w, "mac_filter_policy", "allow"))} (${get(w, "mac_filter_list", []).length})`
          : null,
        ap_group_mode: get(w, "ap_group_mode"),
        ap_groups: groupIds.map(g => mapGet(apGroupName, g, g)),
        user_group: mapGet(userGroups, get(w, "usergroup_id", ""), get(w, "usergroup_id")),
        // Hidden system SSIDs (e.g. wireless-uplink "element-*") lack networkconf_id.
        system: !hasOwn(w, "networkconf_id"),
      });
    }

    const apGroups = apGroupDocs.map(g => {
      const macs = get(g, "device_macs", []);
      const members = get(g, "attr_hidden_id") === "default" && !truthy(macs)
        ? allAps  // the built-in "All APs" group has no explicit member list
        : macs.map(m => or(get(mapGet(devByMac, m) || {}, "name"), m));
      return {
        site: siteOf(g),
        name: get(g, "name"),
        builtin: truthy(get(g, "attr_no_delete")),
        aps: members,
        ssids: mapGet(ssidsByGroup, g._id, []),
      };
    });

    return {
      backup: meta,
      sites: [...sites.values()].filter(truthy),
      networks,
      port_profiles: portProfiles,
      network_lists: networkLists,
      wlans,
      ap_groups: apGroups,
      devices,
      collection_counts: Object.fromEntries([...colls].filter(([, v]) => v.length)
        .map(([k, v]) => [k, v.length])),
    };
  }

  /**
   * Read a .unf backup and return its summary (secrets are never in the summary).
   * @param {ArrayBuffer} buf Raw .unf file contents.
   * @param {string} fileName Shown in the report header.
   */
  async function summarizeUnf(buf, fileName) {
    const entries = await readZipEntries(await decryptUnf(buf));
    if (!entries.has("db.gz")) {
      throw new Error(`db.gz not found in backup (entries: ${[...entries.keys()].sort().join(", ")})`);
    }
    const colls = parseDbDump(await decompress(entries.get("db.gz"), "gzip"));
    const txt = n => (entries.has(n) ? utf8.decode(entries.get(n)).trim() : "");
    const meta = { file: fileName, version: txt("version"), timestamp: txt("timestamp"),
                   format: txt("format") };
    if (/^\d+$/.test(meta.timestamp)) meta.timestamp = isoFromMs(Number(meta.timestamp) );
    const red = new Map([...colls].map(([k, v]) => [k, redact(v)]));
    return buildSummary(red, meta);
  }

  return { summarizeUnf, decryptUnf, readZipEntries, parseDbDump, buildSummary, redact };
})();
if (typeof module === "object" && module.exports) module.exports = UnfCore;
