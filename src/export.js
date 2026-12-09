/* unisense LLM export: secret scrub, optional identity masking, Markdown and JSON output, and the
   export dialog. Shared by the pfSense page, the UniFi page and the shell (inlined by build.py).
   The pfSense extractor (DOM -> data) is in pfsense-export.js; this file only handles plain data,
   so the shell can build the combined report from the data both tools hand it. */
"use strict";
const Export = (() => {
  const FORMAT = "unisense-llm-export";
  const FORMAT_VERSION = 1;
  const REDACTED = "[redacted]";

  /* ================= safety net: runs on every export, after the allowlist extractors ===========
     The extractors read only known, non-secret fields. This pass catches what they might still
     let through: a value under a secret-looking key, or a value that looks like key material. */
  const SECRET_KEY = new RegExp([
    "(^|[_-])(key|prv|psk|tls|pin)$", "pass(word|wd|phrase)?$", "secret\\d*$", "bindpw$",
    "hash$", "token$", "community$", "apikey$", "privatekey$", "presharedkey$", "shared_?key$",
  ].join("|"), "i");
  const SECRET_VALUE = [
    /-----BEGIN [A-Z0-9 ]+-----/,                                      // PEM keys and certificates
    /^\$(1|2[abxy]?|5|6|7|y|argon2(id|i|d)?|scrypt|pbkdf2[^$]*)\$/i,  // crypt-style password hashes
    /^[A-Za-z0-9+/]{40,}={0,2}$/,                                     // long base64 blob (keys, certs)
    /^[0-9a-f]{32,}$/i,                                               // hex digest or raw key
  ];
  /* Credentials inside URLs (alias URL tables, update URLs): user:pass@ and query strings. */
  const scrubUrls = s => s
    .replace(/(\b[a-z][a-z0-9+.-]*:\/\/)[^/\s@]+@/gi, `$1${REDACTED}@`)
    .replace(/(\b[a-z][a-z0-9+.-]*:\/\/[^\s?#]+)\?[^\s#]*/gi, `$1?${REDACTED}`);

  /** Copy `obj` with secrets replaced. Returns { value, count } (count = values replaced). */
  function scrub(obj) {
    let count = 0;
    const walk = (v, key) => {
      if (Array.isArray(v)) return v.map(x => walk(x, key));
      if (v !== null && typeof v === "object") {
        const out = {};
        for (const [k, x] of Object.entries(v)) out[k] = walk(x, k);
        return out;
      }
      if (typeof v !== "string" || v === "") return v;
      if ((key && SECRET_KEY.test(key)) || SECRET_VALUE.some(re => re.test(v.trim()))) {
        count++;
        return REDACTED;
      }
      const u = scrubUrls(v);
      if (u !== v) count++;
      return u;
    };
    return { value: walk(obj, ""), count };
  }

  /* ================= identity masking (optional) =================
     Same value -> same placeholder within one export, so the LLM can still see that two
     places refer to one address. The mapping is never written to the export. */
  const INTERNAL_TLDS = new Set(["local", "lan", "internal", "localdomain", "intranet", "corp",
                                 "home", "private", "test", "invalid", "example"]);
  function isPublicV4(ip) {
    const o = ip.split(".").map(Number);
    if (o.length !== 4 || o.some(n => !(n >= 0 && n <= 255))) return false;
    const [a, b, c] = o;
    if (a === 10 || a === 127 || a === 0 || a >= 224) return false;     // private, loopback, multicast, masks
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 169 && b === 254) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;                // carrier-grade NAT
    if (a === 192 && b === 0 && c === 2) return false;                 // documentation ranges
    if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false;
    if (a === 203 && b === 0 && c === 113) return false;
    return true;
  }
  /** "a.b.example.com" -> "example.com"; null for single labels and internal-only names. */
  function registrable(domain) {
    const labels = String(domain || "").toLowerCase().replace(/\.$/, "").split(".").filter(Boolean);
    if (labels.length < 2 || !labels.every(l => /^[a-z0-9-]+$/.test(l))) return null;
    if (labels.slice(-2).join(".") === "home.arpa") return labels.length > 2 ? labels.slice(-3).join(".") : null;
    // Two-letter country code with a short second level (co.uk, com.au): keep three labels.
    const n = /^[a-z]{2}$/.test(labels.at(-1)) && labels.at(-2).length <= 3 && labels.length > 2 ? 3 : 2;
    return labels.slice(-n).join(".");
  }
  const reEsc = s => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

  function makeMasker(domains) {
    const maps = { ip: new Map(), ip6: new Map(), mac: new Map(), serial: new Map(), domain: new Map() };
    const token = (kind, prefix, key) => {
      const m = maps[kind];
      const k = key.toLowerCase();
      if (!m.has(k)) m.set(k, `${prefix}${m.size + 1}`);
      return m.get(k);
    };
    // Longest first, so "a.example.com" is replaced before a shorter overlap could split it.
    const regs = [...new Set(domains.map(registrable).filter(Boolean))].sort((a, b) => b.length - a.length);
    for (const r of regs) {
      const tld = r.split(".").at(-1);
      maps.domain.set(r, `domain${maps.domain.size + 1}.${INTERNAL_TLDS.has(tld) ? tld : "example"}`);
    }
    const domRe = regs.length ? new RegExp(`(^|[^a-z0-9])(${regs.map(reEsc).join("|")})(?![a-z0-9])`, "gi") : null;
    const MAC = /\b[0-9a-f]{2}([:-])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}\b/gi;
    const V6 = /(?<![0-9a-z:])(?:[0-9a-f]{1,4}:){1,7}(?::|[0-9a-f]{1,4})(?::[0-9a-f]{1,4})*(?![0-9a-z:])/gi;
    const V4 = /(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.]*\d)/g;
    const str = (s, key) => {
      if (key === "serial" && s) return token("serial", "SERIAL_", s);
      let out = s.replace(MAC, m => token("mac", "MAC_", m.replace(/-/g, ":")));
      out = out.replace(V6, m => {
        const colons = (m.match(/:/g) || []).length;
        // Global unicast is 2000::/3. Needs 3+ colons, so times like 12:30:00 are left alone.
        return colons >= 3 && /^[23]/.test(m) ? token("ip6", "PUBLIC_IPV6_", m) : m;
      });
      out = out.replace(V4, m => (isPublicV4(m) ? token("ip", "PUBLIC_IP_", m) : m));
      if (domRe) out = out.replace(domRe, (m, pre, d) => pre + maps.domain.get(d.toLowerCase()));
      return out;
    };
    const walk = (v, key) => {
      if (Array.isArray(v)) return v.map(x => walk(x, key));
      if (v !== null && typeof v === "object") {
        const out = {};
        for (const [k, x] of Object.entries(v)) out[k] = walk(x, k);
        return out;
      }
      return typeof v === "string" ? str(v, key) : v;
    };
    return {
      apply: obj => walk(obj, ""),
      counts: () => ({ public_ipv4: maps.ip.size, public_ipv6: maps.ip6.size, mac: maps.mac.size,
                       serial: maps.serial.size, domain: maps.domain.size }),
    };
  }
  /** Every value stored under a key named domain / hostname, anywhere in the data. */
  function collectDomains(obj, out = []) {
    if (Array.isArray(obj)) obj.forEach(x => collectDomains(x, out));
    else if (obj && typeof obj === "object") {
      for (const [k, v] of Object.entries(obj)) {
        if (/^(domain|fqdn|tls_hostname)$/.test(k) && typeof v === "string") out.push(v);
        else collectDomains(v, out);
      }
    }
    return out;
  }

  /* ================= Markdown helpers ================= */
  const H = (lvl, t) => `${"#".repeat(Math.min(lvl, 6))} ${t}`;
  const NONE = "_None configured._";
  const fmt = v => {
    if (v === null || v === undefined || v === "") return "—";
    if (Array.isArray(v)) return v.length ? v.map(fmt).join(", ") : "—";
    if (typeof v === "boolean") return v ? "yes" : "no";
    if (typeof v === "object") return Object.entries(v).map(([k, x]) => `${k}: ${fmt(x)}`).join("; ");
    return String(v);
  };
  const cell = v => fmt(v).replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
  /** cols: [[header, row => value], ...]. Empty rows give the "None" line. */
  function table(cols, rows, none = NONE) {
    if (!rows || !rows.length) return [none, ""];
    return [`| ${cols.map(c => c[0]).join(" | ")} |`, `|${cols.map(() => "---").join("|")}|`,
            ...rows.map(r => `| ${cols.map(c => cell(c[1](r))).join(" | ")} |`), ""];
  }
  const kv = pairs => [...pairs.map(([k, v]) => `- **${k}:** ${fmt(v)}`), ""];
  const flags = pairs => pairs.filter(([, on]) => on).map(([l]) => l).join(", ") || "";

  /* ================= pfSense Markdown ================= */
  const PF_RENDER = {
    system: (d, L) => [H(L, "System"), ...kv([
      ["Hostname", d.hostname], ["Domain", d.domain], ["DNS servers", d.dns_servers],
      ["Allow DNS server list to be overridden by DHCP/PPP on WAN", d.dns_allow_override],
      ["Timezone", d.timezone], ["Time servers", d.time_servers], ["IPv6 allowed", d.ipv6_allowed],
    ])],
    interfaces: (d, L) => [
      H(L, "Interfaces"),
      ...table([["Name", r => r.name], ["ID", r => r.id], ["Physical", r => r.physical],
        ["VLAN", r => r.vlan_tag], ["Enabled", r => r.enabled], ["IPv4", r => r.ipv4],
        ["IPv4 network", r => r.ipv4_network], ["IPv6", r => r.ipv6], ["Gateway", r => r.gateway],
        ["Gateway v6", r => r.gateway_v6], ["Block private", r => r.block_private],
        ["Block bogons", r => r.block_bogons], ["MTU", r => r.mtu], ["Spoof MAC", r => r.spoof_mac]],
      d.interfaces),
      H(L + 1, "VLANs"),
      ...table([["Parent", r => r.parent], ["Tag", r => r.tag], ["Priority (PCP)", r => r.pcp],
        ["VLAN interface", r => r.vlan_interface], ["Assigned to", r => r.assigned_to],
        ["Description", r => r.description]], d.vlans),
      ...(d.laggs.length ? [H(L + 1, "LAGG"), ...table([["Name", r => r.name],
        ["Members", r => r.members], ["Protocol", r => r.protocol], ["Description", r => r.description]], d.laggs)] : []),
      ...(d.bridges.length ? [H(L + 1, "Bridges"), ...table([["Name", r => r.name],
        ["Members", r => r.members], ["Description", r => r.description]], d.bridges)] : []),
      ...(d.virtual_ips.length ? [H(L + 1, "Virtual IPs"), ...table([["Mode", r => r.mode],
        ["Interface", r => r.interface], ["Address", r => r.address], ["Description", r => r.description]],
      d.virtual_ips)] : []),
    ],
    routing: (d, L) => [
      H(L, "Routing"),
      ...kv([["Default gateway IPv4", d.default_gateway_v4 || "automatic"],
             ["Default gateway IPv6", d.default_gateway_v6 || "automatic"]]),
      H(L + 1, "Gateways"),
      ...table([["Name", r => r.name], ["Interface", r => r.interface], ["Address", r => r.address],
        ["IP", r => r.ip_version], ["Monitor IP", r => r.monitor], ["Monitoring off", r => r.monitoring_disabled],
        ["Weight", r => r.weight], ["Description", r => r.description]], d.gateways),
      H(L + 1, "Gateway groups"),
      ...table([["Name", r => r.name],
        ["Members", r => r.members.map(m => `${m.gateway} (tier ${m.tier})`)],
        ["Trigger", r => r.trigger], ["Description", r => r.description]], d.gateway_groups),
      H(L + 1, "Static routes"),
      ...table([["Network", r => r.network], ["Gateway", r => r.gateway], ["Disabled", r => r.disabled],
        ["Description", r => r.description]], d.static_routes),
    ],
    firewall: (d, L) => [
      H(L, "Firewall rules"),
      "Rules are checked from top to bottom and the first match wins (floating rules marked " +
      "\"quick\" are checked first). A packet that matches no rule is blocked. " +
      "Disabled rules are listed but have no effect.", "",
      ...(d.length ? d.flatMap(g => [
        H(L + 1, `${g.interface} (${g.rules.length} rule${g.rules.length !== 1 ? "s" : ""})`),
        ...table([["#", r => r.n], ["Action", r => r.action],
          ...(g.floating ? [["Interfaces", r => r.interfaces], ["Direction", r => r.direction]] : []),
          ["IP", r => r.ip_version], ["Proto", r => r.protocol],
          ["Source", r => r.source], ["Src port", r => r.source_port],
          ["Destination", r => r.destination], ["Dst port", r => r.destination_port],
          ["Gateway", r => r.gateway],
          ["Flags", r => flags([["DISABLED", r.disabled], ["quick", r.quick], ["log", r.log],
            [`schedule ${r.schedule}`, r.schedule]])],
          ["Description", r => r.description]], g.rules),
      ]) : [NONE, ""]),
    ],
    nat: (d, L) => [
      H(L, "NAT"),
      H(L + 1, "Port forwards"),
      ...table([["Interface", r => r.interface], ["Proto", r => r.protocol], ["Source", r => r.source],
        ["Src port", r => r.source_port], ["Destination", r => r.destination],
        ["Dst port", r => r.destination_port], ["Redirect to", r => r.target],
        ["Redirect port", r => r.target_port], ["Filter rule", r => r.filter_rule],
        ["Flags", r => flags([["DISABLED", r.disabled], ["no RDR", r.no_rdr]])],
        ["Description", r => r.description]], d.port_forwards),
      H(L + 1, `Outbound NAT (mode: ${d.outbound.mode})`),
      ...table([["Interface", r => r.interface], ["Proto", r => r.protocol], ["Source", r => r.source],
        ["Src port", r => r.source_port], ["Destination", r => r.destination],
        ["Dst port", r => r.destination_port], ["Translation", r => r.translation],
        ["Flags", r => flags([["DISABLED", r.disabled], ["do not NAT", r.no_nat], ["static port", r.static_port]])],
        ["Description", r => r.description]], d.outbound.rules,
      d.outbound.mode === "automatic" ? "_No manual rules. Automatic mode makes the rules._" : NONE),
      ...(d.one_to_one.length ? [H(L + 1, "1:1 NAT"), ...table([["Interface", r => r.interface],
        ["External", r => r.external], ["Internal", r => r.internal], ["Destination", r => r.destination],
        ["Disabled", r => r.disabled], ["Description", r => r.description]], d.one_to_one)] : []),
    ],
    aliases: (d, L) => [
      H(L, "Aliases"),
      ...table([["Name", r => r.name], ["Type", r => r.type],
        ["Entries", r => r.entries.map(e => (e.description ? `${e.value} (${e.description})` : e.value))],
        ["Description", r => r.description]], d),
    ],
    dhcp: (d, L) => [
      H(L, "DHCP server"),
      ...(d.length ? d.flatMap(s => [
        H(L + 1, s.interface),
        ...kv([["Enabled", s.enabled], ["Range", s.range_from || s.range_to ? `${s.range_from} - ${s.range_to}` : null],
          ["Gateway", s.gateway || "interface address"], ["DNS servers", s.dns_servers || "default"],
          ["Domain", s.domain], ["Lease time default / max (s)", `${s.default_lease || "default"} / ${s.max_lease || "default"}`],
          ["Deny unknown clients", s.deny_unknown], ["Failover peer", s.failover_peer]]),
        ...(s.static_mappings.length ? table([["MAC", r => r.mac], ["IP", r => r.ip],
          ["Hostname", r => r.hostname], ["Description", r => r.description]], s.static_mappings) : []),
      ]) : [NONE, ""]),
    ],
    dns: (d, L) => [
      H(L, "DNS Resolver (Unbound)"),
      ...(d.configured ? [
        ...kv([["Enabled", d.enabled], ["Port", d.port || "53"], ["Listen interfaces", d.interfaces || "all"],
          ["Outgoing interfaces", d.outgoing_interfaces || "all"], ["DNSSEC", d.dnssec],
          ["Forwarding mode", d.forwarding], ["Register DHCP leases", d.register_dhcp],
          ["Register DHCP static mappings", d.register_dhcp_static],
          ["DNS Forwarder (dnsmasq) enabled", d.forwarder_enabled]]),
        H(L + 1, "Host overrides"),
        ...table([["Host", r => r.host], ["Domain", r => r.domain], ["IPs", r => r.ips],
          ["Other names", r => r.aliases], ["Description", r => r.description]], d.host_overrides),
        H(L + 1, "Domain overrides"),
        ...table([["Domain", r => r.domain], ["Servers", r => r.servers], ["TLS upstream", r => r.tls_upstream],
          ["Description", r => r.description]], d.domain_overrides),
        H(L + 1, "Access lists"),
        ...table([["Name", r => r.name], ["Action", r => r.action], ["Networks", r => r.networks],
          ["Description", r => r.description]], d.access_lists,
        "_None. pfSense allows its local networks automatically unless that is turned off._"),
      ] : ["_The DNS Resolver is not configured._", ""]),
    ],
    vpn: (d, L) => [
      H(L, "VPN"),
      "Keys, certificates and passwords are not included.", "",
      H(L + 1, "OpenVPN servers"),
      ...table([["Description", r => r.description], ["Mode", r => r.mode], ["Proto", r => r.protocol],
        ["Interface", r => r.interface], ["Port", r => r.local_port], ["Tunnel network", r => r.tunnel_network],
        ["Tunnel v6", r => r.tunnel_network_v6], ["Local networks", r => r.local_networks],
        ["Remote networks", r => r.remote_networks], ["Redirect gateway", r => r.redirect_gateway],
        ["DNS servers", r => r.dns_servers], ["Disabled", r => r.disabled]], d.openvpn_servers),
      ...(d.openvpn_clients.length ? [H(L + 1, "OpenVPN clients"), ...table([["Description", r => r.description],
        ["Mode", r => r.mode], ["Proto", r => r.protocol], ["Interface", r => r.interface],
        ["Server", r => r.server], ["Tunnel network", r => r.tunnel_network],
        ["Remote networks", r => r.remote_networks], ["Disabled", r => r.disabled]], d.openvpn_clients)] : []),
      ...(d.openvpn_client_overrides.length ? [H(L + 1, "OpenVPN client-specific overrides"),
        ...table([["Common name", r => r.common_name], ["Tunnel network", r => r.tunnel_network],
          ["Local networks", r => r.local_networks], ["Remote networks", r => r.remote_networks],
          ["Disabled", r => r.disabled], ["Description", r => r.description]], d.openvpn_client_overrides)] : []),
      H(L + 1, "WireGuard"),
      ...(d.wireguard.length ? d.wireguard.flatMap(t => [
        `**Tunnel ${t.name}** (${t.description || "no description"}): enabled ${fmt(t.enabled)}, ` +
        `listen port ${fmt(t.listen_port)}, addresses ${fmt(t.addresses)}`, "",
        ...table([["Peer", r => r.description], ["Enabled", r => r.enabled], ["Endpoint", r => r.endpoint || "dynamic"],
          ["Port", r => r.port], ["Keepalive", r => r.keepalive], ["Allowed IPs", r => r.allowed_ips]], t.peers,
        "_No peers._"),
      ]) : [NONE, ""]),
      H(L + 1, "IPsec"),
      ...(d.ipsec.length ? d.ipsec.flatMap(p => [
        `**${p.description || `Tunnel ${p.ike_id}`}**: ${p.ike_version}, ${p.protocol || ""} on ${p.interface}, ` +
        `remote gateway ${p.remote_gateway}, auth ${p.auth_method}${p.disabled ? ", DISABLED" : ""}`, "",
        ...table([["Phase 2", r => r.description], ["Mode", r => r.mode], ["Local", r => r.local],
          ["NAT/BINAT", r => r.nat_local], ["Remote", r => r.remote], ["Disabled", r => r.disabled]], p.phase2,
        "_No phase 2 entries._"),
      ]) : [NONE, ""]),
    ],
  };

  /* ================= UniFi data and Markdown ================= */
  const UF_SECTIONS = [
    { id: "networks", label: "Networks and VLANs", tags: ["net"] },
    { id: "wlans", label: "Wi-Fi networks and AP groups", tags: ["net"] },
    { id: "port_profiles", label: "Switch port profiles", tags: ["net"] },
    { id: "devices", label: "Devices and switch ports", tags: ["net"] },
    { id: "network_lists", label: "Network lists (firewall groups)", tags: ["fw"] },
  ];
  /** UniFi summary (secrets already removed by unifi-core) -> export data. */
  function unifiData(S) {
    const B = S.backup || {};
    const vl = v => (v ? { native: v.native, tagged: v.tagged, voice: v.voice } : null);
    return {
      tool: "unifi",
      meta: { product: "UniFi Network", controller_version: B.version || null,
              backup_time: B.timestamp || null, source_file: B.file || null, sites: S.sites },
      sections: {
        networks: S.networks.map(n => ({ site: n.site, name: n.name, purpose: n.purpose, vlan: n.vlan,
          subnet: n.subnet, dhcp_range: n.dhcp, domain: n.domain, igmp_snooping: n.igmp_snooping,
          enabled: n.enabled })),
        wlans: {
          ssids: S.wlans.filter(w => !w.system).map(w => ({ site: w.site, ssid: w.ssid, enabled: w.enabled,
            network: w.network, vlan: w.vlan, security: w.security, wpa_mode: w.wpa_mode, wpa3: w.wpa3,
            wpa3_transition: w.wpa3_transition, pmf_mode: w.pmf_mode, bands: w.bands, hidden: w.hidden,
            guest: w.guest, client_isolation: w.l2_isolation, fast_roaming: w.fast_roaming,
            mac_filter: w.mac_filter, ap_groups: w.ap_groups, user_group: w.user_group })),
          ap_groups: S.ap_groups.map(g => ({ site: g.site, name: g.name, aps: g.aps, ssids: g.ssids })),
        },
        port_profiles: S.port_profiles.map(p => ({ site: p.site, name: p.name, vlans: vl(p.vlans),
          settings: p.settings, used_on: p.used_on })),
        devices: S.devices.map(d => ({ site: d.site, name: d.name, model: d.model, type: d.type, mac: d.mac,
          ip: d.ip, serial: d.serial, firmware: d.firmware, adopted: d.adopted,
          ports: d.ports.map(p => ({ port: p.port, name: p.name, media: p.media, profile: p.profile,
            vlans: vl(p.vlans), settings: p.settings })) })),
        network_lists: S.network_lists.map(g => ({ site: g.site, name: g.name, type: g.type, members: g.members })),
      },
    };
  }
  const UF_RENDER = {
    networks: (d, L) => [H(L, "Networks"),
      ...table([["Site", r => r.site], ["Name", r => r.name], ["Purpose", r => r.purpose],
        ["VLAN", r => r.vlan ?? "untagged"], ["Subnet (gateway/prefix)", r => r.subnet],
        ["DHCP range", r => r.dhcp_range], ["Domain", r => r.domain], ["Enabled", r => r.enabled]], d)],
    wlans: (d, L) => [H(L, "Wi-Fi networks"),
      ...table([["Site", r => r.site], ["SSID", r => r.ssid], ["Enabled", r => r.enabled],
        ["Network", r => r.network], ["VLAN", r => r.vlan ?? "untagged"], ["Security", r => r.security],
        ["WPA", r => r.wpa_mode], ["WPA3", r => r.wpa3], ["PMF", r => r.pmf_mode], ["Bands", r => r.bands],
        ["Hidden", r => r.hidden], ["Guest", r => r.guest], ["Client isolation", r => r.client_isolation],
        ["AP groups", r => r.ap_groups]], d.ssids),
      H(L + 1, "AP groups"),
      ...table([["Name", r => r.name], ["APs", r => r.aps], ["SSIDs", r => r.ssids]], d.ap_groups)],
    port_profiles: (d, L) => [H(L, "Switch port profiles"),
      ...table([["Site", r => r.site], ["Name", r => r.name], ["Native", r => r.vlans && r.vlans.native],
        ["Tagged", r => r.vlans && r.vlans.tagged], ["Voice", r => r.vlans && r.vlans.voice],
        ["Settings", r => r.settings], ["Used on", r => r.used_on]], d)],
    devices: (d, L) => [H(L, "Devices"),
      ...table([["Site", r => r.site], ["Name", r => r.name], ["Model", r => r.model], ["Type", r => r.type],
        ["IP", r => r.ip], ["MAC", r => r.mac], ["Serial", r => r.serial], ["Firmware", r => r.firmware],
        ["Adopted", r => r.adopted]], d),
      ...d.filter(dev => dev.ports.some(p => p.profile !== "(controller default)")).flatMap(dev => [
        H(L + 1, `${dev.name || dev.mac}: ports with a set profile`),
        "Ports not listed have no profile or override set, so they use the controller default.", "",
        ...table([["Port", r => r.port], ["Name", r => r.name], ["Media", r => r.media], ["Profile", r => r.profile],
          ["Native", r => r.vlans && r.vlans.native], ["Tagged", r => r.vlans && r.vlans.tagged],
          ["Voice", r => r.vlans && r.vlans.voice], ["Settings", r => r.settings]],
        dev.ports.filter(p => p.profile !== "(controller default)")),
      ])],
    network_lists: (d, L) => [H(L, "Network lists (firewall groups)"),
      ...table([["Site", r => r.site], ["Name", r => r.name], ["Type", r => r.type], ["Members", r => r.members]], d)],
  };

  /* ================= cross-reference: UniFi networks against pfSense interfaces ================= */
  const v4ToInt = ip => ip.split(".").reduce((a, o) => (a << 8) + Number(o), 0) >>> 0;
  const intToV4 = n => [24, 16, 8, 0].map(s => (n >>> s) & 255).join(".");
  /** "10.1.2.1/24" -> "10.1.2.0/24"; null if it is not an IPv4 CIDR. */
  function netOf(cidr) {
    const m = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(String(cidr || "").trim());
    if (!m) return null;
    const bits = Number(m[2]);
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return `${intToV4(v4ToInt(m[1]) & mask)}/${bits}`;
  }
  const UNIFI_GATEWAYS = new Set(["ugw", "udm", "uxg"]);

  /** Both arguments are full (unselected) export data. Returns plain rows plus notes. */
  function crossReference(pf, uf) {
    const pfIfs = pf.sections.interfaces.interfaces;
    const dhcpOn = new Set(pf.sections.dhcp.filter(s => s.enabled).map(s => s.interface_id));
    // WAN-like: has an upstream gateway or gets its address from the provider.
    const isWan = i => !!i.gateway || /^(dhcp|pppoe|pptp|l2tp)$/i.test(i.ipv4 || "");
    const pfNets = pfIfs.filter(i => !isWan(i)).map(i => ({
      label: `${i.name} (${i.id})`, vlan: i.vlan_tag, net: netOf(i.ipv4_network), dhcp: dhcpOn.has(i.id),
      enabled: i.enabled, used: false }));
    // VLANs that exist on pfSense but are not assigned to an interface.
    for (const v of pf.sections.interfaces.vlans) {
      if (!v.assigned_to) pfNets.push({ label: `${v.vlan_interface} (not assigned)`, vlan: v.tag, net: null,
                                        dhcp: false, enabled: false, used: false });
    }
    const ufGateway = uf.sections.devices.some(d => UNIFI_GATEWAYS.has(d.type));
    const ufNets = uf.sections.networks.filter(n => !/^(wan|remote-user-vpn|site-vpn|vpn-client)$/.test(n.purpose || ""));

    const rows = ufNets.map(n => {
      const ufNet = netOf(n.subnet);
      const byVlan = n.vlan != null ? pfNets.filter(p => String(p.vlan) === String(n.vlan)) : [];
      const bySubnet = ufNet ? pfNets.filter(p => p.net === ufNet) : [];
      let pfm = null, status, note = "";
      if (n.vlan != null && byVlan.length) {
        pfm = byVlan.find(p => p.net) || byVlan[0];
        if (!ufNet) status = "match (VLAN only in UniFi, pfSense routes it)";
        else if (!pfm.net) { status = "check: pfSense has this VLAN but no IPv4 subnet on it"; }
        else if (pfm.net === ufNet) status = "match";
        else status = "MISMATCH: same VLAN, different subnet";
      } else if (bySubnet.length) {
        pfm = bySubnet[0];
        status = n.vlan == null && pfm.vlan == null ? "match (untagged)"
          : "MISMATCH: same subnet, different VLAN";
      } else {
        status = n.vlan == null ? "only in UniFi (untagged, no matching pfSense subnet)" : "only in UniFi";
      }
      if (pfm) pfm.used = true;
      if (pfm && pfm.enabled === false && pfm.net) note = "pfSense interface is disabled. ";
      if (ufGateway && n.dhcp_range && pfm && pfm.dhcp) note += "DHCP is on in both UniFi and pfSense; only one should serve this network.";
      return { vlan: n.vlan ?? "untagged", unifi_network: n.name, unifi_purpose: n.purpose,
               unifi_subnet: n.subnet, pfsense_interface: pfm ? pfm.label : null,
               pfsense_subnet: pfm ? pfm.net : null, pfsense_dhcp: pfm ? pfm.dhcp : null,
               status, note: note.trim() || null };
    });
    for (const p of pfNets.filter(x => !x.used)) {
      rows.push({ vlan: p.vlan ?? "untagged", unifi_network: null, unifi_purpose: null, unifi_subnet: null,
                  pfsense_interface: p.label, pfsense_subnet: p.net, pfsense_dhcp: p.dhcp,
                  status: "only in pfSense", note: null });
    }
    const label = new Map(rows.filter(r => r.unifi_network).map(r => [r.unifi_network, r]));
    const wifi = uf.sections.wlans.ssids.map(w => {
      const r = label.get(w.network);
      return { ssid: w.ssid, enabled: w.enabled, unifi_network: w.network, vlan: w.vlan ?? "untagged",
               pfsense_interface: r ? r.pfsense_interface : null, pfsense_subnet: r ? r.pfsense_subnet : null };
    });
    const notes = [
      ufGateway ? "UniFi has a gateway device in this backup, so UniFi DHCP and routing settings are active."
        : "UniFi has no gateway device in this backup. pfSense routes, so UniFi subnet and DHCP settings have no effect.",
      "WAN-type pfSense interfaces (with an upstream gateway or a DHCP/PPPoE address) are left out.",
    ];
    return { notes, networks: rows, wifi };
  }
  const xrefMd = (x, L) => [
    H(L, "Cross-reference: UniFi networks to pfSense interfaces"),
    "Matched by VLAN ID first, then by IPv4 subnet. A UniFi subnet is stored as gateway/prefix; " +
    "it is compared as a network address.", "",
    ...x.notes.map(n => `- ${n}`), "",
    ...table([["VLAN", r => r.vlan], ["UniFi network", r => r.unifi_network], ["UniFi purpose", r => r.unifi_purpose],
      ["UniFi subnet", r => r.unifi_subnet], ["pfSense interface", r => r.pfsense_interface],
      ["pfSense subnet", r => r.pfsense_subnet], ["pfSense DHCP", r => r.pfsense_dhcp],
      ["Status", r => r.status], ["Note", r => r.note]], x.networks),
    H(L + 1, "Wi-Fi networks to pfSense interfaces"),
    ...table([["SSID", r => r.ssid], ["Enabled", r => r.enabled], ["UniFi network", r => r.unifi_network],
      ["VLAN", r => r.vlan], ["pfSense interface", r => r.pfsense_interface],
      ["pfSense subnet", r => r.pfsense_subnet]], x.wifi),
  ];

  /* ================= assembling one export ================= */
  const TOOL = {
    pfsense: { name: "pfSense", render: PF_RENDER,
      title: m => `pfSense configuration: ${m.fqdn}` },
    unifi: { name: "UniFi", render: UF_RENDER,
      title: m => `UniFi Network configuration: ${(m.sites || []).join(", ") || m.source_file || "controller"}` },
  };
  const pick = (raw, ids) => ({ ...raw, sections: Object.fromEntries(
    Object.entries(raw.sections).filter(([k]) => ids.has(k))) });
  const metaLines = m => {
    if (m.product === "UniFi Network") {
      return kv([["Controller version", m.controller_version], ["Backup time", m.backup_time],
                 ["Sites", m.sites], ["Source file", m.source_file]]);
    }
    return kv([["Hostname", m.fqdn], ["Config version", m.config_version], ["Last change", m.last_change],
               ["Source file", m.source_file]]);
  };
  function aboutLines(L, stats, sectionNames) {
    const masked = stats.masked;
    return [
      H(L, "About this export"),
      "- Made for an LLM to read. Passwords, password hashes, private keys, pre-shared keys, " +
      "certificates, API keys and SNMP communities are not included." +
      (stats.redacted ? ` A final check removed ${stats.redacted} more value(s) that looked like secrets, shown as ${REDACTED}.` : ""),
      masked
        ? "- Identifying data is masked: public IP addresses (PUBLIC_IP_n, PUBLIC_IPV6_n), MAC addresses (MAC_n), " +
          "serial numbers (SERIAL_n) and domain names (domainN.example). The same value always gets the same placeholder. " +
          "Private IP addresses are not masked."
        : "- Identifying data (public IPs, MAC addresses, serial numbers, domain names) is not masked.",
      "- Descriptions, names and SSIDs are exported as typed.",
      `- Sections: ${sectionNames.join(", ") || "none"}.`,
      "",
    ];
  }
  const sanitization = stats => ({ secrets_removed: true, extra_values_redacted: stats.redacted,
    identity_masked: !!stats.masked, masked_counts: stats.masked || undefined });
  const stamp = () => new Date().toISOString().slice(0, 10);
  const safeName = s => String(s || "export").replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 80);

  function sectionBody(tool, data, L) {
    const R = TOOL[tool].render;
    return Object.keys(R).filter(k => k in data.sections).flatMap(k => R[k](data.sections[k], L));
  }
  function finalize(docs, mask) {
    const s = scrub(docs);
    const masker = mask ? makeMasker(collectDomains(docs)) : null;
    return { data: masker ? masker.apply(s.value) : s.value,
             stats: { redacted: s.count, masked: masker ? masker.counts() : null } };
  }

  /**
   * One tool's export.
   * @param raw Full data from PfExport.extract or unifiData.
   * @param ids Set of section ids to include.
   * @param sections Section list (id, label) for this tool, for the header.
   * @param mask Mask identifying data.
   */
  function buildSingle(raw, ids, sections, mask) {
    const { data, stats } = finalize(pick(raw, ids), mask);
    const names = sections.filter(s => ids.has(s.id)).map(s => s.label);
    const md = [H(1, TOOL[raw.tool].title(data.meta)), ...metaLines(data.meta),
                ...aboutLines(2, stats, names), ...sectionBody(raw.tool, data, 2)];
    const json = { format: FORMAT, format_version: FORMAT_VERSION, generated: new Date().toISOString(),
                   tool: raw.tool, sanitization: sanitization(stats), sections_included: [...ids],
                   meta: data.meta, sections: data.sections };
    const host = raw.tool === "pfsense" ? data.meta.fqdn : (data.meta.sites || []).join("_") || "unifi";
    return { markdown: md.join("\n"), json: JSON.stringify(json, null, 2),
             fileBase: `${safeName(host)}-${raw.tool}-llm-${stamp()}` };
  }

  /** The combined report. pf/uf are full data; the cross-reference uses all of it. */
  function buildCombined(pf, uf, pfIds, ufIds, withXref, mask, pfSections) {
    const docs = { pfsense: pick(pf, pfIds), unifi: pick(uf, ufIds),
                   cross_reference: withXref ? crossReference(pf, uf) : null };
    // One masker over both, so a public IP or domain gets the same placeholder in both halves.
    const { data, stats } = finalize(docs, mask);
    const names = [...pfSections.filter(s => pfIds.has(s.id)).map(s => `pfSense ${s.label}`),
                   ...UF_SECTIONS.filter(s => ufIds.has(s.id)).map(s => `UniFi ${s.label}`),
                   ...(withXref ? ["Cross-reference"] : [])];
    const md = [
      H(1, `Combined network report: ${data.pfsense.meta.fqdn} + UniFi ${(data.unifi.meta.sites || []).join(", ")}`),
      "These two configurations were combined by the user, who confirmed that the pfSense firewall " +
      "and the UniFi controller run the same network.", "",
      ...aboutLines(2, stats, names),
      ...(data.cross_reference ? xrefMd(data.cross_reference, 2) : []),
      H(2, TOOL.pfsense.title(data.pfsense.meta)), ...metaLines(data.pfsense.meta),
      ...sectionBody("pfsense", data.pfsense, 3),
      H(2, TOOL.unifi.title(data.unifi.meta)), ...metaLines(data.unifi.meta),
      ...sectionBody("unifi", data.unifi, 3),
    ];
    const json = { format: FORMAT, format_version: FORMAT_VERSION, generated: new Date().toISOString(),
                   tool: "combined", same_network_confirmed: true, sanitization: sanitization(stats),
                   sections_included: { pfsense: [...pfIds], unifi: [...ufIds], cross_reference: withXref },
                   cross_reference: data.cross_reference || undefined,
                   pfsense: { meta: data.pfsense.meta, sections: data.pfsense.sections },
                   unifi: { meta: data.unifi.meta, sections: data.unifi.sections } };
    return { markdown: md.join("\n"), json: JSON.stringify(json, null, 2),
             fileBase: `${safeName(data.pfsense.meta.fqdn)}-combined-llm-${stamp()}` };
  }

  /* ================= dialog ================= */
  function download(name, text, type) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type }));
    a.download = name;
    document.body.append(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  }
  const PREVIEW_MAX = 150000;  // characters; a very large <pre> makes the dialog slow

  /**
   * Open the export dialog.
   * @param opts.title, opts.subtitle  Dialog heading.
   * @param opts.groups  [{ key, label, sections: [{ id, label, tags }] }]
   * @param opts.notice  Optional text the user must confirm before anything is built.
   * @param opts.build   (selected: { [groupKey]: Set<id> }, mask: boolean) => { markdown, json, fileBase }
   */
  function openDialog(opts) {
    const esc = UI.esc;
    const dlg = document.createElement("dialog");
    dlg.className = "xp";
    dlg.innerHTML = `
      <div class="xp-head"><div><h3>${esc(opts.title)}</h3>${opts.subtitle ? `<div class="muted">${esc(opts.subtitle)}</div>` : ""}</div>
        <button type="button" class="xp-x" aria-label="Close">×</button></div>
      ${opts.notice ? `<label class="xp-notice"><input type="checkbox" class="xp-ack"> <span>${esc(opts.notice)}</span></label>` : ""}
      <div class="xp-body">
        <div class="xp-side">
          <div class="xp-presets"><span class="muted">Presets</span>
            <button type="button" class="btn sm" data-preset="all">All</button>
            <button type="button" class="btn sm" data-preset="fw">Firewall only</button>
            <button type="button" class="btn sm" data-preset="net">Network only</button>
            <button type="button" class="btn sm" data-preset="none">None</button></div>
          ${opts.groups.map(g => `<fieldset><legend>${esc(g.label)}</legend>${g.sections.map(s =>
            `<label class="toggle"><input type="checkbox" data-group="${esc(g.key)}" data-id="${esc(s.id)}" data-tags="${esc((s.tags || []).join(" "))}" checked> ${esc(s.label)}</label>`).join("")}</fieldset>`).join("")}
          <fieldset><legend>Privacy</legend>
            <label class="toggle"><input type="checkbox" class="xp-mask"> Mask identifying data</label>
            <div class="xp-hint">Replaces public IPs, MAC addresses, serial numbers and domain names with placeholders.
              Private IPs stay. Passwords, keys and hashes are always removed.</div></fieldset>
        </div>
        <div class="xp-prev"><div class="xp-stat muted"></div><pre></pre></div>
      </div>
      <div class="xp-foot"><span class="muted">Descriptions are exported as typed. Read the file before you share it.</span>
        <button type="button" class="btn" data-act="copy">Copy Markdown</button>
        <button type="button" class="btn" data-act="json">Download .json</button>
        <button type="button" class="btn primary" data-act="md">Download .md</button></div>`;
    document.body.append(dlg);
    const $$ = s => [...dlg.querySelectorAll(s)];
    const boxes = $$("input[data-id]");
    const ack = dlg.querySelector(".xp-ack");
    const pre = dlg.querySelector("pre"), stat = dlg.querySelector(".xp-stat");
    let out = null;
    const refresh = () => {
      const ok = !ack || ack.checked;
      $$("[data-act]").forEach(b => { b.disabled = !ok; });
      dlg.querySelector(".xp-body").classList.toggle("locked", !ok);
      if (!ok) { out = null; pre.textContent = ""; stat.textContent = "Confirm the notice above to build the report."; return; }
      const sel = {};
      for (const g of opts.groups) sel[g.key] = new Set();
      boxes.filter(b => b.checked).forEach(b => sel[b.dataset.group].add(b.dataset.id));
      try {
        out = opts.build(sel, dlg.querySelector(".xp-mask").checked);
      } catch (e) {
        out = null;
        pre.textContent = "";
        stat.textContent = `Could not build the export: ${e.message || e}`;
        return;
      }
      const md = out.markdown;
      pre.textContent = md.length > PREVIEW_MAX ? `${md.slice(0, PREVIEW_MAX)}\n\n… preview cut here; the files are complete.` : md;
      stat.textContent = `Markdown ${(md.length / 1024).toFixed(0)} KB (about ${Math.round(md.length / 4).toLocaleString()} tokens) · JSON ${(out.json.length / 1024).toFixed(0)} KB`;
    };
    dlg.addEventListener("change", refresh);
    dlg.querySelectorAll("[data-preset]").forEach(b => b.addEventListener("click", () => {
      const p = b.dataset.preset;
      boxes.forEach(x => { x.checked = p === "all" || (p !== "none" && x.dataset.tags.split(" ").includes(p)); });
      refresh();
    }));
    dlg.querySelector('[data-act="md"]').addEventListener("click", () => out && download(`${out.fileBase}.md`, out.markdown, "text/markdown"));
    dlg.querySelector('[data-act="json"]').addEventListener("click", () => out && download(`${out.fileBase}.json`, out.json, "application/json"));
    dlg.querySelector('[data-act="copy"]').addEventListener("click", e => out && UI.copyWithLabel(out.markdown, e.currentTarget));
    // Remove on close, so a reopened dialog starts fresh. Esc closes through the "close" event.
    dlg.querySelector(".xp-x").addEventListener("click", () => { dlg.close(); dlg.remove(); });
    dlg.addEventListener("close", () => dlg.remove());
    refresh();
    dlg.showModal();
  }

  return { UF_SECTIONS, unifiData, buildSingle, buildCombined, crossReference, scrub, makeMasker,
           netOf, openDialog };
})();
if (typeof module === "object" && module.exports) module.exports = Export;
