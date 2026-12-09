/* pfSense config.xml -> plain data for the LLM export (inlined by build.py).
   This is an allowlist: it reads only the fields named here. A field that pfSense or a package
   adds later cannot leak into an export, because nothing here reads it. Do not add a field that
   holds a password, key, hash or certificate; Export.scrub is only the safety net. */
"use strict";
const PfExport = (() => {
  const kids = (p, t) => (p ? [...p.children].filter(c => c.tagName === t) : []);
  const kid = (p, t) => kids(p, t)[0] || null;
  const txt = el => (el ? (el.textContent || "").trim() : "");
  // pfSense stores descriptions HTML-escaped ("Web &amp; FTP"); export what was typed.
  const unent = s => s.replace(/&(amp|lt|gt|quot|apos|#0*39);/g,
    (m, e) => ({ amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" })[e] || "'");
  const v = (p, t) => { const s = txt(kid(p, t)); return /^(descr|description|detail)$/.test(t) ? unent(s) : s; };
  const n = (p, t) => v(p, t) || null;                 // empty -> null, so JSON shows "not set"
  const has = (p, t) => kid(p, t) !== null;
  const yes = (p, t) => /^(yes|on|enabled|true)$/i.test(v(p, t));
  const list = s => (s || "").split(",").map(x => x.trim()).filter(Boolean);

  const SECTIONS = [
    { id: "system", label: "System basics", tags: [] },
    { id: "interfaces", label: "Interfaces, VLANs, LAGG, bridges", tags: ["net"] },
    { id: "routing", label: "Gateways and static routes", tags: ["net"] },
    { id: "firewall", label: "Firewall rules", tags: ["fw"] },
    { id: "nat", label: "NAT", tags: ["fw"] },
    { id: "aliases", label: "Aliases", tags: ["fw"] },
    { id: "dhcp", label: "DHCP server", tags: ["net"] },
    { id: "dns", label: "DNS Resolver", tags: ["net"] },
    { id: "vpn", label: "VPN topology (no keys)", tags: [] },
  ];
  const BUILTIN_IF = { openvpn: "OpenVPN", enc0: "IPsec", wireguard: "WireGuard", lo0: "Loopback" };

  function extract(root, sourceName) {
    const sys = kid(root, "system");
    const ifs = kid(root, "interfaces");
    const ifList = ifs ? [...ifs.children] : [];
    const IF = new Map(ifList.map(i => [i.tagName, v(i, "descr") || i.tagName.toUpperCase()]));
    const ifLabel = k => (!k ? null : IF.has(k) ? `${IF.get(k)} (${k})` : BUILTIN_IF[k] || k);
    const ifLabels = s => list(s).map(ifLabel);
    const netName = net => {
      if (net === "(self)") return "This Firewall (self)";
      if (net === "pppoe") return "PPPoE clients";
      if (net === "l2tp") return "L2TP clients";
      if (/ip$/.test(net) && IF.has(net.slice(0, -2))) return `${IF.get(net.slice(0, -2))} address`;
      if (IF.has(net)) return `${IF.get(net)} net`;
      return BUILTIN_IF[net] ? `${BUILTIN_IF[net]} net` : net;
    };
    const endpoint = el => {
      if (!el) return "any";
      const neg = has(el, "not") ? "NOT " : "";
      if (has(el, "any")) return `${neg}any`;
      const nw = v(el, "network"); if (nw) return neg + netName(nw);
      const ad = v(el, "address"); if (ad) return neg + ad;
      return `${neg}any`;
    };
    const port = el => (el && v(el, "port") ? v(el, "port").replace(":", "-") : "any");
    const ipVer = r => ({ inet: "IPv4", inet6: "IPv6", inet46: "IPv4+IPv6" })[v(r, "ipprotocol")] || null;
    const proto = r => {
      const p = v(r, "protocol");
      if (!p) return "any";
      return p === "icmp" && v(r, "icmptype") ? `icmp (${v(r, "icmptype")})` : p;
    };
    const cidr = (a, b) => (a ? (b ? `${a}/${b}` : a) : null);

    /* ---------- system ---------- */
    const hostname = v(sys, "hostname"), domain = v(sys, "domain");
    const last = v(root, "lastchange") || v(kid(root, "revision"), "time");
    const meta = {
      product: "pfSense", hostname: hostname || null, domain: domain || null,
      fqdn: hostname ? hostname + (domain ? `.${domain}` : "") : "(unknown host)",
      config_version: n(root, "version"),
      last_change: /^\d+$/.test(last) ? new Date(Number(last) * 1000).toISOString() : last || null,
      source_file: sourceName || null,
    };
    const system = {
      hostname: meta.hostname, domain: meta.domain,
      dns_servers: kids(sys, "dnsserver").map(txt).filter(Boolean),
      dns_allow_override: has(sys, "dnsallowoverride"),
      timezone: n(sys, "timezone"),
      time_servers: v(sys, "timeservers").split(/\s+/).filter(Boolean),
      ipv6_allowed: has(sys, "ipv6allow"),
    };

    /* ---------- interfaces ---------- */
    const vlanEls = kids(kid(root, "vlans"), "vlan");
    const vlanByIf = new Map(vlanEls.map(x => [v(x, "vlanif") || `${v(x, "if")}.${v(x, "tag")}`, v(x, "tag")]));
    const assigned = new Map(ifList.map(i => [v(i, "if"), ifLabel(i.tagName)]));
    const interfaces = {
      interfaces: ifList.map(i => {
        const ip = v(i, "ipaddr"), sub = v(i, "subnet"), ip6 = v(i, "ipaddrv6"), sub6 = v(i, "subnetv6");
        const phys = v(i, "if");
        const isAddr = /^\d+\.\d+\.\d+\.\d+$/.test(ip);
        return {
          id: i.tagName, name: IF.get(i.tagName), physical: phys || null,
          vlan_tag: vlanByIf.has(phys) ? vlanByIf.get(phys) : null,
          enabled: has(i, "enable"),
          ipv4: isAddr ? cidr(ip, sub) : ip || null,
          ipv4_network: isAddr && sub ? Export.netOf(`${ip}/${sub}`) : null,
          ipv6: /:/.test(ip6) ? cidr(ip6, sub6) : ip6 || null,
          gateway: n(i, "gateway"), gateway_v6: n(i, "gatewayv6"),
          block_private: has(i, "blockpriv"), block_bogons: has(i, "blockbogons"),
          mtu: n(i, "mtu"), spoof_mac: n(i, "spoofmac"),
        };
      }),
      vlans: vlanEls.map(x => {
        const vif = v(x, "vlanif") || `${v(x, "if")}.${v(x, "tag")}`;
        return { parent: n(x, "if"), tag: n(x, "tag"), pcp: n(x, "pcp"), vlan_interface: vif,
                 assigned_to: assigned.get(vif) || null, description: n(x, "descr") };
      }),
      laggs: kids(kid(root, "laggs"), "lagg").map(x => ({ name: n(x, "laggif"), members: list(v(x, "members")),
        protocol: n(x, "proto"), description: n(x, "descr") })),
      bridges: kids(kid(root, "bridges"), "bridged").map(x => ({ name: n(x, "bridgeif"),
        members: ifLabels(v(x, "members")), description: n(x, "descr") })),
      virtual_ips: kids(kid(root, "virtualip"), "vip").map(x => ({ mode: n(x, "mode"),
        interface: ifLabel(v(x, "interface")), address: cidr(v(x, "subnet"), v(x, "subnet_bits")),
        description: n(x, "descr") })),
    };

    /* ---------- routing ---------- */
    const gws = kid(root, "gateways");
    const routing = {
      default_gateway_v4: n(gws, "defaultgw4"), default_gateway_v6: n(gws, "defaultgw6"),
      gateways: kids(gws, "gateway_item").map(g => ({ name: n(g, "name"), interface: ifLabel(v(g, "interface")),
        address: n(g, "gateway"), ip_version: ipVer(g), monitor: n(g, "monitor"),
        monitoring_disabled: has(g, "monitor_disable"), weight: n(g, "weight"), description: n(g, "descr") })),
      gateway_groups: kids(gws, "gateway_group").map(g => ({ name: n(g, "name"),
        members: kids(g, "item").map(txt).map(s => { const [gw, tier, vip] = s.split("|");
          return { gateway: gw, tier: tier || null, virtual_ip: vip || null }; }),
        trigger: n(g, "trigger"), description: n(g, "descr") })),
      static_routes: kids(kid(root, "staticroutes"), "route").map(r => ({ network: n(r, "network"),
        gateway: n(r, "gateway"), disabled: has(r, "disabled"), description: n(r, "descr") })),
    };

    /* ---------- firewall rules: grouped like the pfSense tabs, in evaluation order ---------- */
    const groups = new Map();
    const group = (k, label, floating) => {
      if (!groups.has(k)) groups.set(k, { interface: label, floating, rules: [] });
      return groups.get(k);
    };
    for (const r of kids(kid(root, "filter"), "rule")) {
      const floating = has(r, "floating");
      const iface = v(r, "interface");
      const g = floating ? group("__floating", "Floating", true)
        : group(iface || "__none", ifLabel(iface) || "(no interface)", false);
      const rule = {
        n: g.rules.length + 1, action: v(r, "type") || "pass", disabled: has(r, "disabled"),
        ip_version: ipVer(r), protocol: proto(r),
        source: endpoint(kid(r, "source")), source_port: port(kid(r, "source")),
        destination: endpoint(kid(r, "destination")), destination_port: port(kid(r, "destination")),
        gateway: n(r, "gateway"), log: has(r, "log"), schedule: n(r, "sched"), description: n(r, "descr"),
      };
      if (floating) Object.assign(rule, { interfaces: ifLabels(iface), direction: v(r, "direction") || "any",
                                          quick: has(r, "quick") });
      g.rules.push(rule);
    }
    const order = ["__floating", ...ifList.map(i => i.tagName)];
    const firewall = [...order.filter(k => groups.has(k)).map(k => groups.get(k)),
                      ...[...groups].filter(([k]) => !order.includes(k)).map(([, g]) => g)];

    /* ---------- NAT ---------- */
    const nat = kid(root, "nat"), ob = kid(nat, "outbound");
    const natSection = {
      port_forwards: kids(nat, "rule").map(r => ({ interface: ifLabel(v(r, "interface")),
        ip_version: ipVer(r), protocol: v(r, "protocol") || "any",
        source: endpoint(kid(r, "source")), source_port: port(kid(r, "source")),
        destination: endpoint(kid(r, "destination")), destination_port: port(kid(r, "destination")),
        target: n(r, "target"), target_port: n(r, "local-port"),
        filter_rule: v(r, "associated-rule-id") === "pass" ? "pass (no separate rule)"
          : v(r, "associated-rule-id") ? "linked rule" : "none",
        disabled: has(r, "disabled"), no_rdr: has(r, "nordr"), description: n(r, "descr") })),
      outbound: {
        mode: v(ob, "mode") || "automatic",
        rules: kids(ob, "rule").map(r => {
          const src = kid(r, "source");
          return { interface: ifLabel(v(r, "interface")), protocol: v(r, "protocol") || "any",
            source: v(src, "network") ? netName(v(src, "network")) : endpoint(src), source_port: n(r, "sourceport") || "any",
            destination: endpoint(kid(r, "destination")), destination_port: n(r, "dstport") || "any",
            translation: v(r, "target") ? netName(v(r, "target")) : "interface address",
            no_nat: has(r, "nonat"), static_port: has(r, "staticnatport"), disabled: has(r, "disabled"),
            description: n(r, "descr") };
        }),
      },
      one_to_one: kids(nat, "onetoone").map(r => ({
        interface: ifLabel(v(r, "interface")), external: n(r, "external"), internal: endpoint(kid(r, "source")),
        destination: endpoint(kid(r, "destination")), disabled: has(r, "disabled"), description: n(r, "descr") })),
    };

    /* ---------- aliases ---------- */
    const aliases = kids(kid(root, "aliases"), "alias").map(a => {
      const vals = v(a, "address").split(/\s+/).filter(Boolean);
      const det = v(a, "detail").split("||");
      const urls = [v(a, "url"), ...kids(a, "aliasurl").map(txt)].filter(Boolean);
      return { name: n(a, "name"), type: n(a, "type"),
               entries: [...vals.map((x, i) => ({ value: x, description: det[i] || null })),
                         ...urls.filter(u => !vals.includes(u)).map(u => ({ value: u, description: null }))],
               description: n(a, "descr") };
    });

    /* ---------- DHCP ---------- */
    const dhcp = [...(kid(root, "dhcpd")?.children || [])].map(s => {
      const range = kid(s, "range");
      return { interface_id: s.tagName, interface: ifLabel(s.tagName), enabled: has(s, "enable"),
        range_from: n(range, "from"), range_to: n(range, "to"), gateway: n(s, "gateway"),
        dns_servers: kids(s, "dnsserver").map(txt).filter(Boolean), domain: n(s, "domain"),
        default_lease: n(s, "defaultleasetime"), max_lease: n(s, "maxleasetime"),
        deny_unknown: has(s, "denyunknown"), failover_peer: n(s, "failover_peerip"),
        static_mappings: kids(s, "staticmap").map(m => ({ mac: n(m, "mac"), ip: n(m, "ipaddr"),
          hostname: n(m, "hostname"), description: n(m, "descr") })) };
    });

    /* ---------- DNS Resolver ---------- */
    const u = kid(root, "unbound");
    const dns = !u ? { configured: false, forwarder_enabled: has(kid(root, "dnsmasq"), "enable") } : {
      configured: true, enabled: has(u, "enable"), port: n(u, "port"),
      interfaces: ifLabels(v(u, "active_interface")), outgoing_interfaces: ifLabels(v(u, "outgoing_interface")),
      dnssec: has(u, "dnssec"), forwarding: has(u, "forwarding"),
      register_dhcp: has(u, "regdhcp"), register_dhcp_static: has(u, "regdhcpstatic"),
      forwarder_enabled: has(kid(root, "dnsmasq"), "enable"),
      host_overrides: kids(u, "hosts").map(h => ({ host: n(h, "host"), domain: n(h, "domain"),
        ips: list(v(h, "ip")), description: n(h, "descr"),
        aliases: kids(kid(h, "aliases"), "item").filter(i => v(i, "host"))
          .map(i => `${v(i, "host")}.${v(i, "domain")}`) })),
      domain_overrides: kids(u, "domainoverrides").map(d => ({ domain: n(d, "domain"), servers: list(v(d, "ip")),
        tls_upstream: has(d, "forward_tls_upstream"), tls_hostname: n(d, "tls_hostname"), description: n(d, "descr") })),
      access_lists: kids(u, "acls").map(a => ({ name: n(a, "aclname"), action: n(a, "aclaction"),
        networks: kids(a, "row").map(r => cidr(v(r, "acl_network"), v(r, "mask"))).filter(Boolean),
        description: n(a, "description") })),
    };

    /* ---------- VPN: topology only ---------- */
    const ovpn = kid(root, "openvpn");
    const dnsList = el => ["dns_server1", "dns_server2", "dns_server3", "dns_server4"].map(t => v(el, t)).filter(Boolean);
    const wg = kid(kid(root, "installedpackages"), "wireguard");
    const wgAddrs = el => kids(kid(el, "allowedips") || kid(el, "addresses"), "row")
      .map(r => cidr(v(r, "address"), v(r, "mask"))).filter(Boolean);
    const wgPeers = kids(kid(wg, "peers"), "item");
    const ipsec = kid(root, "ipsec");
    const IKE = { ikev1: "IKEv1", ikev2: "IKEv2", auto: "IKE auto" };
    const AUTH = { pre_shared_key: "mutual PSK", cert: "mutual certificate", xauth_psk_server: "PSK + Xauth",
                   xauth_cert_server: "certificate + Xauth", eap_tls: "EAP-TLS", eap_mschapv2: "EAP-MSCHAPv2",
                   eap_radius: "EAP-RADIUS", hybrid_cert_server: "hybrid certificate + Xauth" };
    const p2id = el => {
      if (!el) return null;
      const type = v(el, "type"), addr = v(el, "address"), bits = v(el, "netbits");
      if (type === "network") return cidr(addr, bits);
      if (type === "address") return addr || null;
      if (!type || type === "none") return null;
      return `${netName(type)} (interface subnet)`;
    };
    const vpn = {
      openvpn_servers: kids(ovpn, "openvpn-server").map(s => ({ description: n(s, "description"),
        disabled: has(s, "disable"), mode: n(s, "mode"), protocol: n(s, "protocol"), device: n(s, "dev_mode"),
        interface: ifLabel(v(s, "interface")), local_port: n(s, "local_port"),
        tunnel_network: n(s, "tunnel_network"), tunnel_network_v6: n(s, "tunnel_networkv6"),
        local_networks: list(v(s, "local_network")), remote_networks: list(v(s, "remote_network")),
        topology: n(s, "topology"), redirect_gateway: yes(s, "gwredir"), client_to_client: yes(s, "client2client"),
        dns_servers: dnsList(s) })),
      openvpn_clients: kids(ovpn, "openvpn-client").map(c => ({ description: n(c, "description"),
        disabled: has(c, "disable"), mode: n(c, "mode"), protocol: n(c, "protocol"),
        interface: ifLabel(v(c, "interface")),
        server: v(c, "server_addr") ? `${v(c, "server_addr")}:${v(c, "server_port")}` : null,
        tunnel_network: n(c, "tunnel_network"), remote_networks: list(v(c, "remote_network")) })),
      openvpn_client_overrides: kids(ovpn, "openvpn-csc").map(c => ({ common_name: n(c, "common_name"),
        disabled: has(c, "disable"), tunnel_network: n(c, "tunnel_network"),
        local_networks: list(v(c, "local_network")), remote_networks: list(v(c, "remote_network")),
        description: n(c, "description") })),
      wireguard: kids(kid(wg, "tunnels"), "item").map(t => ({ name: n(t, "name"), description: n(t, "descr"),
        enabled: yes(t, "enabled"), listen_port: n(t, "listenport"), addresses: wgAddrs(t),
        peers: wgPeers.filter(p => v(p, "tun") === v(t, "name")).map(p => ({ description: n(p, "descr"),
          enabled: yes(p, "enabled"), endpoint: n(p, "endpoint"), port: n(p, "port"),
          keepalive: n(p, "persistentkeepalive"), allowed_ips: wgAddrs(p) })) })),
      ipsec: kids(ipsec, "phase1").map(p => ({ ike_id: n(p, "ikeid"), description: n(p, "descr"),
        disabled: has(p, "disabled"), ike_version: IKE[v(p, "iketype")] || n(p, "iketype"),
        protocol: n(p, "protocol"), interface: ifLabel(v(p, "interface")), remote_gateway: n(p, "remote-gateway"),
        auth_method: AUTH[v(p, "authentication_method")] || n(p, "authentication_method"),
        phase2: kids(ipsec, "phase2").filter(x => v(x, "ikeid") === v(p, "ikeid")).map(x => ({
          description: n(x, "descr"), disabled: has(x, "disabled"), mode: n(x, "mode"),
          local: p2id(kid(x, "localid")), nat_local: p2id(kid(x, "natlocalid")), remote: p2id(kid(x, "remoteid")) })) })),
    };

    return { tool: "pfsense", meta, sections: { system, interfaces, routing, firewall, nat: natSection,
                                                aliases, dhcp, dns, vpn } };
  }

  return { SECTIONS, extract };
})();
