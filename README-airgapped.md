# BIND 9.16 Root DNS (Hidden Primary + Anycast Roots) — DISA STIG Hardened Deployment (Air-Gapped)

> **Variant for disconnected / air-gapped networks. All BIND and FRR packages and supporting files are pre-staged on an internet-connected machine and transferred to the target hosts via approved media. Inside the enclave, this infrastructure IS the root of trust — there is no public DNSSEC chain to validate against.**

![BIND](https://img.shields.io/badge/BIND-9.16-005A9C)
![OL8](https://img.shields.io/badge/Oracle_Linux-8-red)
![FRR](https://img.shields.io/badge/FRR-BGP_anycast-2496ED)
![STIG](https://img.shields.io/badge/DISA_STIG-Oracle_Linux_8_V2R7-green)
![License](https://img.shields.io/badge/license-MIT-blue)

> **Internet-connected network?** See [README.md](README.md) for the standard deployment guide.

---

## Features

- **Root authoritative only** — recursion fully disabled; this enclave is the root of its own DNS namespace, never a resolver for anyone else's
- **Hidden-primary topology** — single primary holds the root-zone source-of-truth inside the enclave, not on the anycast routing path
- **Anycast root instances** — N identical secondaries; each bound to a node-specific unicast IP AND the shared anycast IP; per-node ASN per RFC 6382; FRR/BGP withdraws the anycast prefix automatically when the local instance is unhealthy
- **Health-driven advertise/withdraw** — `anycast-health.sh` probes the local named daemon and adds/removes the anycast IP on `lo`; FRR's `redistribute connected` converts that into a clean BGP announce/withdraw
- **TSIG-protected zone transfers** — hmac-sha384 mandatory; same key on the primary and every anycast instance; outbound from anycast nodes always sourced from the node's **unicast** IP
- **NOTIFY-driven propagation** — primary sends NOTIFY on every root-zone change; anycast instances pick up the change in seconds via fast AXFR/IXFR
- **DNSSEC via dnssec-policy** — root zone signed with automated KSK/ZSK rollover; algorithm set restricted to RSASHA256, RSASHA512, ECDSAP256SHA256, ECDSAP384SHA384; the root KSK DS is the **enclave-wide trust anchor**
- **TLD delegation model** — root delegates only top-level domains; child DS records published per signed TLD; unsigned TLDs get NS only
- **Federated-tolerant SOA timers** — short refresh (1 h), long expire (60 d) so a partitioned anycast instance stays usable for two months
- **Structured logging** — separate channels for zone transfers, NOTIFY, dynamic updates, DNSSEC events, security denials, query errors; forwarded to in-enclave SIEM via rsyslog TLS
- **systemd hardening drop-in** — capabilities reduced to `CAP_NET_BIND_SERVICE`; OL8/systemd-239 compatible
- **Zero runtime internet access required** — all packages pre-staged before transfer to enclave

---

## Architecture

```
                In-enclave recursive resolvers
                (root.hints points here — see config/named.root)
                                 │  UDP/TCP 53 → 198.51.100.1
                                 ▼
        ┌─────────────────────────────────────────────────────────────┐
        │  ANYCAST PREFIX  198.51.100.1/32  (in-enclave)              │
        ├─────────────────────────────────────────────────────────────┤
        │  ROOT-ANYCAST-1     unicast 192.0.2.21   ASN 4200000001     │
        │  ROOT-ANYCAST-2     unicast 192.0.2.22   ASN 4200000002     │
        │  ROOT-ANYCAST-N     unicast 192.0.2.23   ASN 420000000N     │
        │  -----                                                      │
        │  - allow-query { any; }   (enclave only)                    │
        │  - listen-on { unicast; anycast; }                          │
        │  - outbound source = UNICAST  (never anycast)               │
        │  - FRR advertises 198.51.100.1/32 only while named is OK    │
        └─────────────────┬───────────────────────────────────────────┘
                          │  AXFR / IXFR (TCP 53, TSIG hmac-sha384)
                          │  unicast-to-unicast — never via anycast
                          ▼
        ┌─────────────────────────────────────────────────────────────┐
        │  HIDDEN PRIMARY  192.0.2.10                                 │
        │  -----                                                      │
        │  - allow-query { trusted_query; }    (mgmt + ops only)      │
        │  - allow-transfer { transfer_peers; }  (TSIG-gated)         │
        │  - dnssec-policy "stig-root";  inline-signing yes;          │
        │  - KSK private — OFFLINE                                    │
        │  - ZSK — on host (automated re-signing)                     │
        └─────────────────────────────────────────────────────────────┘
                          │
                          ├── rsyslog (facility local5)
                          │    TLS 6514 (required — no cleartext)
                          ▼
                       In-enclave SIEM
```

> **In-enclave DNSSEC trust anchor:** because the enclave's root zone is rooted inside the enclave rather than at IANA, every recursive resolver in the enclave must be provisioned with the root KSK DS record as a static trust anchor. There is no public chain of trust to validate against — the trust anchor IS this infrastructure's KSK.

---

## File Structure

```
repository/
├── config/
│   ├── named-hidden-primary.conf   # /etc/named.conf — hidden primary
│   ├── named-anycast.conf          # /etc/named.conf — anycast instance
│   ├── acl.conf                    # Shared ACL definitions
│   ├── tsig.key.example            # TSIG key template (regenerate before use)
│   ├── zones-primary.conf          # Zone declarations — primary side
│   ├── zones-anycast.conf          # Zone declarations — anycast side
│   ├── named-hardening.conf        # systemd hardening drop-in
│   ├── rsyslog-named.conf          # rsyslog SIEM forwarding rule
│   ├── named.root                  # root-hints file FOR DOWNSTREAM RESOLVERS
│   ├── routing/
│   │   ├── frr.conf                # FRR/BGP anycast advertisement (each anycast node)
│   │   ├── frr-router.conf         # FRR/BGP upstream test router (optional)
│   │   └── anycast-health.service  # systemd unit for the health-check loop
│   └── zones/
│       ├── db.root                 # The root zone (TLD delegations)
│       └── db.in-addr.arpa         # Reverse-apex zone (/8 delegations)
├── scripts/
│   ├── new-tsig-key.sh             # TSIG key generator (Bash)
│   ├── new-tsig-key.py             # TSIG key generator (Python 3.6+)
│   └── anycast-health.sh           # Health-probe loop (advertises/withdraws)
├── README.md                       # Internet-connected deployment guide
└── README-airgapped.md             # This guide (air-gapped deployment)
```

| File | Install path |
|------|-------------|
| `config/named-hidden-primary.conf` *(primary only)* | `/etc/named.conf` |
| `config/named-anycast.conf` *(anycast instances only)* | `/etc/named.conf` |
| `config/acl.conf` | `/etc/named/acl.conf` |
| `config/tsig.key.example` → regenerated to `tsig.key` | `/etc/named/keys/tsig.key` |
| `config/zones-primary.conf` *(primary only)* | `/etc/named/zones-primary.conf` |
| `config/zones-anycast.conf` *(anycast only)* | `/etc/named/zones-anycast.conf` |
| `config/zones/db.root` *(primary only)* | `/var/named/db.root` |
| `config/zones/db.in-addr.arpa` *(primary only)* | `/var/named/db.in-addr.arpa` |
| `config/named-hardening.conf` | `/etc/systemd/system/named.service.d/hardening.conf` |
| `config/rsyslog-named.conf` | `/etc/rsyslog.d/named.conf` |
| `config/named.root` | hand to every in-enclave resolver; not installed on the root servers |
| `config/routing/frr.conf` *(anycast only)* | `/etc/frr/frr.conf` |
| `config/routing/frr-router.conf` *(test router only)* | `/etc/frr/frr.conf` |
| `config/routing/anycast-health.service` *(anycast only)* | `/etc/systemd/system/anycast-health.service` |
| `scripts/anycast-health.sh` *(anycast only)* | `/usr/local/sbin/anycast-health.sh` |
| `scripts/new-tsig-key.*` | helper scripts — not installed on a server |

---

## Prerequisites

### Oracle Linux 8 baseline

Oracle Linux 8 is assumed to be **DISA STIG hardened at install time** using the STIG profile available in the OL8 installer.

- `rsyslog` installed and running
- Approved removable media or a secure file-transfer path to the air-gapped hosts
- An internet-connected **staging machine** running Oracle Linux 8 to download BIND and FRR packages
- A unicast IP per host on the enclave network; per-node ASN per RFC 6382 for anycast instances
- The upstream BGP-speaking router(s) inside the enclave configured to peer with every anycast instance and accept the anycast `/32`

### Stage packages on the internet-connected machine

OL8 ships two parallel-installable BIND packages. The default `bind` package is BIND 9.11, which is outdated. The `bind9.16` package provides the modern 9.16 codebase (including `dnssec-policy`) with the same service name (`named.service`) and config path (`/etc/named.conf`).

> The package is literally named `bind9.16` — there is no module stream. `dnf module enable bind:9.16` returns `missing groups or modules: bind:9.16` on OL8; use the plain `dnf install`/`dnf download` commands below.

Run on the **staging machine** (must be running Oracle Linux 8):

Stage the two package sets into **separate subdirectories** so the install command on each role is a single clean glob:

```bash
mkdir -p ~/root-stage/bind ~/root-stage/frr

# BIND 9.16 server, utilities, and all dependencies
dnf download --resolve --destdir ~/root-stage/bind bind9.16 bind9.16-utils

# FRR — ships in OL8 AppStream; no EPEL or third-party repo required
dnf download --resolve --destdir ~/root-stage/frr frr

# Verify what was downloaded
ls ~/root-stage/bind/        # bind9.16-*, bind9.16-libs-*, bind9.16-utils-*, …
ls ~/root-stage/frr/         # frr-*, libyang-*, …
```

Transfer `~/root-stage/` to **every** air-gapped target host via approved media. The hidden primary will install only `bind/`; the anycast instances and the test router install both `bind/` and `frr/`.

---

## Deployment

> Steps 1–6 are common to every host. Steps 7–9 apply only to anycast instances. Step 10 onwards starts the services and verifies the topology.

### Step 1 — Install the RPM packages

On each **air-gapped target host**, from the transferred staging directory:

```bash
# bind9.16 conflicts with the legacy 9.11 'bind' package — remove it first
dnf remove -y bind bind-utils 2>/dev/null || true
```

On the **hidden primary** — BIND only:

```bash
dnf install -y --disablerepo='*' ~/root-stage/bind/*.rpm
```

On each **anycast instance** — BIND + FRR:

```bash
dnf install -y --disablerepo='*' ~/root-stage/bind/*.rpm ~/root-stage/frr/*.rpm
```

If `dnf` is unavailable or repos are fully disabled, use `rpm` directly with the same role split:

```bash
rpm -e bind 2>/dev/null || true
rpm -ivh ~/root-stage/bind/*.rpm                                # primary
rpm -ivh ~/root-stage/bind/*.rpm ~/root-stage/frr/*.rpm         # anycast
```

Confirm the installed versions:

```bash
named -v          # Expected: BIND 9.16.x (...)
rpm -q frr        # Expected: frr-7.x.x-…el8       (FRR is present)
                  # The FRR daemons live under /usr/lib/frr/ and are NOT
                  # on the default $PATH — calling `zebra` or `bgpd`
                  # directly from a login shell returns "command not
                  # found" even when the package is installed. The
                  # `rpm -q frr` query is the reliable version check.
```

### Step 2 — Verify the service accounts

```bash
id named
passwd -l named
passwd -S named    # must show: named L ...

id frr             # anycast instances only — must exist after FRR install
```

### Step 3 — Create configuration, key, log, and zone directories

On every host:

```bash
install -d -o root  -g named -m 0750 /etc/named
install -d -o root  -g named -m 0750 /etc/named/keys

# /var/log/named must be owned by 'named' — the daemon creates xfer.log,
# dnssec.log, security.log, etc. inside it. Owning it root:named with mode
# 0750 makes 'named' use group permissions (r-x) and the daemon fails with
# "isc_stdio_open '/var/log/named/dnssec.log' failed: permission denied".
install -d -o named -g named -m 0750 /var/log/named

install -d -o named -g named -m 0750 /var/named/data
install -d -o named -g named -m 0750 /var/named/dynamic
install -d -o named -g named -m 0700 /var/named/keys     # hidden primary only — DNSSEC KSK/ZSK
install -d -o named -g named -m 0750 /var/named/slaves   # anycast instances only
```

> **Don't confuse `/etc/named/keys/` with `/var/named/keys/`** — they hold different material:
> - `/etc/named/keys/tsig.key` (mode 0640 root:named) — the **TSIG** zone-transfer key, shared identically with every peer.
> - `/var/named/keys/K.+013+*.{key,private}` (mode 0700 named:named on the dir, 0600 on the private files) — **DNSSEC** KSK/ZSK material generated and rotated by named under `dnssec-policy` (the hidden primary's `named-hidden-primary.conf` points `key-directory` here). The hidden primary needs this directory because it signs; the anycast instances do not.

**SELinux file contexts** — the bind9.16 package's policy covers `/var/named/*` but does not pre-declare `/var/log/named`. Add the type and relabel before starting the service:

```bash
semanage fcontext -a -t named_log_t "/var/log/named(/.*)?"
restorecon -Rv /var/log/named /var/named
```

### Step 4 — Generate the TSIG zone-transfer key on the staging machine

Generate **once** on the staging machine; transfer the resulting file to every server. Regenerating on each host produces different secrets and AXFR will fail.

```bash
# Bash
./scripts/new-tsig-key.sh -n zone-transfer-key -a hmac-sha384 -o tsig.key

# Python (any host with Python 3.6+)
python3 scripts/new-tsig-key.py -n zone-transfer-key -a hmac-sha384 -o tsig.key
```

Transfer `tsig.key` to every server via approved media, then install identically:

```bash
install -o root -g named -m 0640 tsig.key /etc/named/keys/tsig.key
```

> **Approved-media handling:** treat `tsig.key` as a shared cryptographic secret. Sanitise the staging machine and the removable media in line with your ISSM/ISSO's approved procedure after every distribution event.

### Step 5 — Install the rndc control key (per host)

```bash
rndc-confgen -a -k rndc-key -c /etc/rndc.key -A hmac-sha256 -b 256
chown root:named /etc/rndc.key
chmod 0640 /etc/rndc.key
```

### Step 6 — Install ACLs, named.conf, and zones

Install ACLs everywhere:

```bash
install -o root -g named -m 0640 config/acl.conf /etc/named/acl.conf
```

Edit `/etc/named/acl.conf` and replace the `<<...>>` placeholders and the example unicast IPs with the enclave-internal addresses for the management subnet, the hidden primary, and each anycast instance.

On the **hidden primary**:

```bash
install -o root  -g named -m 0640 config/named-hidden-primary.conf /etc/named.conf
install -o root  -g named -m 0640 config/zones-primary.conf        /etc/named/zones-primary.conf

# /var/named is shipped by the bind9.16 package as mode 1770 root:named
# (sticky bit + group rwx), so 'named' can create the .jnl, .jbk, and
# .signed files next to the master file. No need for a writable subdirectory.
install -o named -g named -m 0640 config/zones/db.root          /var/named/db.root
install -o named -g named -m 0640 config/zones/db.in-addr.arpa  /var/named/db.in-addr.arpa

# Restore SELinux labels — files transferred from approved media carry
# the source context (typically default_t) instead of named_zone_t and
# named will fail to load the zones despite correct Unix ownership.
restorecon -Rv /var/named
```

On each **anycast instance**:

```bash
install -o root -g named -m 0640 config/named-anycast.conf    /etc/named.conf
install -o root -g named -m 0640 config/zones-anycast.conf    /etc/named/zones-anycast.conf
```

Edit `/etc/named.conf` on each host and replace the unicast / anycast IPs (`listen-on`, `query-source address`, `notify-source`, `transfer-source`, and on the primary `also-notify { ... }`) to match the enclave's IP plan.

Validate before starting:

```bash
named-checkconf -z /etc/named.conf
```

> **Air-gapped note:** the enclave's root zone is the trust anchor itself — there is no parent registry. The DS record produced in Step 13 below must be loaded as a static trust anchor on every in-enclave recursive resolver, not submitted to a public registry.

#### Step 6a — (Optional) Deploy unsigned first, sign later

For an initial topology bring-up you may temporarily deploy unsigned to validate the TSIG-protected AXFR + NOTIFY path before the signing stage and trust-anchor distribution. Two equivalent ways per zone:

| | Edit in `zones-primary.conf` |
|---|---|
| **Option A — comment out** | `# dnssec-policy "stig-root";`<br>`# inline-signing yes;` |
| **Option B — explicit unsigned policy** | `dnssec-policy "insecure";`<br>*(omit `inline-signing`)* |

The anycast instances need **no configuration change** — they serve whatever the primary serves. Final production state for the root **MUST be signed**.

### Step 7 — Install the systemd hardening drop-in

On every host:

```bash
install -d -o root -g root -m 0755 \
  /etc/systemd/system/named.service.d

install -o root -g root -m 0644 \
  config/named-hardening.conf \
  /etc/systemd/system/named.service.d/hardening.conf

systemctl daemon-reload
```

### Step 8 — Allow named to bind the anycast address before it exists (anycast instances only)

`anycast-health.sh` is the **sole owner** of the anycast service address on `lo`: it adds the address when the local named is healthy and removes it when not. For that arrangement to survive a fresh boot, named must be able to `listen-on { 198.51.100.1; }` even when the IP has not yet been added — otherwise startup races the health-check by a few seconds and bind() returns `address not available`.

The kernel switch that allows this is `net.ipv4.ip_nonlocal_bind=1` — the same sysctl used by HAProxy, keepalived, and every other anycast/VIP setup. With it set, named's socket binds successfully regardless of whether the IP is currently on an interface; once `anycast-health.sh` adds the IP to `lo`, packets start flowing into the already-listening socket.

```bash
sysctl -w net.ipv4.ip_nonlocal_bind=1
echo 'net.ipv4.ip_nonlocal_bind = 1' > /etc/sysctl.d/99-anycast.conf
```

> **Don't bother with NetworkManager / network-scripts persistence for the anycast IP.** OL8's NetworkManager (1.40) does not manage the `lo` device — `nmcli connection modify lo …` returns `unknown connection 'lo'` — and double-managing an IP that `anycast-health.sh` already owns just creates a race. The health script is the only thing that should ever add or remove `198.51.100.1`.

For the **very first start only**, you may optionally add the IP manually so traffic flows immediately (rather than waiting for `anycast-health.sh` to come up and probe successfully):

```bash
ip -4 addr add 198.51.100.1/32 dev lo
```

The health script will take over from here. On subsequent reboots, no manual step is needed — named starts (binds thanks to `ip_nonlocal_bind`), then `anycast-health.service` starts (`Requires=named.service`), probes, and adds the IP after `ANNOUNCE_AFTER` good probes.

### Step 9 — Configure FRR/BGP (anycast instances only)

```bash
sed -i 's/^bgpd=no/bgpd=yes/'   /etc/frr/daemons
sed -i 's/^zebra=no/zebra=yes/' /etc/frr/daemons

install -o frr -g frr -m 0640 config/routing/frr.conf /etc/frr/frr.conf
```

Edit `/etc/frr/frr.conf` on each host — set the **unique** per-node ASN (RFC 6382), this node's unicast router-id, the upstream peer IP/ASN/password, and the shared anycast `/32`.

```bash
systemctl enable --now frr
vtysh -c 'show bgp summary'
```

### Step 10 — Install the anycast health-check supervisor (anycast instances only)

```bash
install -o root -g root -m 0750 \
  scripts/anycast-health.sh /usr/local/sbin/anycast-health.sh

install -o root -g root -m 0644 \
  config/routing/anycast-health.service \
  /etc/systemd/system/anycast-health.service

systemctl daemon-reload
```

(Started after named — see Step 12.)

### Step 11 — Configure rsyslog forwarding to the in-enclave SIEM

On every host:

```bash
install -o root -g root -m 0644 \
  config/rsyslog-named.conf /etc/rsyslog.d/named.conf
```

Edit `/etc/rsyslog.d/named.conf` and set the in-enclave SIEM address. Use TLS (`@@(o)`) — plain UDP is not acceptable on air-gapped or CUI networks.

```bash
systemctl restart rsyslog
logger -p local5.info "named rsyslog test $(date)"   # verify delivery to in-enclave SIEM
```

> The SIEM's CA certificate must be trusted by every BIND host. Stage the enclave-PKI CA chain alongside the BIND packages and install it via `update-ca-trust extract` or by setting `$DefaultNetstreamDriverCAFile` in `/etc/rsyslog.conf` explicitly.

### Step 12 — Enable and start named, then anycast-health

```bash
systemctl enable --now named
systemctl status named
journalctl -u named --no-pager | tail -20
```

Within ~30 s of the primary starting, every anycast instance should AXFR the root zone:

```bash
# On the primary
journalctl -u named --no-pager | grep -E 'AXFR|sending notifies'

# On each anycast instance
journalctl -u named --no-pager | grep -E 'transferred serial|Transfer status'
ls -la /var/named/slaves/       # zone files must appear here, owner named:named
```

On each anycast instance:

```bash
systemctl enable --now anycast-health.service
vtysh -c 'show bgp ipv4 unicast'           # 198.51.100.1/32 must appear
vtysh -c 'show ip route 198.51.100.1/32'
```

### Step 13 — DNSSEC bootstrap and enclave-wide trust-anchor distribution

With `dnssec-policy "stig-root"` active and `inline-signing yes`, named generates KSK + ZSK under `/var/named/keys/` on first load.

```bash
ls -la /var/named/keys/
rndc dnssec -status .
```

Extract the DS record from the root KSK:

```bash
dnssec-dsfromkey -2 /var/named/keys/K.+013+*.key
```

Distribute the resulting **DS RR** (key tag, algorithm, digest type 2 = SHA-256, digest) to every recursive resolver in the enclave as a static trust anchor. On enclaves where the recursive resolvers are built from the companion [pdns-recursor-ol8-stig](https://github.com/ppradela/pdns-recursor-ol8-stig) repository, add an `addTA(".", "<DS>")` line to `/etc/pdns-recursor/recursor.lua` on each resolver.

> **KSK private key — offline custody:** the KSK private file (`K.+013+<keytag>.private`) should be moved to offline media after first signing converges. Restore it under `/var/named/keys/` only during scheduled rollover windows (typical KSK lifetime ~5 years), then re-archive. The ZSK private key remains on-host for automated re-signing (typical ZSK lifetime ~1 year, ~1 month overlap during rollover).

Distribute the root-hints file (`config/named.root`) to every recursive resolver — it must point at the anycast service addresses, NOT at the public IANA roots.

### Step 14 — Configure firewalld

On every host:

```bash
firewall-cmd --get-active-zones

for svc in $(firewall-cmd --zone=public --list-services); do
  firewall-cmd --permanent --zone=public --remove-service="$svc"
done

firewall-cmd --permanent --zone=public --add-service=ssh
firewall-cmd --permanent --zone=public --add-service=dns

firewall-cmd --reload
firewall-cmd --zone=public --list-all
```

On the **hidden primary**, tighten DNS ingress to operators + anycast instance unicast IPs only:

```bash
firewall-cmd --permanent --zone=public --remove-service=dns
firewall-cmd --permanent --zone=public \
  --add-rich-rule='rule family="ipv4" source address="<<MGMT_SUBNET>>/24" port port="53" protocol="udp" accept'
firewall-cmd --permanent --zone=public \
  --add-rich-rule='rule family="ipv4" source address="<<MGMT_SUBNET>>/24" port port="53" protocol="tcp" accept'
for ip in 192.0.2.21 192.0.2.22 192.0.2.23; do
  firewall-cmd --permanent --zone=public \
    --add-rich-rule="rule family=\"ipv4\" source address=\"${ip}/32\" port port=\"53\" protocol=\"tcp\" accept"
done
firewall-cmd --reload
```

On **anycast instances**, open BGP (TCP/179) to the upstream peer:

```bash
firewall-cmd --permanent --zone=public \
  --add-rich-rule='rule family="ipv4" source address="192.0.2.254/32" port port="179" protocol="tcp" accept'
firewall-cmd --reload
```

---

## Smoke Tests

```bash
# Hidden primary
systemctl status named
dig @192.0.2.10 +norec www.example. A | grep status            # REFUSED
dig @192.0.2.10 . SOA | grep -E 'flags|status'                  # status NOERROR, aa flag
dig @192.0.2.10 . NS +short
dig @192.0.2.10 . DNSKEY +dnssec | grep -E 'DNSKEY|RRSIG'
dig @192.0.2.10 example. NS +noall +answer +authority +additional +nostats | wc -c   # < 512

# Each anycast instance — via unicast AND anycast
named-checkzone . /var/named/slaves/db.root
for ns in 192.0.2.10 192.0.2.21 192.0.2.22 192.0.2.23 198.51.100.1; do
  echo "=== $ns ==="
  dig @$ns . SOA +short
  dig @$ns . NS +short | sort
done
# Expected: identical SOA serial AND identical, sorted NS RRset everywhere

# Zone-transfer ACL — must refuse without TSIG
dig @192.0.2.10 . AXFR | head -5         # "Transfer failed."

# BGP advertisement (on routing fabric)
show bgp ipv4 unicast 198.51.100.1/32 detail
# Expected: one path per healthy anycast node, each with a different origin-ASN

# Withdraw on failure (drain test)
systemctl stop named   # on root-anycast-1
# Confirm path count drops by 1 within (PROBE_INTERVAL * WITHDRAW_AFTER) + BGP timer

# Logs and SIEM
ls -l /var/log/named/
tail /var/log/named/xfer.log /var/log/named/dnssec.log /var/log/named/security.log
journalctl -u rsyslog --no-pager | tail -5
```

---

## BGP Test Router — full end-to-end lab topology (in-enclave)

To exercise BGP peering, ECMP, and health-driven withdraw inside the enclave before going to production, run a fourth OL8 host as the **upstream test router**. It peers with every anycast instance, installs all healthy paths into its FIB via ECMP, and forwards in-enclave client traffic destined for the anycast service IP to whichever node has the best path.

```
                  +-----------------------+
                  |     TEST ROUTER       |   ASN 65000
                  |     192.0.2.254       |   ip_forward=1
                  +-----------+-----------+
                              |
             +----------------+----------------+
             |                |                |
           eBGP             eBGP             eBGP
             |                |                |
        +----+-----+    +----+-----+    +----+-----+
        | anycast-1|    | anycast-2|    | anycast-3|
        | ASN 4..01|    | ASN 4..02|    | ASN 4..03|
        | unicast  |    | unicast  |    | unicast  |
        | 192.0.2  |    | 192.0.2  |    | 192.0.2  |
        |   .21    |    |   .22    |    |   .23    |
        +----+-----+    +----+-----+    +----+-----+
             |                |                |
             +----------------+----------------+
                              |
                              | advertise 198.51.100.1/32
                              v
                       +------v------+
                       |   ANYCAST   |   198.51.100.1
                       +-------------+
                              ^
                              | dig @198.51.100.1 . SOA
                       +------+------+
                       | IN-ENCLAVE  |   (any host with route to 198.51.100.1
                       |   RESOLVER  |    via the test router)
                       +-------------+
```

### Step R1 — Stage and install FRR, enable forwarding

The router is a fourth target host that consumes the same staging bundle as everything else. On the air-gapped router host install both `bind/` and `frr/` — FRR is what the router actually needs; BIND comes along so Step R6's optional in-enclave resolver becomes a config-only step:

```bash
dnf install -y --disablerepo='*' ~/root-stage/bind/*.rpm ~/root-stage/frr/*.rpm

sed -i 's/^bgpd=no/bgpd=yes/'    /etc/frr/daemons
sed -i 's/^zebra=no/zebra=yes/'  /etc/frr/daemons

# Router must forward packets — default OL8 has this OFF.
sysctl -w net.ipv4.ip_forward=1
echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/99-router.conf
```

### Step R2 — Install the router FRR config

```bash
install -o frr -g frr -m 0640 config/routing/frr-router.conf /etc/frr/frr.conf
```

Edit `/etc/frr/frr.conf` and replace:

| Setting | What to set |
|---------|-------------|
| `router bgp 65000` | This router's ASN |
| `bgp router-id 192.0.2.254` | This router's IP on the link to the anycast nodes |
| `neighbor 192.0.2.21 / .22 / .23` | The anycast nodes' **unicast** IPs |
| `remote-as 4200000001 / 02 / 03` | Each node's **per-node** ASN (must match `frr.conf` on the node) |
| `password CHANGE_ME_BGP_AUTH` | Per-pair BGP MD5 password (must match the node) |
| `maximum-paths 8` | At least the number of anycast nodes you operate |
| `198.51.100.1/32` (in `ANYCAST-IN`) | The shared anycast service address |

```bash
systemctl enable --now frr
```

### Step R3 — Open BGP in the firewall

```bash
for ip in 192.0.2.21 192.0.2.22 192.0.2.23; do
  firewall-cmd --permanent --zone=public \
    --add-rich-rule="rule family=\"ipv4\" source address=\"${ip}/32\" port port=\"179\" protocol=\"tcp\" accept"
done
firewall-cmd --reload
```

### Step R4 — Verify peering, paths, and ECMP

```bash
vtysh -c 'show bgp summary'
# Expected: state Established for every neighbour

vtysh -c 'show bgp ipv4 unicast 198.51.100.1/32'
# Expected: one path per healthy anycast node, each tagged with a different
# origin-AS (per-node ASN per RFC 6382). The 'multipath' marker appears
# beside the active paths.

ip route show 198.51.100.1
# Expected (with 3 healthy nodes):
#   198.51.100.1
#       nexthop via 192.0.2.21 dev <iface> weight 1
#       nexthop via 192.0.2.22 dev <iface> weight 1
#       nexthop via 192.0.2.23 dev <iface> weight 1
```

### Step R5 — Exercise the health-driven withdraw

From an in-enclave host that uses this router as its gateway (or `dig` directly on the router, since it now has a route to 198.51.100.1):

```bash
# Baseline — answered by some anycast node
dig @198.51.100.1 . SOA +short

# Drain anycast-1 by stopping named (the health-script will withdraw the IP
# from lo; FRR sees the connected-route change and withdraws the BGP path):
ssh root-anycast-1 systemctl stop named

# Within (PROBE_INTERVAL × WITHDRAW_AFTER) + BGP keepalive ≈ 25 s the path
# count drops on the router:
vtysh -c 'show bgp ipv4 unicast 198.51.100.1/32'
# Expected: one fewer path

# Service remains available — answered by a surviving node:
dig @198.51.100.1 . SOA +short

# Bring it back:
ssh root-anycast-1 systemctl start named
# Within (PROBE_INTERVAL × ANNOUNCE_AFTER) + BGP keepalive ≈ 20 s, path
# re-appears in the BGP table and rejoins the ECMP group.
```

### Step R6 — (Optional) Run an in-enclave resolver on the router

```bash
# BIND was already installed by Step R1's bundle install, so only config is
# needed here. Use the resolver config from the companion
# pdns-recursor-ol8-stig repo (or a BIND-resolver config) with
# 'hint-file "/var/named/named.root";' pointing at 198.51.100.1 — the file
# shipped here (config/named.root) is exactly that. The full chain
# "in-enclave resolver → anycast root → hidden primary" is then exercised
# from a single host without a separate client.
```

> **Production note:** the router config shipped here is a **lab** demonstration of the BGP-anycast contract. Production enclave routers will already exist as part of the network, and the anycast `/32` acceptance, ECMP, BGP MD5, and per-node ASN handling shown here must be implemented on those routers regardless of vendor (Cisco/Juniper/Arista equivalents follow the same shape). The principles — accept only `198.51.100.1/32` from the named anycast peers, enable multipath, require per-pair authentication, install all paths via ECMP, and trust the per-node ASN-distinguishability for telemetry — translate directly.

---

## Operational Runbooks

### Zone change on the root (static, primary only)

```bash
# 1. Edit and bump the SOA serial
vi /var/named/db.root

# 2. Syntax + SOA + glue validation
named-checkzone . /var/named/db.root

# 3. Reload — re-signs (DNSSEC) and triggers NOTIFY automatically
rndc reload .
journalctl -u named --no-pager | tail -20
```

### Adding a new TLD delegation (signed child)

1. Receive the child's DS record via your enclave's approved secure channel.
2. Append to `/var/named/db.root` the NS records (with glue) and the DS line.
3. Bump SOA, `named-checkzone`, `rndc reload .`.
4. Verify validation end-to-end from an in-enclave resolver:
   ```bash
   dig @<enclave-resolver> www.newtld. +dnssec +adflag
   # Expected: 'ad' flag set
   ```

### Key rollover (KSK or ZSK)

`dnssec-policy` runs ZSK rollover unattended.

**KSK rollover** (typical lifetime ~5 years) requires the offline KSK private to be temporarily restored on the primary:

```bash
# Stage the KSK private from offline media:
install -o named -g named -m 0600 \
  /media/offline/K.+013+<keytag>.private \
  /var/named/keys/K.+013+<keytag>.private

# Force the rollover
rndc dnssec -rollover -key <keytag> .

# Watch progression
watch -n10 'rndc dnssec -status .'

# After the new DS record has been published to every in-enclave resolver
# AND the old KSK is fully retired, sanitise the on-host private file
shred -u /var/named/keys/K.+013+<oldkeytag>.private
```

Re-archive the new KSK private to offline media; **do not** leave the private file on-host outside an active rollover window. Distribute the new trust anchor to every in-enclave resolver before the old anchor retires from the zone.

### Adding a new anycast instance

1. Bring up the OL8 host with the unicast management IP only.
2. Walk through Steps 1–12 on the new host.
3. Add the new host's unicast IP to `transfer_peers`, `trusted_query`, and `also-notify` on the **primary**, then `rndc reload`.
4. Allocate a fresh per-node ASN — do NOT reuse a retired one.
5. Verify zone transfer and the new BGP advertisement.

### Withdrawing a node for maintenance

```bash
# On the node to be drained:
systemctl stop anycast-health.service
# anycast-health.sh removes 198.51.100.1 from lo on exit (trap).
# FRR withdraws the prefix within one keepalive interval.

# To re-introduce:
systemctl start anycast-health.service
```

---

## Maintenance Schedule

| Task | Frequency |
|------|-----------|
| Stage updated `bind9.16` and `frr` RPMs on staging machine; schedule enclave patching | Monthly |
| Review `acl.conf` against current enclave network topology | On every network change |
| Verify SOA serial parity across primary + every anycast instance | Daily (or via monitoring) |
| Inspect `xfer.log`, `dnssec.log`, `security.log` for unexpected failures | Daily (or via SIEM alerting) |
| Confirm `rndc dnssec -status .` shows healthy state | Weekly |
| Confirm the anycast `/32` is advertised from every healthy node | Hourly (route monitor) |
| Re-distribute root trust anchor to every in-enclave resolver after rollover | Per rollover |
| Audit firewalld ingress — primary narrow to mgmt + anycast unicast | Quarterly |
| Audit FRR neighbour passwords and per-node ASN allocations | Quarterly |
| Rotate TSIG keys — generate on staging, transfer via approved media, swap, retire | Annually |
| Verify offline KSK media integrity (sha256 + restore drill) | Annually |
| Run smoke tests after any configuration change | After every change |

---

## Key Lessons — What NOT to Do on OL8

Most of these affect both internet-connected and air-gapped deployments. Air-gapped specifics are flagged.

### Anycast: never source outbound from the anycast IP

`query-source address 198.51.100.1;` looks symmetric and is wrong. Replies from the hidden primary (AXFR responses) would be routed back to *some* anycast node — usually not the one that asked — and dropped. uRPF / anti-spoof filters on the upstream BGP peer also drop packets sourced from a /32 not in the route table for that node. Always pin `query-source`, `transfer-source`, `notify-source` to the **unicast** IP.

### Anycast: never advertise the prefix unconditionally

A node that has the anycast IP statically on `lo` but cannot serve the zone (named crashed, AXFR never completed, zone expired) becomes a black hole. The supplied `anycast-health.sh` + FRR `redistribute connected` combination guarantees the prefix is advertised only while a local probe (`dig @127.0.0.1 . SOA`) succeeds. Default-fail-safe at startup ensures a stuck script cannot leave a stale advertisement.

### `anycast-health.service` must use `Wants=named.service`, never `Requires=`

The health-check service exists precisely to **observe a failing named** and withdraw the anycast prefix when probes fail. Coupling it to named with `Requires=named.service` defeats that: systemd will stop the watcher every time named stops, the script's exit trap removes the IP from `lo` (good), and then nothing is left running to detect when named comes back — so when you `systemctl start named` afterwards, the IP stays withdrawn until you manually restart `anycast-health` too. Worse, on a real named crash with `Restart=` not configured, the watcher is killed at the worst possible moment.

The supplied unit uses `Wants=named.service` (pull-in only, no lifecycle coupling) plus `After=named.service` (boot ordering only). The watcher then runs continuously, regardless of named's state, and the dig probe is what controls whether the anycast IP is on `lo`. The smoke-test sequence `systemctl stop named` → wait → `systemctl start named` should leave `anycast-health` `Active: active (running)` throughout; if it shows `Active: inactive (dead)` after stopping named, the unit has `Requires=named.service` and needs to be patched.

### Anycast: don't apply `no-export` to the anycast route on the originator

It's tempting to mark the anycast `/32` with the `no-export` BGP community on the anycast nodes "so it doesn't leak beyond the directly-connected router". This is **wrong**: `no-export` blocks the route at *every* eBGP boundary — including the very peering between the anycast node and the upstream router. BGP on the originating node will silently keep the route in its local RIB and report `not advertised to EBGP peer`, the session stays Established, and `PfxRcd` stays at 0 on the router. The supplied `frr.conf` therefore does **not** set `no-export`; if you actually need to scope re-advertisement, do it on the *router's* outbound filter, not on the anycast originator. If you ever see `Community: no-export` on the anycast node's BGP RIB next to your service `/32`, that's the bug.

### Anycast: per-node ASNs are required (RFC 6382)

Reusing the same ASN on every anycast node makes BGP best-path selection unable to distinguish individual nodes. Operational telemetry and incident response both depend on the upstream BGP table showing different origin-ASNs per node. The supplied `frr.conf` makes this explicit; replace the placeholder ASN per node and never share.

### `dnssec-enable` — removed in BIND 9.16

`dnssec-enable yes;` is a 9.10/9.11 directive. In 9.16 it is removed; including it produces `unknown option 'dnssec-enable'`. DNSSEC is unconditionally enabled; control is via `dnssec-policy` and `inline-signing`.

### `dnssec-validation` on an authoritative server

Leaving the implicit default (`auto`) makes named try to load the IANA root key — pointless on an authoritative-only server, and a **permanent source of log noise on an air-gapped enclave** that cannot reach root-anchors.xml. Set `dnssec-validation no;` explicitly.

### `allow-transfer { 192.0.2.21; };` is **not** TSIG-enforced

An IP-only `allow-transfer` clause allows an unauthenticated peer at that IP to AXFR the zone. The TSIG requirement comes from the `key` clause inside the ACL (see `transfer_peers` in `acl.conf`).

### Identical TSIG secret on both ends, byte for byte

Re-running `new-tsig-key.sh` on each host produces a different secret each time and AXFR fails with `tsig verify failure`. Generate the key **once on the staging machine**, then copy the file (via approved media) to every primary and anycast instance.

### Air-gapped specific — Trust anchor *is* the root KSK

Public DNSSEC validation depends on IANA's root key. Inside an enclave with no internet path, the chain of trust **starts and ends within the enclave** — the root zone published by this infrastructure IS the trust anchor. Every in-enclave resolver must receive the root KSK DS record as a static trust anchor, and a fresh copy after every KSK rollover. Track this as part of every key rollover.

### Air-gapped specific — KSK offline custody operational risk

Storing the KSK private key offline reduces compromise risk but introduces availability risk: if the offline media is lost or corrupted, the KSK can never be rolled, signatures eventually expire, and the entire enclave's DNS goes bogus. Keep **at least two** offline copies on independent media, in physically separated approved storage; verify integrity (sha256) annually with a restore drill on a sandboxed test host.

### Air-gapped specific — root-hints, not IANA hints

Resolvers in the enclave must use the supplied `config/named.root` file, which points at the anycast service addresses. Substituting the public IANA root-hints file (the one shipped by every resolver vendor) would cause queries to leave the enclave — or fail outright if there is no path out. Audit every resolver's hint-file path quarterly.

### `restorecon -Rv /var/named` is mandatory after `install`

Files transferred from approved media into `/var/named/` inherit the *source* SELinux context — typically `default_t` — instead of `named_zone_t`. `named_t` cannot read those, and named fails to load the zone with `permission denied` on the master file. Run `restorecon -Rv /var/named` after every `install` into that tree.

### `inline-signing yes` + manual edits to the zone file

When `inline-signing yes` is active, named maintains the signed copy in `db.root.signed` and a journal in `db.root.jnl`. Editing `db.root` directly is fine **as long as you bump the SOA serial and run `rndc reload .`** — never edit the `.signed` file, never delete the `.jnl` while named is running.

### `query-source address` on a multi-homed host

If the host has multiple addresses, BIND will (by default) source outbound queries from whichever interface the kernel routes the destination to. Enclave firewalls that expect a specific source IP will then drop the response. Always set `query-source address <unicast IP>;` and `transfer-source <unicast IP>;` explicitly. On anycast nodes especially: the kernel may otherwise select the anycast IP as source for some destination — see "never source outbound from the anycast IP" above.

### Referral payload exceeding 512 octets on the root

A delegation referral that does not fit in 512 octets forces non-EDNS clients to retry over TCP. Keep the NS RRset small (two records is correct for a private/enclave root), and ensure glue A records match the authoritative A records. Verify with:

```bash
dig +noall +answer +authority +additional example. NS | wc -c
```

### Boot ordering: `network.target` is not enough — wait for `network-online.target`

The stock `named.service` has `After=network.target`. That only signals the network *stack* is up; it does **not** wait for interfaces to have IPs assigned. The supplied drop-in adds `Wants=network-online.target` and `After=network-online.target`. Make sure that service is enabled:

```bash
systemctl enable --now NetworkManager-wait-online.service
systemctl is-enabled NetworkManager-wait-online.service   # → enabled
```

### `CapabilityBoundingSet` bounds **root**, not just the post-drop user

The EL stock `named.service` does **not** set `User=named` — named starts as root, binds port 53, then calls `setuid(named)` itself via the `-u named` flag. `CapabilityBoundingSet=` is the *upper bound on capabilities for the entire service lifetime*, including the root startup phase. Restricting it to just `CAP_NET_BIND_SERVICE` strips:

- `CAP_DAC_READ_SEARCH` — root can no longer bypass DAC to read files it doesn't own. The zone files (`named:named` mode `0640`) become unreadable by root, and `ExecStartPre=/usr/sbin/named-checkconf -z` fails with `loading from master file … failed: permission denied`. **No SELinux AVC** is logged — the denial happens at the DAC layer before the LSM is consulted.
- `CAP_SETUID` / `CAP_SETGID` — root can no longer drop to user `named`.

The supplied drop-in therefore keeps four caps in the bounding set: `CAP_NET_BIND_SERVICE`, `CAP_SETUID`, `CAP_SETGID`, `CAP_DAC_READ_SEARCH`. Only `CAP_NET_BIND_SERVICE` is in `AmbientCapabilities=`, so after the `setuid(named)` only that one survives.

### `named.service.d/hardening.conf` — OL8 (systemd 239) constraints

Several hardening directives implicitly force `NoNewPrivileges=true`, which blocks the SELinux domain transition `init_t → named_t` (AVC: `nnp_transition`). The kernel locks NNP on as soon as any one of these is set:

> `SystemCallFilter=`, `RestrictNamespaces=`, `LockPersonality=`, `RestrictRealtime=`, `ProtectKernelTunables=`, `ProtectKernelModules=`, `MemoryDenyWriteExecute=`, `PrivateDevices=`

The supplied drop-in excludes all of them. SELinux mandatory access control covers the equivalent ground on OL8.

Other OL8 (systemd 239) constraints:

1. **`ProtectSystem=strict` is unsafe on OL8.** Use `ProtectSystem=full`.
2. **List-type keys accumulate.** Empty assignment before redefining `CapabilityBoundingSet=` / `SystemCallFilter=`.
3. **`ProtectHostname=` / `ProtectClock=` / `RestrictSUIDSGID=` / `ProtectKernelLogs=`** are not on systemd 239 — silent parse failures.
4. **`ReadWritePaths=` requires every listed path to exist at service start**, otherwise `Failed at step NAMESPACE: No such file or directory` is logged with no indication of which path is missing. The supplied drop-in lists only `/var/named` and `/var/log/named`, both created in Step 3.

### Air-gapped specific — SIEM CA must be pre-staged

rsyslog TLS forwarding (`@@(o)`) requires the SIEM's CA certificate chain to be trusted by the host. On an air-gapped host with no path to public CAs, the enclave PKI CA must be explicitly configured. If rsyslog logs show TLS handshake failures, check `$DefaultNetstreamDriverCAFile` in `/etc/rsyslog.conf` and confirm the CA file is readable.

### Operational: never serve second-level zones from the root

The root delegates **only** top-level domains. Co-hosting (say) `mission.example` directly in `db.root` for "convenience" breaks DNSSEC validation at the moment a resolver expects the chain to walk `.` → `example.` → `mission.example.` — the resolver looks for a DS record for `mission.example` in `example.`, doesn't find one because you skipped the intermediate zone, and the answer comes back bogus. Always run `mission.example` as its own zone on `example.`'s name servers and let the delegation chain stay intact.

### Operational: SOA serial discipline

Every zone-file edit on the primary **must** bump the SOA serial. Without a higher serial, the anycast instances treat the IXFR/AXFR as unchanged and silently skip the transfer. The supplied templates use `YYYYMMDDNN` (RFC 1912 §2.2).

---

## License

MIT — free to use, modify, and distribute.

---

## Author

**Przemysław Pradela**

Built through real production deployment and iterative troubleshooting on Oracle Linux 8.

[![GitHub](https://img.shields.io/badge/GitHub-ppradela-181717?logo=github)](https://github.com/ppradela)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Przemysław%20Pradela-0A66C2?logo=linkedin)](https://www.linkedin.com/in/przemyslaw-pradela)
[![Website](https://img.shields.io/badge/Website-pradela.ovh-4A90D9)](https://pradela.ovh)

Contributions and issue reports welcome.
