# Networking Protocol Packets & Encapsulation Combinations

A practical reference for designing, testing, and implementing a hex packet decoder. 
It catalogs networking protocols by layer, explains the exact header fields that chain one protocol into the next, and lists common real-world encapsulation combinations from simple LAN frames to deeply nested carrier and cloud overlay packets.

## 1. How a Protocol Decoder Chains Layers

A packet decoder starts with a known link-layer framing type (for example, `Ethernet II`, `IEEE 802.3`, or `PPP`) and recursively hands the remaining byte slice to the next dissector based on a **dispatcher field** in the current header:

- **Layer 2 → Layer 2.5 / 3**: EtherType (2 bytes in Ethernet II), TPID (802.1Q / QinQ), LLC DSAP/SSAP (802.3), or PPP Protocol ID.
- **Layer 2.5 → Inner Layer 2 / 3**: MPLS Bottom-of-Stack (`S`) bit, Pseudowire Control Word, GRE Protocol Type, VXLAN fixed Ethernet assumption, or GENEVE Protocol Type.
- **Layer 3 → Layer 4 / Routing / Tunnel**: IPv4 `Protocol` (1 byte) or IPv6 `Next Header` (1 byte).
- **Layer 4 → Layer 5–7**: TCP/UDP/SCTP source and destination port numbers, plus payload magic-byte heuristics (for protocols running on non-standard ports such as TLS, HTTP, or QUIC).

In HPD, which wraps Wireshark's `tshark` engine, this recursive chain is summarized as a colon-delimited stack such as:

```text
eth:ethertype:ip:udp:geneve:eth:ethertype:ip:tcp
```

Tracking `(start_offset, byte_length, bit_mask, field_name, decoded_value)` at every node enables interactive two-way highlighting between a hex dump and the decoded protocol tree.

---

## 2. Protocol Packet Taxonomy by Layer

### 2.1 Layer 2 — Data Link, Framing, Switching & Access

| Protocol | Primary Role | Typical Header / Framing | Dispatcher / Identifier |
| :--- | :--- | :--- | :--- |
| **Ethernet II** | Standard LAN framing | 14 bytes (Dst MAC, Src MAC, EtherType) | EtherType (e.g., `0x0800` IPv4, `0x86DD` IPv6) |
| **IEEE 802.3 + LLC/SNAP** | Legacy / control frames (e.g., STP, IS-IS) | 14 bytes (Length ≤ `0x05DC`) + LLC (3 B) + optional SNAP (5 B) | DSAP/SSAP (e.g., `0x42` STP, `0xFE` OSI/IS-IS) |
| **IEEE 802.1Q (VLAN)** | Single VLAN tag | 4 bytes inserted before inner EtherType | TPID `0x8100`, 12-bit VID |
| **IEEE 802.1ad (QinQ)** | Stacked service-provider VLAN tag | 4 bytes outer + 4 bytes inner | Outer TPID `0x88A8` (or `0x8100` in legacy QinQ) |
| **IEEE 802.11 (Wi-Fi)** | Wireless LAN framing | 24–30 bytes (Mgmt, Ctrl, Data frames) | Frame Control Type/Subtype; LLC/SNAP inside Data |
| **PPP / PPPoE** | Point-to-point & broadband access | PPP: 2–4 B; PPPoE Session: 6 B + PPP (2 B) | EtherType `0x8863` (Discovery), `0x8864` (Session) |
| **ARP / RARP** | IPv4 ↔ MAC resolution | 28 bytes (for Ethernet + IPv4) | EtherType `0x0806` (ARP), `0x8035` (RARP) |
| **STP / RSTP / MSTP** | Loop-free Layer 2 topology | BPDU over 802.3/LLC | Dst MAC `01:80:C2:00:00:00`, DSAP `0x42` |
| **LLDP** | Vendor-neutral neighbor discovery | TLV list | EtherType `0x88CC`, Dst MAC `01:80:C2:00:00:0E` |
| **CDP / UDLD** | Cisco discovery & unidirectional link detection | LLC/SNAP over 802.3 | OUI `0x00000C`, PID `0x2000` (CDP) / `0x0111` (UDLD) |
| **LACP (802.3ad)** | Link aggregation negotiation | 110 bytes fixed | EtherType `0x8809`, Slow Protocol subtype `0x01` |
| **EAP / EAPoL (802.1X)** | Port-based / Wi-Fi authentication | EAPoL: 4 B + EAP header (4 B) | EtherType `0x888E` |
| **MACsec (802.1AE)** | Hop-by-hop Layer 2 encryption | SecTAG (8–16 B) + encrypted payload + ICV (16 B) | EtherType `0x88E5` |

### 2.2 Layer 2.5 — Labeling, Tunneling & Network Virtualization Overlays

| Protocol | Primary Role | Overhead / Base Header | Encapsulation Key / Next Layer |
| :--- | :--- | :--- | :--- |
| **MPLS** | Label-switched forwarding | 4 bytes per label (20-bit Label, 3-bit TC/EXP, 1-bit BoS, 8-bit TTL) | EtherType `0x8847` (unicast) / `0x8848` (multicast) |
| **PWETHCW** | MPLS Ethernet pseudowire control word | 4 bytes after bottom MPLS label | Precedes inner Ethernet II frame |
| **VXLAN** | L2 overlay over L3 UDP | 8 bytes (Flags, 24-bit VNI) | UDP Dst Port `4789` → inner Ethernet |
| **GENEVE** | Extensible L2/L3 overlay over UDP | 8 bytes + variable TLV Options | UDP Dst Port `6081` → Protocol Type (`0x6558` = Eth) |
| **NVGRE** | GRE-based L2 virtualization | 8 bytes (GRE + 24-bit VSID) | IP Proto `47`, GRE Proto `0x6558` |
| **GRE** | Generic tunneling | 4 bytes base (+ Key/Seq/Checksum if flagged) | IP Proto `47` → EtherType in GRE header |
| **GTP-U / GTP-C** | Mobile core (4G/5G) tunneling | 8 bytes base (+ optional extensions) | UDP Port `2152` (GTP-U), `2123` (GTP-C) |
| **L2TP** | Legacy VPN / ISP tunneling | 6–12 bytes (v2) or variable (v3) | UDP Port `1701` (v2) or IP Proto `115` (v3) |
| **IP-in-IP (IPIP)** | IPv4 inside IPv4 | 0 extra bytes (outer IPv4 directly wraps inner IPv4) | IP Proto `4` |
| **6in4 / 6over4** | IPv6 inside IPv4 | 0 extra bytes | IP Proto `41` |
| **IPsec AH** | Authentication & integrity (no encryption) | 12 bytes + variable ICV | IP Proto `51` → Next Header |
| **IPsec ESP** | Confidentiality + integrity | 8 bytes (SPI, Seq) + encrypted payload + ICV | IP Proto `50` (or UDP `4500` for NAT-T) |
| **WireGuard** | Modern encrypted L3 VPN | 32 B handshake/data headers + AEAD payload | UDP (commonly `51820`) |

### 2.3 Layer 3 — Network, Multicast, Routing & Redundancy

| Protocol | Primary Role | Encapsulation | Key Identifier |
| :--- | :--- | :--- | :--- |
| **IPv4** | Connectionless L3 forwarding | Ethernet II (`0x0800`), 20–60 B header | `Protocol` field chains to L4/tunnel |
| **IPv6** | 128-bit L3 forwarding | Ethernet II (`0x86DD`), 40 B fixed + ext. headers | `Next Header` chains ext. headers and L4 |
| **ICMP** | IPv4 errors & diagnostics (`ping`, `traceroute`) | IPv4 Proto `1` | Type/Code (e.g., Type `8` Echo Req, `0` Reply) |
| **ICMPv6** | IPv6 errors, Echo & Neighbor Discovery (NDP) | IPv6 Next Header `58` | Type/Code (e.g., `128/129` Echo, `135/136` NS/NA) |
| **IGMP** | IPv4 multicast group management | IPv4 Proto `2` | Versions v1, v2, v3 |
| **MLD** | IPv6 multicast group management | ICMPv6 (Next Header `58`) | Types `130–132` (v1), `143` (v2) |
| **OSPFv2 / v3** | Link-state interior routing | IPv4/IPv6 Proto `89` | Hello, DBD, LSR, LSU, LSAck |
| **BGP** | Autonomous system exterior routing | TCP Port `179` | Open, Update, Notification, Keepalive |
| **IS-IS** | Carrier/DC link-state routing | Directly over 802.3/LLC (`0xFEFE`) | Dst MAC `01:80:C2:00:00:14` (L1) / `:15` (L2) |
| **EIGRP** | Hybrid interior routing | IPv4/IPv6 Proto `88` | Hello, Update, Query, Reply, Ack |
| **RIP / RIPv2 / RIPng** | Distance-vector routing | UDP Port `520` (v1/v2) / `521` (RIPng) | Request, Response |
| **PIM** | Protocol-Independent Multicast | IPv4/IPv6 Proto `103` | Hello, Join/Prune, Register |
| **VRRP** | Standards-based first-hop redundancy | IPv4/IPv6 Proto `112` | Multicast `224.0.0.18` / `ff02::12` |
| **HSRP** | Cisco first-hop redundancy | UDP Port `1985` (v1/v2) | Multicast `224.0.0.2` / `224.0.0.102` |
| **BFD** | Sub-second forwarding failure detection | UDP Port `3784` (single-hop) / `4784` (multi-hop) | Control & Echo packets |

### 2.4 Layer 4 — Transport Protocols

| Protocol | Primary Role | Base Header | Key Identifier & Notable Fields |
| :--- | :--- | :--- | :--- |
| **TCP** | Reliable, ordered byte stream | 20–60 bytes | IP Proto `6`; Seq/Ack, Flags (`SYN`, `ACK`, `FIN`, `RST`, `PSH`), Window, Options (MSS, SACK, Timestamps, WScale) |
| **UDP** | Lightweight connectionless datagrams | 8 bytes | IP Proto `17`; Src/Dst Port, Length, Checksum |
| **UDP-Lite** | Partial-checksum datagrams (voice/video) | 8 bytes | IP Proto `136`; Checksum Coverage field |
| **SCTP** | Multi-homed, message-oriented reliable transport | 12 bytes + TLV Chunks | IP Proto `132`; Verification Tag, DATA/SACK/INIT chunks |
| **DCCP** | Congestion-controlled unreliable transport | 12–16 bytes | IP Proto `33`; Service Code, Packet Type |
| **QUIC** | Encrypted, multiplexed transport (HTTP/3 base) | Long/Short Header over UDP | UDP Port `443` (typically); Connection IDs, Version, Frames |

### 2.5 Layer 5–7 — Application, Security, Management & Data Protocols

| Category | Protocols | Typical Transport & Port |
| :--- | :--- | :--- |
| **Web & APIs** | HTTP/1.1, HTTP/2, gRPC, WebSocket, HTTP/3 | TCP `80`/`443` (H1/H2/WS/gRPC); UDP `443` (H3 over QUIC) |
| **Security & Auth** | TLS 1.2/1.3, DTLS, SSH, Kerberos, RADIUS, LDAP/LDAPS | TCP `443` (TLS), `22` (SSH), `88` (Kerb), `389`/`636` (LDAP); UDP `1812`/`1813` (RADIUS) |
| **Naming & Addressing** | DNS, DoT, mDNS, LLMNR, DHCP, DHCPv6 | UDP/TCP `53` (DNS), TCP `853` (DoT), UDP `5353` (mDNS), UDP `67`/`68` (DHCP), `546`/`547` (DHCPv6) |
| **File & Email** | FTP, SMTP, IMAP, POP3, SMB, NFS | TCP `21` (FTP), `25`/`587` (SMTP), `143`/`993` (IMAP), `110`/`995` (POP3), `445` (SMB), `2049` (NFS) |
| **Network Ops & Time** | SNMP (v1/v2c/v3), NTP, PTP (IEEE 1588), Syslog, NetFlow/IPFIX, IPMI | UDP `161`/`162` (SNMP), `123` (NTP), `319`/`320` or Eth `0x88F7` (PTP), `514` (Syslog), `623` (IPMI) |
| **Real-Time Media** | SIP, RTP, RTCP, RTSP | UDP/TCP `5060`/`5061` (SIP), dynamic even/odd UDP (RTP/RTCP) |
| **Databases** | MySQL, PostgreSQL, Redis, MongoDB | TCP `3306` (MySQL), `5432` (Postgres), `6379` (Redis), `27017` (MongoDB) |
| **IoT & Industrial** | MQTT, CoAP, Modbus TCP, BACnet | TCP `1883`/`8883` (MQTT), UDP `5683` (CoAP), TCP `502` (Modbus), UDP `47808` (BACnet) |

---

## 3. Common Protocol Combinations & Encapsulation Stacks

A real packet decoder is most useful when it handles **combinations** (stacks) gracefully—especially when protocols repeat inside the same frame (such as nested Ethernet, nested IPv4, or stacked MPLS labels).

### 3.1 Everyday Client-Server & Web Stacks

- **Standard HTTP**: `Ethernet II → IPv4/IPv6 → TCP → HTTP/1.1`
- **HTTPS (TLS 1.2/1.3)**: `Ethernet II → IPv4/IPv6 → TCP → TLS → [encrypted HTTP/1.1 or HTTP/2]`
- **HTTP/3 (QUIC)**: `Ethernet II → IPv4/IPv6 → UDP → QUIC → [encrypted TLS 1.3 handshake + HTTP/3 frames]`
- **DNS Query/Response**: `Ethernet II → IPv4/IPv6 → UDP (53) → DNS` *(falls back to TCP `53` for large replies or zone transfers)*
- **SSH Session**: `Ethernet II → IPv4/IPv6 → TCP (22) → SSH`
- **Database Wire Traffic**: `Ethernet II → IPv4 → TCP (3306) → MySQL` *(similarly `5432` → PostgreSQL)*
- **FTP Control / Email**: `Ethernet II → IPv4 → TCP (21) → FTP` and `Ethernet II → IPv4 → TCP (25) → SMTP`

### 3.2 LAN, Diagnostics & First-Hop Redundancy Stacks

- **ARP Resolution**: `Ethernet II (0x0806) → ARP` *(no IP header)*
- **IPv4 Ping**: `Ethernet II → IPv4 (Proto 1) → ICMP (Echo Request/Reply)`
- **IPv6 Ping / Neighbor Discovery**: `Ethernet II → IPv6 (Next Header 58) → ICMPv6`
- **DHCPv4 Lease**: `Ethernet II → IPv4 → UDP (68→67) → DHCP`
- **Spanning Tree**: `IEEE 802.3 → LLC (DSAP 0x42) → STP/RSTP/MSTP`
- **Wi-Fi Authentication (802.1X)**: `IEEE 802.11 / Ethernet II → EAPoL (0x888E) → EAP`
- **Cisco Discovery / Loop Guard**: `IEEE 802.3 → LLC → SNAP → CDP` *(or `UDLD`)*
- **First-Hop Redundancy**: `Ethernet II → IPv4 (Proto 112) → VRRP` vs. `Ethernet II → IPv4 → UDP (1985) → HSRP`
- **Time Synchronization**: `Ethernet II → IPv4 → UDP (123) → NTP` vs. `Ethernet II (0x88F7) → PTP` *(or over UDP `319/320`)*
- **Management & Monitoring**: `Ethernet II → IPv4 → UDP (161) → SNMP` and `Ethernet II → IPv4 → UDP (623) → IPMI (RMCP/ASF)`

### 3.3 Routing Protocol Stacks

Routing protocols sit at different layers—a classic test case for decoder flexibility:

- **IS-IS (Layer 2 directly)**: `IEEE 802.3 → LLC (0xFEFE) → IS-IS` *(no IP header)*
- **OSPF (Layer 3 directly)**: `Ethernet II → IPv4/IPv6 (Proto 89) → OSPF`
- **OSPF with IPsec AH**: `Ethernet II → IPv4 (Proto 51) → AH → OSPF (89)`
- **EIGRP (Layer 3 directly)**: `Ethernet II → IPv4/IPv6 (Proto 88) → EIGRP`
- **PIM Multicast**: `Ethernet II → IPv4/IPv6 (Proto 103) → PIM`
- **RIPv2 (over UDP)**: `Ethernet II → IPv4 → UDP (520) → RIPv2`
- **BGP (over TCP)**: `Ethernet II → IPv4/IPv6 → TCP (179) → BGP`
- **MPLS LDP**: `Ethernet II → IPv4 → TCP/UDP (646) → LDP`

### 3.4 VLAN & Campus Tagging Combinations

- **Single VLAN Access/Trunk**: `Ethernet II → 802.1Q (0x8100) → IPv4 → TCP`
- **QinQ (Double-Tagged Provider Frame)**: `Ethernet II → 802.1ad (0x88A8) → 802.1Q (0x8100) → IPv4/IPv6 → UDP/TCP`
- **VLAN-Tagged ARP**: `Ethernet II → 802.1Q → ARP`

### 3.5 Cloud, Data Center Overlays & Virtualization Stacks

These packets contain **outer** (underlay) headers wrapped around **inner** (tenant/overlay) Ethernet + IP frames—making recursive decoding essential:

- **GENEVE (HPD default sample, 7 protocols)**:
  `Ethernet II → IPv4 → UDP (6081) → GENEVE → Ethernet II → IPv4 → TCP`
- **VXLAN**:
  `Ethernet II → IPv4/IPv6 → UDP (4789) → VXLAN → Ethernet II → [optional 802.1Q] → IPv4/IPv6 → TCP/UDP`
- **GRE (L3 IP-in-GRE)**:
  `Ethernet II → IPv4 (Proto 47) → GRE (0x0800) → IPv4 → ICMP/TCP`
- **GRE Transparent Ethernet (L2)**:
  `Ethernet II → IPv4 (Proto 47) → GRE (0x6558) → Ethernet II → IPv4 → TCP`
- **VLAN-Tagged Underlay + VXLAN**:
  `Ethernet II → 802.1Q → IPv4 → UDP (4789) → VXLAN → Ethernet II → IPv4 → UDP → DNS`

### 3.6 MPLS & Carrier / Service-Provider Nested Stacks

- **MPLS L2VPN / Pseudowire (HPD 8-protocol sample)**:
  `Ethernet II → MPLS (Label 18, S=0) → MPLS (Label 16, S=1) → PWETHCW → Ethernet II → 802.1Q → IPv4 → ICMP`
- **MPLS L3VPN**:
  `Ethernet II → MPLS (Transport Label, S=0) → MPLS (VPN Label, S=1) → IPv4/IPv6 → TCP/UDP`
- **MPLS + Segment Routing / VLAN**:
  `Ethernet II → 802.1Q → MPLS (×3 stack) → IPv6 → ICMPv6`
- **ICMPv6 over IPv6 over PPP** *(listed in HPD samples)*:
  `PPP → IPv6 (Next Header 58) → ICMPv6`

### 3.7 VPN, Tunneling & Encrypted Transport Stacks

- **IPsec Transport Mode (ESP)**: `Ethernet II → IPv4 (Proto 50) → ESP → [encrypted L4]`
- **IPsec Tunnel Mode with NAT-T**: `Ethernet II → IPv4 → UDP (4500) → ESP → [encrypted inner IPv4/IPv6 packet]`
- **IPsec AH + Transport**: `Ethernet II → IPv4 (Proto 51) → AH → TCP/UDP/OSPF`
- **WireGuard Tunnel**: `Ethernet II → IPv4/IPv6 → UDP (51820) → WireGuard → [encrypted inner IP packet]`
- **IP-in-IP / 6in4**: `Ethernet II → IPv4 (Proto 4) → IPv4 → TCP` or `Ethernet II → IPv4 (Proto 41) → IPv6 → ICMPv6`
- **MACsec Link Encryption**: `Ethernet II → MACsec (0x88E5) → [encrypted payload]`

### 3.8 Telecom, Mobile Core & Broadband Access Stacks

- **PPPoE Broadband Session**: `Ethernet II (0x8864) → PPPoE → PPP → IPv4/IPv6 → TCP/UDP`
- **5G/LTE User Plane (GTP-U)**: `Ethernet II → IPv4/IPv6 → UDP (2152) → GTP-U → Inner IPv4/IPv6 → TCP/UDP/HTTP`
- **Telco Signaling (SCTP)**: `Ethernet II → IPv4/IPv6 (Proto 132) → SCTP → Diameter / S1AP / NGAP`
- **L2TP VPN**: `Ethernet II → IPv4 → UDP (1701) → L2TP → PPP → IPv4 → TCP`

### 3.9 IoT, Messaging & Real-Time Media Stacks

- **IoT Telemetry (MQTT)**: `Ethernet II → IPv4/IPv6 → TCP (1883) → MQTT` *(or TCP `8883` → TLS → MQTT)*
- **Constrained IoT (CoAP)**: `Ethernet II → IPv4/IPv6 → UDP (5683) → CoAP`
- **VoIP Call Setup & Media**: `Ethernet II → IPv4 → UDP (5060) → SIP` and `Ethernet II → IPv4 → UDP → RTP`

---

## 4. Dispatcher Values Quick Reference

When building a custom parser, these lookup tables drive the recursive layer transition.

### 4.1 Common EtherTypes (Ethernet II / 802.1Q / GRE)

| Value (Hex) | Protocol |
| :--- | :--- |
| `0x0800` | IPv4 |
| `0x0806` | ARP |
| `0x6558` | Transparent Ethernet Bridging (inside GRE/GENEVE) |
| `0x8100` | IEEE 802.1Q VLAN Tag |
| `0x86DD` | IPv6 |
| `0x8809` | Slow Protocols (LACP) |
| `0x8847` | MPLS Unicast |
| `0x8848` | MPLS Multicast |
| `0x8863` | PPPoE Discovery |
| `0x8864` | PPPoE Session |
| `0x888E` | EAPoL (802.1X) |
| `0x88A8` | IEEE 802.1ad (QinQ outer tag) |
| `0x88CC` | LLDP |
| `0x88E5` | MACsec (802.1AE) |
| `0x88F7` | PTP (IEEE 1588) |

### 4.2 Common IPv4 Protocol / IPv6 Next Header Numbers

| Value (Dec) | Protocol |
| :--- | :--- |
| `1` | ICMP (IPv4) |
| `2` | IGMP |
| `4` | IP-in-IP (IPv4 encapsulation) |
| `6` | TCP |
| `17` | UDP |
| `33` | DCCP |
| `41` | IPv6-in-IPv4 (6in4) |
| `47` | GRE |
| `50` | IPsec ESP |
| `51` | IPsec AH |
| `58` | ICMPv6 |
| `88` | EIGRP |
| `89` | OSPF |
| `103` | PIM |
| `112` | VRRP |
| `115` | L2TPv3 |
| `132` | SCTP |
| `136` | UDP-Lite |

---

## 5. Implementation Blueprint for an HPD-Style Decoder

1. **Choose the parsing engine**:
   - **Fastest full protocol coverage (HPD approach)**: Wrap `tshark -r packet.pcap -T pdml` (XML) or `-T json` inside a containerized backend. You inherit hundreds of Wireshark dissectors, expert info, checksum calculations, and edge-case heuristics immediately.
   - **Zero-dependency / browser-only (WASM or TS/JS)**: Implement hand-written dissectors for the core 20–30 protocols (Ethernet, VLAN/QinQ, ARP, MPLS, IPv4, IPv6, ICMP/v6, TCP, UDP, GRE, VXLAN, GENEVE, DNS, DHCP, TLS ClientHello, HTTP/1.1, QUIC header) using a recursive `decode(bytes, offset, length)` interface.
2. **Design the output AST for hex ↔ tree sync**:
   Every decoded field node should carry `pos` (byte offset from start of frame), `size` (byte length), `name`, `showname`, `value`, and optional `bitmask` / `children`. Repeated protocol layers (like two `Ethernet II` or two `MPLS` headers) must stay distinct nodes in an ordered list rather than overwriting a dictionary key.
3. **Handle real-world quirks**:
   - **Checksum offload**: NIC captures often show partial/incorrect TCP/UDP/IPv4 checksums (flag as a note, not a parse failure).
   - **Bit-level fields**: Flags, DSCP/ECN, VLAN PCP/DEI/VID, and MPLS Label/TC/S/TTL share bytes and benefit from binary mask visualization (`0100 .... = Version: 4`).
   - **Truncated / malformed frames**: Always bounds-check `offset + length <= frame.length` and emit a graceful `truncated` warning while keeping earlier decoded layers intact.
   - **Non-Ethernet inputs**: Allow selecting the starting link-type (`Ethernet`, `Raw IPv4/IPv6`, `PPP`, `IEEE 802.11`, `Linux SLL`).
4. **Seed a regression test suite**:
   Include one hex sample per major stack category—matching HPD's sample breadth:
   - Single-layer / LAN: `ARP`, `STP`, `UDLD`, `EAP (Wi-Fi)`, `ICMP Echo`, `ICMPv6/IPv6/PPP`
   - Routing / Redundancy: `OSPF AH`, `BGP`, `IS-IS`, `EIGRP`, `RIPv2`, `PIM`, `HSRP`, `VRRP`, `MPLS LDP`
   - Transport / App: `DNS`, `FTP`, `SMTP`, `SNMP`, `NTP`, `PTP`, `MySQL`, `IPMI`, `QUIC`, `SCTP`, `UDP-Lite`
   - Nested / Tunnel: `QinQ`, `GRE`, `GENEVE` (7 protocols), `MPLS PWETHCW` (8 nested protocols), `VXLAN`, `IPsec ESP`
