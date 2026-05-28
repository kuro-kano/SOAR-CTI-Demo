# SOAR Playbook Scenarios — Agentless / Network-Centric

เอกสารนี้ออกแบบ playbook แบบ start-to-finish สำหรับ 3 use cases ภายใต้สถาปัตยกรรม **Agentless SOAR**
Stack อ้างอิง: Suricata + Zeek (network detection), Wazuh (SIEM), pfSense (firewall), DNS firewall (Pi-hole/BIND RPZ), MISP + CTI feeds, n8n (orchestration), TheHive/PostgreSQL (case management)

---

## Common Design Pattern

ทุก playbook ใช้โครงสร้าง 5 ขั้นเดียวกัน (map กับ NIST CSF 2.0):

| Stage | NIST CSF Function | ทำอะไร |
|---|---|---|
| **1. Trigger** | Detect | รับ alert จาก Suricata/Zeek/Wazuh ผ่าน webhook |
| **2. Enrich** | Detect + Respond | ดึง context จาก CTI + resolve host/user |
| **3. Decide** | Respond | คำนวณ severity/confidence → เลือก action path |
| **4. Respond** | Respond | สั่ง network gear ดำเนินการ (block/sinkhole/quarantine) |
| **5. Document** | Recover | บันทึก case + push IoC + แจ้งทีม |

---

## Scenario 1: DDoS Attack

**MITRE ATT&CK:** T1498 (Network Denial of Service), T1499 (Endpoint Denial of Service)

### สถานการณ์
ผู้โจมตีใช้ botnet ยิง SYN flood / HTTP flood เข้ามาที่ web server สาธารณะขององค์กร (เช่น `web01` ที่ 192.168.10.20) ทำให้ connection table เต็ม, service ตอบสนองช้า/ล่ม

### Attack Timeline (มุมผู้โจมตี)
```
T+0s    botnet เริ่มยิง traffic เข้า port 80/443 ของ web01
T+10s   connection rate พุ่งจาก ~50/s เป็น ~15,000/s
T+30s   web server เริ่ม drop connection, latency พุ่ง
T+60s   service เริ่มไม่ตอบสนอง (ถ้าไม่ถูกหยุด)
```

### Detection (Agentless)
- **Suricata**: signature `ET DOS *` หรือ flow threshold rule (SYN rate เกิน threshold)
- **NetFlow/IPFIX จาก switch**: bytes/packets ไป 192.168.10.20 พุ่งผิดปกติ
- **pfSense state table**: จำนวน connection พุ่ง → log event

### Playbook Flow

**1. Trigger**
```
Webhook จาก Suricata → n8n
payload: { signature, src_ips[], dst_ip, dst_port, pps, protocol }
เงื่อนไข: pps > 10,000 ไปที่ dst_ip เดียว ภายใน 10 วินาที
```

**2. Enrich**
```
- นับจำนวน unique source IP (distinguishes DDoS vs DoS)
- Query CTI กับ top 10 source IPs:
    ├─ AbuseIPDB → abuse score
    ├─ GreyNoise → เป็น known botnet/scanner ไหม
    └─ MISP → match known DDoS infrastructure ไหม
- ระบุ attack type จาก Suricata signature (SYN/UDP/HTTP flood)
- ดึง baseline traffic ปกติของ dst_ip มาเทียบ (จาก historical NetFlow)
```

**3. Decide**
```
IF unique_source_ips > 100 (distributed):
    → confirmed DDoS → mitigate แบบ rate-limit + upstream
ELSE IF unique_source_ips <= 10 (concentrated):
    → DoS → block source IPs ตรงๆ
IF total_pps เกิน local_capacity:
    → escalate ไป upstream/ISP scrubbing
```

**4. Respond**
```
สำหรับ distributed DDoS:
├─ pfSense API: enable SYN cookies + rate limiting บน dst_ip
├─ pfSense API: block top offending source IPs (ที่ confidence สูง)
├─ ถ้าเกิน local capacity → notify network team เพื่อขอ ISP/Cloudflare scrubbing
└─ Slack: แจ้ง SOC + network team (peak pps, source count, attack type)

สำหรับ concentrated DoS:
├─ pfSense API: block source IP ทั้งหมด
└─ Slack: แจ้ง SOC
```

**5. Document**
```
├─ PostgreSQL: insert incident (attack_type, peak_pps, peak_bps, source_count, duration)
├─ MISP: push source IPs เป็น IoC tag "ddos-infrastructure"
└─ TheHive: สร้าง case (ถ้า severity สูง)
```

### MTTR
- **Manual**: ~10-20 นาที (สังเกต → วิเคราะห์ → config mitigation บน firewall ด้วยมือ)
- **Automated**: < 1 นาที

### Limitation / Note
- Local firewall mitigate volumetric DDoS ขนาดใหญ่มากไม่ได้ (ต้องพึ่ง upstream/cloud scrubbing) → playbook ควร "ตรวจจับ + แจ้ง + เตรียม mitigation" ไม่ใช่อ้างว่า block ได้ 100%

---

## Scenario 2: DNS Tunneling

**MITRE ATT&CK:** T1071.004 (Application Layer Protocol: DNS), T1048.003 (Exfiltration Over Unencrypted Non-C2 Protocol), T1568 (Dynamic Resolution)

### สถานการณ์
เครื่องในองค์กร (192.168.20.55) ติด malware (อาจจาก USB ที่เราคุยกัน) ที่ใช้ **DNS เป็นช่องทางลับ** ส่งข้อมูลออก — encode ข้อมูลเป็น subdomain เช่น `<base64-chunk>.exfil.attacker.com` แล้ว query ออกไปเรื่อยๆ

### Attack Timeline (มุมผู้โจมตี)
```
T+0     malware เริ่มทำงาน, อ่านข้อมูลที่ต้องการขโมย
T+5s    encode ข้อมูลเป็น chunk แล้วส่งเป็น DNS query:
        a1b2c3d4e5.exfil.attacker.com
        f6g7h8i9j0.exfil.attacker.com  ... (ทยอยส่ง)
T+เรื่อยๆ  ส่ง query หลายร้อยครั้ง subdomain ไม่ซ้ำ ไปยัง domain เดียว
```

### Detection (Agentless)
- **Zeek dns.log** วิเคราะห์:
    - query name ยาวผิดปกติ (entropy สูง)
    - subdomain ไม่ซ้ำจำนวนมากภายใต้ parent domain เดียว
    - query rate สูงไป domain เดียว
    - TXT/NULL record query เยอะผิดปกติ
- อาจ match CTI ถ้า parent domain เป็น known-bad

### Playbook Flow

**1. Trigger**
```
Scheduled analysis ของ Zeek dns.log ทุก 5 นาที (หรือ real-time stream)
เงื่อนไข trigger:
- unique subdomains ภายใต้ parent domain เดียว > 100 ใน 5 นาที
- AND average query length > 50 chars
- AND entropy score > threshold
payload: { src_ip, parent_domain, query_count, avg_length, entropy }
```

**2. Enrich**
```
- Resolve src_ip → hostname (จาก DHCP log) → user (จาก AD log)
- Query CTI กับ parent_domain:
    ├─ MISP / OTX / VirusTotal → known C2/exfil domain?
    ├─ WHOIS → domain age (newly registered = น่าสงสัยมาก)
    └─ URLhaus/ThreatFox → match ไหม
- ดึงตัวอย่าง query 10 อันมาแนบเป็น evidence
- ประมาณการปริมาณข้อมูลที่อาจถูก exfil (query_count × avg_payload_size)
```

**3. Decide**
```
IF parent_domain ∈ CTI blocklist:
    → confirmed exfiltration (HIGH) → auto-respond เต็มรูปแบบ
ELSE IF entropy + volume + domain_age < 30 วัน:
    → high suspicion (MEDIUM-HIGH) → respond + flag for review
ELSE:
    → suspicious (LOW) → log + เฝ้าดู, ไม่ block
```

**4. Respond (HIGH severity)**
```
├─ DNS firewall (Pi-hole/BIND RPZ): sinkhole parent_domain → return NXDOMAIN
│     (ตัดช่องทาง exfil ทันที โดยไม่ต้องแตะเครื่อง)
├─ pfSense API: block resolved C2 IP (ถ้ามี)
├─ NAC/Switch: quarantine src_ip ไป isolation VLAN (เครื่องน่าจะติด malware)
├─ MISP: push parent_domain + C2 IP เป็น IoC ใหม่
└─ Slack: แจ้ง SOC (host, user, domain, ปริมาณข้อมูลโดยประมาณ, sample queries)
```

**5. Document**
```
├─ PostgreSQL: insert incident พร้อม query samples + data volume estimate
├─ TheHive: สร้าง case + attach Zeek dns.log snippet เป็น evidence
└─ Update detection rule ถ้าเจอ pattern ใหม่
```

### MTTR
- **Manual**: detect ได้ยากมาก มักถูกมองข้ามเป็นสัปดาห์ (DNS traffic "ดูปกติ")
- **Automated**: detect + respond ภายในไม่กี่นาที — **นี่คือ use case ที่ SOAR ชนะ manual ขาดลอย**

### Limitation / Note
- DNS over HTTPS (DoH) จะ bypass การดู DNS log แบบนี้ได้ → ควรบังคับให้ทุกเครื่องใช้ internal DNS เท่านั้น + block DoH endpoints ที่ firewall (เขียนเป็น compensating control ในรายงาน)

---

## Scenario 3: Brute Force (SSH/RDP)

**MITRE ATT&CK:** T1110 (Brute Force), T1110.001 (Password Guessing), T1021 (Remote Services)

### สถานการณ์
ผู้โจมตีพยายาม brute force login เข้า SSH (port 22) หรือ RDP (port 3389) ของ server ที่เปิดออก network — ลองรหัสผ่านซ้ำๆ จาก IP เดียวหรือหลาย IP

### Attack Timeline (มุมผู้โจมตี)
```
T+0s    attacker เริ่มยิง credential list เข้า SSH ของ srv01 (192.168.10.30)
T+5s    failed login 20 ครั้งด้วย username: root, admin, user...
T+30s   ยังคงลองต่อ ~5 attempts/วินาที
T+?     ถ้าเจอรหัสถูก → login สำเร็จ (= breach!)
```

### Detection (Agentless)
- **Wazuh** อ่าน auth log ของ server เป้าหมาย (server-side log — ไม่ใช่ endpoint agent)
- **หรือ Suricata** จับ pattern: connection จำนวนมากไป port 22/3389 จาก source เดียว
- **หรือ pfSense log**: repeated connection attempts
- เงื่อนไข: failed login เกิน threshold (เช่น > 10 ครั้งใน 1 นาที จาก IP เดียว)

### Playbook Flow

**1. Trigger**
```
Wazuh rule fire (multiple auth failures) → webhook → n8n
payload: { src_ip, dst_host, service, failed_count, usernames[], time_window }
```

**2. Enrich**
```
- Query CTI กับ src_ip:
    ├─ AbuseIPDB → abuse score (brute-force IP มักมี score สูง)
    ├─ GreyNoise → mass scanner ไหม
    └─ OTX → match brute-force campaign ไหม
- ตรวจสอบว่า src_ip เป็น internal หรือ external
- *** CRITICAL CHECK: มี login สำเร็จ ตามหลัง failed attempts ไหม? ***
    (query auth log ว่ามี "Accepted password/publickey" จาก src_ip นี้)
- ดึง username ที่ถูกลอง (ถ้าลอง valid username = อันตรายกว่า)
```

**3. Decide**
```
IF login สำเร็จ ตามหลัง brute force:
    → BREACH CONFIRMED (CRITICAL) → block + isolate + disable account + alert ด่วน
ELSE IF src_ip external + failed_count สูง + CTI hit:
    → confirmed brute force (HIGH) → block IP
ELSE IF src_ip internal:
    → อาจ misconfiguration → notify ก่อน block (ระวัง false positive จาก service account)
ELSE:
    → log + เฝ้าดู
```

**4. Respond**
```
สำหรับ brute force (ยังไม่ breach):
├─ pfSense API: block src_ip (add to blocklist alias)
├─ MISP: push src_ip เป็น IoC tag "brute-force"
└─ Slack: แจ้ง SOC

สำหรับ BREACH (login สำเร็จแล้ว) — escalation path:
├─ AD/LDAP API: force-disable บัญชีที่ถูก compromise ทันที
├─ pfSense API: block src_ip
├─ NAC/Switch: quarantine dst_host (server ที่ถูก breach) ไป isolation VLAN
├─ Slack: แจ้ง SOC ระดับ CRITICAL (@here) — possible active intrusion
└─ TheHive: สร้าง case CRITICAL ทันที
```

**5. Document**
```
├─ PostgreSQL: insert incident (src_ip, target, failed_count, usernames, breach: yes/no)
├─ MISP: push IoC
└─ TheHive: case พร้อม timeline ของ login attempts
```

### MTTR
- **Manual**: ~5-15 นาที (ตรวจ log → ยืนยัน → block ด้วยมือ)
- **Automated**: < 30 วินาที

### Limitation / Note
- ระวัง false positive จาก service account / automated script ที่ login บ่อย → maintain whitelist ของ known service IPs
- Distributed brute force (1 password ต่อ 1 IP, หมุน IP) ตรวจยากกว่า → ต้อง correlate ที่ระดับ username แทน source IP

---

## Summary Comparison

| | DDoS | DNS Tunneling | Brute Force |
|---|---|---|---|
| **Detection tool** | Suricata + NetFlow | Zeek DNS analysis | Wazuh auth log / Suricata |
| **Attack stage** | Impact | Exfiltration / C2 | Credential Access |
| **MITRE Tactic** | Impact (TA0040) | Exfiltration (TA0010) | Credential Access (TA0006) |
| **Primary response** | Rate-limit + block IP | DNS sinkhole + quarantine | Block IP (+ disable account ถ้า breach) |
| **CTI ใช้ตรงไหน** | source IP reputation | domain reputation | source IP reputation |
| **SOAR ชนะ manual** | เร็วขึ้น (mitigation อัตโนมัติ) | **ชนะขาด** (manual มักมองข้าม) | เร็วขึ้น + จับ breach ทันที |
| **Network observable** | traffic volume / SYN rate | DNS query pattern | auth log / connection rate |
| **MTTR (auto)** | < 1 min | minutes | < 30 sec |

## Decision Severity Matrix (ใช้ร่วมกันทุก playbook)

| Severity | เงื่อนไข | Action mode |
|---|---|---|
| **CRITICAL** | Breach confirmed / data exfil active | Auto-respond เต็มรูปแบบ + alert ด่วน |
| **HIGH** | CTI confirmed + behavior match | Auto-respond (block/sinkhole) |
| **MEDIUM** | Behavior anomaly, ไม่มี CTI hit | Semi-auto (respond + flag review) |
| **LOW** | Single weak indicator | Log + monitor, ไม่ block |

## หมายเหตุการ Implement
1. ทุก playbook ควรมี **approval gate** สำหรับ destructive action (quarantine, disable account) — ใช้ n8n Wait node + Slack interactive button
2. ทุก response ต้อง **reversible** และมี rollback procedure (เช่น unblock IP, restore from quarantine VLAN)
3. เก็บ timestamp ทุก stage (trigger/enrich/respond) ลง PostgreSQL เพื่อคำนวณ MTTR สำหรับการประเมินผลในรายงาน
4. Whitelist (known-good IPs, service accounts, internal scanners) ต้อง check ก่อน respond ทุกครั้ง เพื่อกัน false positive
