# SOAR Playbook Scenarios — Agent-Based (Wazuh Agent)

เอกสารนี้ออกแบบ playbook สำหรับ 3 use cases เดียวกัน แต่ใช้สถาปัตยกรรม **Agent-Based** (ลง Wazuh agent บน endpoint)
ใช้คู่กับเอกสาร "SOAR Playbook Scenarios — Agentless" เพื่อเปรียบเทียบ 2 แนวทาง

Stack อ้างอิง: **Wazuh agent (endpoint)** + Suricata/Zeek (network) + Wazuh Manager (SIEM) + pfSense (firewall) + MISP + CTI feeds + n8n (orchestration) + TheHive/PostgreSQL (case management)

> **กลไก response หลัก: Wazuh Active Response** — agent รัน script บนเครื่องเป้าหมายเมื่อ trigger เช่น `firewall-drop`, `disable-account`, custom `host-isolate`, `kill-process`, `quarantine-file`

---

## Common Design Pattern

โครงสร้าง 5 ขั้นเหมือนเดิม (map NIST CSF 2.0) — ต่างที่ **detection มี endpoint source เพิ่ม** และ **response สั่งที่ endpoint ได้**

| Stage | NIST CSF | Agentless (เดิม) | Agent-Based (เอกสารนี้) |
|---|---|---|---|
| **1. Trigger** | Detect | Suricata/Zeek/network log | + Wazuh agent (process, FIM, local log) |
| **2. Enrich** | Detect+Respond | CTI + resolve host | + process/user/file context จาก agent |
| **3. Decide** | Respond | severity matrix | severity matrix (แม่นขึ้น) |
| **4. Respond** | Respond | network gear เท่านั้น | + Wazuh Active Response บน endpoint |
| **5. Document** | Recover | case + IoC | + forensic artifact จาก agent |

---

## Scenario 1: DDoS Attack

**MITRE ATT&CK:** T1498 (Network DoS), T1499 (Endpoint DoS)

### สถานการณ์
Botnet ยิง SYN/HTTP flood เข้า web server `web01` (192.168.10.20) — เหมือนฉบับ agentless ทุกประการ (DDoS เป็น network-level)

### Detection (Agent-Based)
- **Suricata + NetFlow**: traffic volume / SYN rate spike (เหมือนเดิม)
- **+ Wazuh agent บน web01**: report resource exhaustion ตรงจากเครื่อง — CPU/memory พุ่ง, connection table เต็ม, web service log แสดง timeout
  - จุดต่าง: ยืนยันได้ว่า "service กระทบจริง" ไม่ใช่แค่ traffic เยอะ

### Playbook Flow

**1. Trigger**
```
Webhook จาก Suricata (pps > 10,000 ไป web01)
+ correlate กับ Wazuh agent alert (web01 CPU > 90% / connection table > 80%)
→ ยืนยัน DDoS ที่ส่งผลกระทบจริง (ลด false positive จาก traffic spike ปกติ)
```

**2. Enrich**
```
- นับ unique source IPs (distributed vs concentrated)
- Query CTI กับ top source IPs (AbuseIPDB, GreyNoise, MISP)
- + Wazuh agent: ดึง server health metrics (CPU, memory, active connections)
- ระบุ attack type จาก Suricata signature
```

**3. Decide**
```
IF distributed (>100 sources) AND server_impact confirmed:
    → confirmed DDoS → mitigate + escalate
ELSE IF concentrated:
    → DoS → block sources ตรงๆ
```

**4. Respond**
```
├─ pfSense API: rate-limit + SYN cookies + block top sources (network-level — เหมือนเดิม)
├─ + Wazuh Active Response บน web01: ปรับ local connection limit / fail2ban-style block (host-level)
├─ ถ้าเกิน local capacity → notify network team ขอ upstream scrubbing
└─ Slack: แจ้ง SOC + network team
```

**5. Document**
```
├─ PostgreSQL: incident + attack metrics + server health timeline (จาก agent)
├─ MISP: push source IPs
└─ TheHive: case ถ้า severity สูง
```

### MTTR
- Manual ~10-20 นาที → Automated < 1 นาที

### หมายเหตุ
DDoS เป็น scenario ที่ agent **เพิ่มค่าน้อยที่สุด** เพราะเป็น network-level — agent ช่วยแค่ยืนยัน impact ที่เครื่องจริง

---

## Scenario 2: DNS Tunneling

**MITRE ATT&CK:** T1071.004 (DNS), T1048.003 (Exfiltration), T1568 (Dynamic Resolution)

### สถานการณ์
เครื่อง `pc-finance-05` (192.168.20.55) ติด malware ที่ใช้ DNS เป็นช่องทางลับ exfil ข้อมูล — encode เป็น subdomain ส่งไป `exfil.attacker.com`

### Detection (Agent-Based) — **upgrade เยอะ**
- **Zeek dns.log**: query ยาว/entropy สูง/subdomain ไม่ซ้ำเยอะ (เหมือนเดิม)
- **+ Wazuh agent บน pc-finance-05**: ระบุได้ว่า **process ไหน** เป็นคนยิง DNS query
  - เห็น process name, PID, parent process, command line, user ที่ run
  - จุดเปลี่ยนสำคัญ: รู้ว่าเป็น `svch0st.exe` ปลอม ไม่ใช่ `chrome.exe` ปกติ

### Playbook Flow

**1. Trigger**
```
Zeek DNS anomaly (subdomain > 100 unique / 5 min, avg length > 50, entropy สูง)
+ Wazuh agent correlate: process ที่เปิด DNS socket บน pc-finance-05
payload: { src_ip, parent_domain, process_name, pid, user, query_stats }
```

**2. Enrich**
```
- Query CTI กับ parent_domain (MISP/OTX/VT/WHOIS — domain age)
- + Wazuh agent: ดึง process detail
    ├─ process name + full path (อยู่ใน temp/appdata = น่าสงสัย)
    ├─ command line arguments
    ├─ parent process (เปิดมาจากอะไร — เช่น Word macro?)
    ├─ file hash ของ binary → query VT/MalwareBazaar
    └─ user context
- ดึงตัวอย่าง query เป็น evidence
```

**3. Decide**
```
IF parent_domain ∈ CTI OR process_hash = known malware:
    → confirmed (HIGH) → kill + isolate + sinkhole
ELSE IF entropy+volume สูง AND process อยู่ใน suspicious path:
    → high suspicion → respond + review
ELSE:
    → log + monitor
```

**4. Respond (HIGH)** — **ตรงจุดกว่า agentless มาก**
```
├─ Wazuh Active Response บน pc-finance-05:
│     ├─ kill-process: ฆ่า malicious process ตาม PID (หยุด exfil ทันที)
│     ├─ quarantine-file: ย้าย binary ไป quarantine folder
│     └─ host-isolate: block ทุก outbound ยกเว้น Wazuh Manager + SOC
├─ DNS firewall: sinkhole parent_domain (กันเครื่องอื่นที่อาจติดด้วย)
├─ pfSense: block resolved C2 IP
├─ MISP: push domain + IP + file hash เป็น IoC
└─ Slack: แจ้ง SOC (host, user, process name, file hash, data volume)
```

**5. Document**
```
├─ PostgreSQL: incident + process detail + query samples + data volume
├─ TheHive: case + attach process info + binary hash + Zeek dns.log เป็น evidence
└─ เก็บ quarantined binary ไว้ทำ malware analysis ต่อ
```

### MTTR
- Manual: detect ยากมาก (มักมองข้ามเป็นสัปดาห์) → Automated: detect + kill + isolate ในไม่กี่นาที
- **เทียบ agentless**: agentless ทำได้แค่ sinkhole + quarantine VLAN (malware ยัง run อยู่บนเครื่อง) แต่ agent-based **ฆ่า process + quarantine binary** ได้เลย = หยุดได้สมบูรณ์กว่า

---

## Scenario 3: Brute Force (SSH/RDP)

**MITRE ATT&CK:** T1110 (Brute Force), T1110.001 (Password Guessing), T1021 (Remote Services)

### สถานการณ์
ผู้โจมตี brute force SSH/RDP เข้า server `srv01` (192.168.10.30)

### Detection (Agent-Based)
- **Wazuh agent บน srv01**: อ่าน auth log ตรงจากเครื่อง (sshd/Windows Security log) — **แม่นกว่า infer จาก network**
  - เห็น failed login count, username ที่ลอง, และ **login สำเร็จ/ไม่สำเร็จ ชัดเจน 100%**
- **+ Suricata**: connection pattern ไป port 22/3389 (เสริม)

### Playbook Flow

**1. Trigger**
```
Wazuh agent alert (auth failure > 10 ครั้ง / 1 นาที จาก IP เดียว) → webhook
payload: { src_ip, dst_host, service, failed_count, usernames[], login_success: bool }
```

**2. Enrich**
```
- Query CTI กับ src_ip (AbuseIPDB, GreyNoise, OTX)
- internal vs external?
- *** CRITICAL: Wazuh agent ยืนยันตรงจาก auth log ว่ามี login สำเร็จไหม ***
    (agent อ่าน "Accepted password" / Event ID 4624 ได้ชัด — แม่นกว่า network inference)
- username ที่ลอง (valid username = อันตรายกว่า)
```

**3. Decide**
```
IF login_success = true (หลัง brute force):
    → BREACH CONFIRMED (CRITICAL)
ELSE IF external + high count + CTI hit:
    → confirmed brute force (HIGH)
ELSE IF internal:
    → อาจ misconfiguration → notify ก่อน block
```

**4. Respond**
```
สำหรับ brute force (ยังไม่ breach):
├─ Wazuh Active Response บน srv01: firewall-drop src_ip ที่ host firewall
├─ pfSense: block src_ip ที่ perimeter ด้วย (double layer)
├─ MISP: push src_ip
└─ Slack: แจ้ง SOC

สำหรับ BREACH (login สำเร็จ) — escalation:
├─ Wazuh Active Response บน srv01:
│     ├─ disable-account: ปิดบัญชีที่ถูก compromise ทันที
│     ├─ kill active session ของ attacker
│     └─ host-isolate srv01 (ถ้าสงสัยว่าถูกฝัง backdoor)
├─ pfSense: block src_ip
├─ Slack: แจ้ง SOC CRITICAL (@here)
└─ TheHive: case CRITICAL
```

**5. Document**
```
├─ PostgreSQL: incident (src_ip, target, failed_count, usernames, breach: y/n)
├─ MISP: push IoC
└─ TheHive: case + login attempt timeline จาก agent auth log
```

### MTTR
- Manual ~5-15 นาที → Automated < 30 วินาที
- **เทียบ agentless**: agentless block IP ได้ แต่ถ้า breach แล้ว ต้อง quarantine ทั้งเครื่อง. agent-based **disable เฉพาะบัญชี + kill session** ได้ = แม่นยำกว่า กระทบ service น้อยกว่า

---

## เปรียบเทียบ Agentless vs Agent-Based (สำหรับเสนออาจารย์)

### ภาพรวมต่อ scenario

| | DDoS | DNS Tunneling | Brute Force |
|---|---|---|---|
| **Agentless detection** | Suricata + NetFlow | Zeek (เห็นแค่ host IP) | Suricata / firewall log |
| **Agent-based detection** | + server health metrics | + ระบุ process ที่ยิง query | + auth log ตรงจากเครื่อง (แม่นกว่า) |
| **Agentless response** | firewall rate-limit/block | sinkhole + quarantine VLAN | block IP |
| **Agent-based response** | + host-level limit | + kill process + quarantine file | + disable account + kill session |
| **ใครชนะ scenario นี้** | เสมอ (network-level) | **agent-based** (ฆ่า process ได้) | **agent-based** (response แม่นกว่า) |

### เปรียบเทียบเชิงสถาปัตยกรรม (ตารางหลักสำหรับ slide)

| มิติ | Agentless | Agent-Based |
|---|---|---|
| **Endpoint visibility** | ❌ เห็นแค่ network | ✅ process, file, registry, memory |
| **Local-only malware** (fileless, rootkit) | ❌ มองไม่เห็น | ✅ detect ได้ |
| **Response precision** | 🟡 ตัดทั้งเครื่อง (network) | ✅ kill process/disable account เฉพาะจุด |
| **USB/offline malware** | 🟡 เห็นตอนคุย network | ✅ เห็นตอน execute |
| **Deployment effort** | ✅ ไม่ต้อง rollout agent | 🟡 ต้องลง+ดูแล agent ทุกเครื่อง |
| **Performance overhead บน endpoint** | ✅ ไม่มี | 🟡 มี (เล็กน้อย) |
| **Coverage device ที่ลง agent ไม่ได้** (IoT, printer, BYOD) | ✅ ครอบคลุม | ❌ ไม่ครอบคลุม |
| **Attack surface บน endpoint** | ✅ ไม่เพิ่ม | 🟡 agent เป็น surface เพิ่ม |
| **Forensic capability** | 🟡 network artifact | ✅ process/memory/file artifact |
| **Academic novelty** | ✅ สูง (network-centric/NDR) | 🟡 conventional |
| **Demo ความชัดเจน** | 🟡 abstract กว่า | ✅ host isolation เห็นภาพชัด |

### สรุปข้อเสนอแนะ (สำหรับ defend กับอาจารย์)

**ทางเลือกที่ 1 — Agentless (Network-Centric)**
- เหมาะถ้า: เน้น novelty, มี device หลากหลายที่ลง agent ไม่ได้, ต้องการ zero endpoint footprint
- Anchor: Gartner SOC Visibility Triad (NDR), CISA AA24-326A
- จุดอ่อน: blind spot กับ local-only malware

**ทางเลือกที่ 2 — Agent-Based (Wazuh)**
- เหมาะถ้า: เน้น capability ครบ, ต้องการ response แม่นยำ, demo ชัด
- Anchor: NIST SP 800-61r3, Wazuh Active Response
- จุดอ่อน: deployment overhead, ไม่ครอบคลุม unmanaged device

**ทางเลือกที่ 3 — Hybrid (แนะนำ)**
- ใช้ Wazuh agent บน managed endpoints + network detection (Suricata/Zeek) บน unmanaged/IoT
- ครอบคลุมทั้ง SOC Visibility Triad ครบ 3 ด้าน (SIEM + EDR-like + NDR)
- Anchor วิชาการแข็งที่สุด — อ้างได้ทั้ง NIST + Gartner Triad
- เหมาะเป็น "อนาคต/ข้อเสนอแนะ" ในรายงาน หากทำทั้งหมดไม่ทันในเทอมเดียว

---

## ตารางสรุปสำหรับ Slide เปรียบเทียบ (1 หน้า)

| เกณฑ์ | Agentless | Agent-Based | Hybrid |
|---|---|---|---|
| Endpoint visibility | ต่ำ | สูง | สูง |
| Network visibility | สูง | ปานกลาง | สูง |
| Response precision | ปานกลาง | สูง | สูง |
| Deployment effort | ต่ำ | สูง | สูง |
| Device coverage | กว้าง | จำกัด (managed) | กว้าง |
| Local malware detection | ❌ | ✅ | ✅ |
| Academic novelty | สูง | ปานกลาง | สูง |
| ความเหมาะกับ project เทอมเดียว | ✅ | ✅ | 🟡 (อาจไม่ทัน) |
