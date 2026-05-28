# SOAR Playbook Scenarios

เอกสารออกแบบ playbook สำหรับระบบ SOAR (Security Orchestration, Automation and Response) ครอบคลุม 3 attack scenarios โดยเปรียบเทียบสถาปัตยกรรม 2 แนวทาง

---

## ภาพรวม

โปรเจกต์นี้เป็นส่วนหนึ่งของงานวิชาการที่ออกแบบ playbook อัตโนมัติสำหรับตอบสนองต่อภัยคุกคามทางไซเบอร์ โดยเปรียบเทียบข้อดีข้อเสียระหว่างการใช้ Wazuh agent บน endpoint กับการตรวจจับจาก network เพียงอย่างเดียว

### 3 Scenarios ที่ครอบคลุม

| Scenario | MITRE ATT&CK | Detection หลัก |
|---|---|---|
| **DDoS Attack** | T1498, T1499 | Suricata SYN rate + NetFlow |
| **DNS Tunneling** | T1071.004, T1048.003 | Zeek dns.log entropy analysis |
| **Brute Force (SSH/RDP)** | T1110, T1110.001 | Wazuh auth log / Suricata |

---

## โครงสร้าง

```
scenario-demo/
├── agentless/
│   └── SOAR_Playbook_Scenarios.md          # แนวทาง Network-Centric (ไม่ลง agent)
└── agent-based/
    └── SOAR_Playbook_Scenarios_AgentBased.md  # แนวทาง Agent-Based (ลง Wazuh agent)
```

---

## สถาปัตยกรรมที่ใช้

### Stack หลัก

- **Detection**: Suricata, Zeek, Wazuh (SIEM)
- **CTI / Threat Intel**: AbuseIPDB, GreyNoise, MISP, OTX, VirusTotal
- **Network Response**: pfSense, DNS firewall (Pi-hole/BIND RPZ), NAC/VLAN
- **Endpoint Response** *(เฉพาะ agent-based)*: Wazuh Active Response (`kill-process`, `disable-account`, `host-isolate`, `quarantine-file`)
- **Orchestration**: n8n
- **Case Management**: TheHive, PostgreSQL, MISP

### โครงสร้าง Playbook (5 ขั้นตอน — map กับ NIST CSF 2.0)

```
Trigger → Enrich → Decide → Respond → Document
```

---

## เปรียบเทียบ 2 แนวทาง

| มิติ | Agentless | Agent-Based |
|---|---|---|
| Endpoint visibility | ❌ เห็นแค่ network | ✅ process, file, auth log |
| Response precision | 🟡 ตัดทั้งเครื่อง/network | ✅ kill process / disable account เฉพาะจุด |
| Deployment effort | ✅ ไม่ต้อง rollout | 🟡 ต้องลง+ดูแล agent ทุกเครื่อง |
| Device coverage | ✅ ครอบคลุม IoT/BYOD | ❌ เฉพาะ managed device |
| Local malware detection | ❌ | ✅ |

**ข้อสรุปแนะนำ**: สถาปัตยกรรม Hybrid (agent บน managed endpoint + network detection สำหรับ unmanaged/IoT) ครอบคลุม SOC Visibility Triad ได้ครบทั้ง SIEM + EDR + NDR
