"""CTI Query Demo - from VirusTotal, AbuseIPDB and AlienVault OTX"""
from os import environ as env
from dotenv import load_dotenv
import sys, json, requests, time

load_dotenv()

VT_API_KEY = env.get("VT_API_KEY")
ABUSEIPDB_API_KEY = env.get("ABUSEIPDB_API_KEY")
OTX_API_KEY = env.get("OTX_API_KEY")

TEST_IP = [
    "162.243.103.246",
    "8.8.8.8",
]

def query_vt(ip: str) -> dict:
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": VT_API_KEY}
    
    r = requests.get(url, headers=headers, timeout=15)
    r.raise_for_status()
    attrs = r.json()["data"]["attributes"]

    stats = attrs["last_analysis_stats"]
    total_engines = sum(stats.values())
    malicious_ratio = stats["malicious"] / total_engines if total_engines else 0

    return {
        "ip": ip,
        "malicious_count": stats["malicious"],
        "suspicious_count": stats["suspicious"],
        "harmless_count": stats["harmless"],
        "undetected_count": stats["undetected"],
        "malicious_ratio": round(malicious_ratio, 3),
        "reputation": attrs.get("reputation"),
        "country": attrs.get("country"),
        "as_owner": attrs.get("as_owner"),
        "asn": attrs.get("asn"),
        "tags": attrs.get("tags", []),
    }

def query_abuseipdb(ip: str) -> dict:
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}

    r = requests.get(url, headers=headers, params=params, timeout=15)
    r.raise_for_status()
    data = r.json()["data"]

    return {
        "ip": data["ipAddress"],
        "abuse_score": data["abuseConfidenceScore"],
        "total_reports": data["totalReports"],
        "last_reported": data.get("lastReportedAt"),
        "country": data.get("countryCode"),
        "isp": data.get("isp"),
        "domain": data.get("domain"),
        "is_tor": data.get("isTor"),
    }

def query_otx(ip: str) -> dict:
    url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
    headers = {"X-OTX-API-KEY": OTX_API_KEY}

    r = requests.get(url, headers=headers, timeout=15)
    r.raise_for_status()
    data = r.json()

    pulses = data.get("pulse_info", {}).get("pulses", [])

    all_tags = set()
    all_malware = set()
    adversaries = set()

    for p in pulses:
        all_tags.update(p.get("tags", []))
        for mf in p.get("malware_families", []):
            all_malware.add(mf.get("display_name") if isinstance(mf, dict) else mf)
        if p.get("adversary"):
            adversaries.add(p["adversary"])

    return {
        "ip": data.get("indicator"),
        "pulse_count": len(pulses),
        "country": data.get("country_name"),
        "asn": data.get("asn"),
        "malware_families": sorted(all_malware)[:10],
        "adversaries": sorted(adversaries),
        "tags": sorted(all_tags)[:15],
        "first_pulse": pulses[0]["name"] if pulses else None,
    }

APIS = {
    "virustotal": ("VirusTotal", query_vt, VT_API_KEY),
    "abuseipdb": ("AbuseIPDB", query_abuseipdb, ABUSEIPDB_API_KEY),
    "otx": ("AlienVault OTX", query_otx, OTX_API_KEY),
}

def run_api(api_key_name: str, ip: str) -> None:
    name, fn, key = APIS[api_key_name]
    if not key:
        print(f"  [{name}] SKIPPED — set {api_key_name.upper()}_API_KEY env var")
        return
    try:
        result = fn(ip)
        print(f"  [{name}]")
        print("  " + json.dumps(result, indent=2, default=str).replace("\n", "\n  "))
    except requests.HTTPError as e:
        print(f"  [{name}] HTTP error: {e.response.status_code} {e.response.text[:200]}")
    except Exception as e:
        print(f"  [{name}] error: {e}")


def main():
    apis_to_run = [sys.argv[1]] if len(sys.argv) > 1 else list(APIS.keys())

    for ip in TEST_IP:
        print(f"\n{'='*60}\nTesting IP: {ip}\n{'='*60}")
        for api in apis_to_run:
            run_api(api, ip)
            time.sleep(2)
        if "virustotal" in apis_to_run:
            time.sleep(15)
main()

