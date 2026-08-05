import re
from collections import defaultdict
from datetime import datetime

PATTERNS = {
    "emails": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    "phones": r"(?<!\w)(?:\+?91[-\s]?)?[6-9]\d{9}(?!\w)",
    "urls": r"https?://[^\s<>'\"]+",
    "ips": r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
    "telegram": r"(?<!\w)@[A-Za-z][A-Za-z0-9_]{4,31}\b",
    "upi_ids": r"\b[A-Za-z0-9._-]{2,}@[A-Za-z]{2,}\b",
    "bank_accounts": r"(?<!\d)\d{9,18}(?!\d)",
    "transaction_ids": r"\b(?:UTR|TXN|REF|ORDER)[-_A-Z0-9]{6,}\b",
    "executables": r"\b[\w.-]+\.(?:exe|dll|bat|zip)\b",
    "amounts": r"(?:₹|INR\s?|Rs\.?\s?)\d+(?:,\d{3})*(?:\.\d{2})?",
}

def unique(items):
    return list(dict.fromkeys(items))

def extract(text):
    found = {key: unique(re.findall(pattern, text, re.I)) for key, pattern in PATTERNS.items()}
    found["domains"] = unique([re.sub(r"^www\.", "", re.sub(r"^https?://", "", url).split("/")[0]) for url in found["urls"]])
    found["login_times"] = unique(re.findall(r"\b(?:\d{1,2}[:.]\d{2}\s?(?:AM|PM)?|\d{4}-\d\d-\d\d)\b", text, re.I))
    return found

def classify(entities, full_text):
    # Priority follows the requested investigation-detection rules.
    if entities["upi_ids"] or entities["bank_accounts"] or entities["transaction_ids"]:
        return "Online Banking Scam"
    if entities["telegram"]:
        return "Fake Job / Telegram Scam"
    if entities["executables"] or re.search(r"download\s+(?:log|history)", full_text, re.I):
        return "Malware Download Attack"
    if re.search(r"login\s+(?:notification|attempt|alert)", full_text, re.I) and entities["ips"]:
        return "Social Media Account Takeover"
    if entities["emails"] and entities["urls"]:
        return "Phishing Attack"
    return "Unclassified"

def score(entities):
    points, notes = 0, []
    suspicious = [u for u in entities["urls"] if any(x in u.lower() for x in ["bit.ly", "tinyurl", "login", "verify", "secure"])]
    if suspicious: points += 30; notes.append("Suspicious URL detected")
    if entities["ips"]: points += 25; notes.append("IP address requires verification")
    if entities["executables"]: points += 20; notes.append("Executable or archive download found")
    payment_count = sum(bool(entities[k]) for k in ["upi_ids", "bank_accounts", "transaction_ids"])
    if payment_count >= 2: points += 20; notes.append("Multiple payment identifiers")
    if len(entities["urls"]) > 1: points += 15; notes.append("Multiple URLs")
    if entities["telegram"]: points += 15; notes.append("Telegram identity found")
    if entities["domains"]: points += 10; notes.append("Domain requires reputation check")
    points = min(points, 100)
    return {"score": points, "level": "High" if points > 60 else "Medium" if points > 30 else "Low", "indicators": notes}

def timeline(evidence):
    return [{"time": item.get("uploaded_at", datetime.utcnow()).strftime("%d %b %Y, %H:%M") if isinstance(item.get("uploaded_at"), datetime) else item.get("uploaded_at", "").replace("T", " ")[:16], "title": "Evidence uploaded", "detail": item["original_name"]} for item in evidence]

def correlations(entities):
    nodes, edges, index = [], [], 0
    labels = [(kind, value) for kind, values in entities.items() if kind not in ("amounts", "login_times") for value in values]
    for kind, value in labels:
        index += 1; nodes.append({"id": str(index), "label": value, "type": kind})
    for i in range(1, len(nodes)):
        edges.append({"id": f"e{i}", "source": str(i), "target": str(i + 1)})
    return {"nodes": nodes, "edges": edges}
