import io, os
from datetime import datetime
from pathlib import Path
from bson import ObjectId
from dotenv import load_dotenv
from flask import Flask, jsonify, request, send_file
from flask_cors import CORS
from pymongo import MongoClient
from pypdf import PdfReader
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from werkzeug.utils import secure_filename
from analyzer import extract, classify, score, timeline, correlations

load_dotenv()
ROOT = Path(__file__).resolve().parent.parent
UPLOADS, REPORTS = ROOT / "uploads", ROOT / "reports"
UPLOADS.mkdir(exist_ok=True); REPORTS.mkdir(exist_ok=True)
app = Flask(__name__); CORS(app)
client = MongoClient(os.getenv("MONGO_URI", "mongodb://localhost:27017/cybercrime_agent"), serverSelectionTimeoutMS=3000)
db = client.get_default_database()

def oid(value): return ObjectId(value)
def public(doc):
    doc["_id"] = str(doc["_id"])
    for field in ("created_at", "uploaded_at"):
        if field in doc and isinstance(doc[field], datetime): doc[field] = doc[field].isoformat()
    return doc
def evidence_for(case_id): return [public(x) for x in db.evidence.find({"investigation_id": case_id}).sort("uploaded_at", 1)]
def text_of(path, mime):
    if mime == "application/pdf":
        try: return "\n".join(page.extract_text() or "" for page in PdfReader(path).pages)
        except Exception: return ""
    if mime.startswith("text/") or path.suffix.lower() == ".txt":
        try: return path.read_text(encoding="utf-8", errors="ignore")
        except Exception: return ""
    return ""

@app.get("/health")
def health():
    try: client.admin.command("ping"); return {"ok": True}
    except Exception as exc: return jsonify({"ok": False, "error": f"MongoDB unavailable: {exc}"}), 503

@app.post("/investigations")
def create_investigation():
    data = request.get_json() or {}
    required = ["title", "officer_name", "crime_type", "description"]
    if any(not str(data.get(k, "")).strip() for k in required): return jsonify({"error": "All fields are required"}), 400
    case = {k: data[k].strip() for k in required}; case.update({"created_at": datetime.utcnow(), "analysis": None})
    case["_id"] = db.investigations.insert_one(case).inserted_id
    return jsonify(public(case)), 201

@app.get("/investigations")
def investigations():
    items = []
    for case in db.investigations.find().sort("created_at", -1):
        p = public(case); p["evidence_count"] = db.evidence.count_documents({"investigation_id": str(case["_id"]) }); p["report_ready"] = bool(db.reports.find_one({"investigation_id": str(case["_id"])})); items.append(p)
    return jsonify(items)

@app.get("/investigations/<case_id>")
def investigation(case_id):
    case = db.investigations.find_one({"_id": oid(case_id)})
    if not case: return jsonify({"error": "Investigation not found"}), 404
    p = public(case); p["evidence"] = evidence_for(case_id); return jsonify(p)

@app.post("/upload")
def upload():
    case_id = request.form.get("investigation_id")
    if not case_id or not db.investigations.find_one({"_id": oid(case_id)}): return jsonify({"error": "Valid investigation required"}), 400
    saved = []
    for file in request.files.getlist("files"):
        if not file.filename: continue
        name = secure_filename(file.filename); stamp = datetime.utcnow().strftime("%Y%m%d%H%M%S%f"); path = UPLOADS / f"{stamp}_{name}"; file.save(path)
        item = {"investigation_id": case_id, "original_name": name, "path": str(path), "mime": file.mimetype or "application/octet-stream", "uploaded_at": datetime.utcnow()}
        item["_id"] = db.evidence.insert_one(item).inserted_id; saved.append(public(item))
    if not saved: return jsonify({"error": "Select at least one file"}), 400
    return jsonify(saved), 201

@app.post("/analyze")
def analyze():
    case_id = (request.get_json() or {}).get("investigation_id"); evidence = evidence_for(case_id)
    if not evidence: return jsonify({"error": "Upload evidence before analysing"}), 400
    raw = "\n".join(text_of(Path(x["path"]), x["mime"]) for x in evidence)
    entities = extract(raw); kind = classify(entities, raw); risk = score(entities)
    analysis = {"entities": entities, "type": kind, "risk": risk, "timeline": timeline(evidence), "correlation": correlations(entities), "analysed_at": datetime.utcnow().isoformat()}
    db.investigations.update_one({"_id": oid(case_id)}, {"$set": {"analysis": analysis}})
    return jsonify(analysis)

@app.post("/report")
def make_report():
    case_id = (request.get_json() or {}).get("investigation_id"); case = db.investigations.find_one({"_id": oid(case_id)})
    if not case or not case.get("analysis"): return jsonify({"error": "Analyse the investigation first"}), 400
    db.reports.update_one({"investigation_id": case_id}, {"$set": {"investigation_id": case_id, "created_at": datetime.utcnow()}}, upsert=True)
    return jsonify({"download_url": f"/report/{case_id}"}), 201

@app.get("/report/<case_id>")
def report(case_id):
    case = db.investigations.find_one({"_id": oid(case_id)})
    if not case or not case.get("analysis"): return jsonify({"error": "Report not found"}), 404
    a, buffer = case["analysis"], io.BytesIO(); pdf = canvas.Canvas(buffer, pagesize=A4); _, height = A4; y = height - 50
    def line(value, bold=False):
        nonlocal y
        pdf.setFont("Helvetica-Bold" if bold else "Helvetica", 10 if not bold else 13)
        for chunk in [value[i:i+92] for i in range(0, len(value), 92)] or [""]:
            if y < 50: pdf.showPage(); y = height - 50
            pdf.drawString(45, y, chunk); y -= 16
    line("CYBERCRIME INVESTIGATION REPORT", True); line(f"Case: {case['title']}"); line(f"Officer: {case['officer_name']}"); line(f"Investigation Type: {a['type']}"); line(f"Risk Score: {a['risk']['score']}/100 ({a['risk']['level']})")
    line("Case Summary", True); line(case["description"]); line("Uploaded Evidence", True)
    for e in evidence_for(case_id): line(f"• {e['original_name']}")
    line("Extracted Entities", True)
    for key, values in a["entities"].items():
        if values: line(f"{key.replace('_', ' ').title()}: {', '.join(values)}")
    line("Recommendations", True)
    for item in ["Preserve original files and document chain of custody.", "Verify identities, domains, IP addresses, and financial identifiers with relevant providers.", "Escalate high-risk findings to the appropriate cybercrime authority."]: line(f"• {item}")
    pdf.save(); buffer.seek(0)
    return send_file(buffer, mimetype="application/pdf", as_attachment=True, download_name=f"{secure_filename(case['title'])}_report.pdf")

if __name__ == "__main__": app.run(host="0.0.0.0", port=int(os.getenv("PORT", 5000)), debug=True)
