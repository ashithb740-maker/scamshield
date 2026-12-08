from __future__ import annotations
import email, html, io, ipaddress, os, re, secrets, tempfile, time
from collections import defaultdict, deque
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from pathlib import Path
from urllib.parse import urlsplit
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from .ai import classify_text

app = FastAPI(title="ScamShield AI API", version="0.1.0", description="Transparent heuristic scanning with optional server-side AI classification; no external reputation feed.")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET", "POST"], allow_headers=["*"])
MAX_BYTES = 10 * 1024 * 1024
WINDOW, LIMIT = 60, 25
requests_by_ip: dict[str, deque] = defaultdict(deque)
URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"'`]+")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "ow.ly", "rb.gy"}
URGENCY = re.compile(r"(?i)\b(urgent|immediately|act now|within 24 hours|suspended|locked|verify now|final warning)\b")
CREDENTIALS = re.compile(r"(?i)\b(password|log\s*in|sign\s*in|verify (?:your )?account|reset your password|one.time password|\botp\b|security code)\b")
PAYMENT = re.compile(r"(?i)\b(gift ?card|crypto(?:currency)?|bitcoin|wire transfer|bank transfer|pay(?:ment)? now|processing fee|wallet address)\b")
PAYMENT_REQUEST = re.compile(r"(?i)\b(make\s+(?:the|a)\s+payment|complete\s+(?:the\s+)?payment|do\s+the\s+payment|please\s+pay|kindly\s+pay|pay\s+this\s+amount|send\s+(?:the\s+)?money|transfer\s+(?:the\s+)?money)\b")
PAYMENT_CONFIRMATION = re.compile(r"(?i)\bto\s+(?:secure|confirm|activate|unlock|verify|release|reserve|book)\s+your\s+(?:order|booking|account|parcel|delivery|reservation)\b")
PERSONAL_PAYMENT_DESTINATION = re.compile(r"(?i)\b(?:to\s+this\s+(?:number|phone|mobile|upi(?:\s+id)?|account|wallet)|(?:my|this)\s+personal\s+(?:number|account|upi|wallet)|send\s+(?:the\s+)?money\s+to\s+(?:this|my)\s+(?:number|upi|account))\b")
IMPERSONATION = re.compile(r"(?i)\b(ceo|boss|your manager|customs|tax authority|police|support team|help ?desk|account department)\b")
VIOLENT_THREAT = re.compile(r"(?i)\b(?:i(?:'ll| will| am going to| want to)\s+(?:kill|hurt|shoot|stab|attack|beat)\s+(?:you|him|her|them)|(?:kill|hurt|shoot|stab|attack|beat)\s+(?:you|him|her|them))\b")

class ScanIn(BaseModel):
    content: str = Field(min_length=1, max_length=30000)
    kind: str = "message"

@app.middleware("http")
async def rate_limit(request: Request, call_next):
    if request.url.path.startswith("/api/scan"):
        ip = request.client.host if request.client else "unknown"
        now = time.monotonic(); q = requests_by_ip[ip]
        while q and now-q[0] > WINDOW: q.popleft()
        if len(q) >= LIMIT: return JSONResponse({"detail":"Rate limit reached. Try again shortly."}, status_code=429)
        q.append(now)
    return await call_next(request)

def get_urls(text: str) -> list[str]:
    return list(dict.fromkeys(m.group(0).rstrip(".,!?;:)]}\"") for m in URL_RE.finditer(text)))[:30]

def inspect_url(raw: str) -> list[dict]:
    findings=[]
    candidate = raw.strip()
    if candidate.lower().startswith("www."): candidate = "http://" + candidate
    try:
        p=urlsplit(candidate)
        if p.scheme not in {"http", "https"} or not p.hostname: raise ValueError()
        port = p.port
        host=p.hostname.lower().rstrip(".")
    except Exception:
        return [{"code":"invalid_url","title":"URL could not be parsed","detail":"The submitted text is not a complete HTTP or HTTPS URL. It was not opened.","points":20}]
    if p.scheme != "https": findings.append({"code":"no_https","title":"No HTTPS transport","detail":"The URL uses HTTP or has no secure HTTPS scheme. This does not alone prove fraud.","points":12})
    if "@" in p.netloc: findings.append({"code":"userinfo","title":"User-info URL syntax","detail":"Text before @ can disguise the actual destination host.","points":25})
    try:
        ip=ipaddress.ip_address(host)
        if not ip.is_global: findings.append({"code":"nonpublic_ip","title":"Non-public IP destination","detail":"The URL names a private or special-use IP address.","points":30})
        else: findings.append({"code":"ip_host","title":"IP address used as host","detail":"A raw IP address is harder to associate with an organization.","points":10})
    except ValueError: pass
    if host in SHORTENERS: findings.append({"code":"shortener","title":"URL shortener","detail":"The final destination is obscured by a shortening service; it was not expanded or visited.","points":18})
    if host.startswith("xn--") or ".xn--" in host: findings.append({"code":"punycode","title":"Internationalized domain encoding","detail":"The hostname contains punycode, which can be legitimate but may disguise lookalike characters.","points":17})
    if len(host)>45: findings.append({"code":"long_host","title":"Unusually long hostname","detail":"Long hostnames can make the actual domain harder to recognize.","points":10})
    if len(host.split("."))>=5: findings.append({"code":"many_subdomains","title":"Many hostname labels","detail":"Multiple subdomains can obscure the registrable domain.","points":8})
    if port not in (None,80,443): findings.append({"code":"uncommon_port","title":"Uncommon web port","detail":"The URL uses a non-default HTTP(S) port.","points":12})
    if re.search(r"(?i)(login|verify|secure|account|update|wallet|password|invoice)",host): findings.append({"code":"sensitive_word_host","title":"Sensitive term in hostname","detail":"A sensitive keyword appears in the hostname; legitimate services may also use these words.","points":8})
    if len(raw)>160: findings.append({"code":"long_url","title":"Long URL","detail":"Long URLs can hide unexpected paths or query parameters.","points":6})
    return findings

def scan_content(text: str, kind: str) -> dict:
    found=[]
    if VIOLENT_THREAT.search(text):
        found.append({"code":"violent_threat_language","title":"Direct violent-threat language","detail":"The text contains a direct statement about harming a person. This flags wording only; it cannot determine credibility, intent, or immediacy.","points":95})
    for regex, code, title, detail, pts in [
        (URGENCY,"urgency","Urgency or threat language","The text pressures the reader to act quickly or fear account suspension.",15),
        (CREDENTIALS,"credentials","Credential or verification request","The text mentions account credentials, verification, passwords, or a one-time code.",22),
        (PAYMENT,"payment","Unusual payment request","The text mentions a payment method commonly abused in scams.",24),
        (IMPERSONATION,"impersonation","Authority or support impersonation cue","The message refers to a role often used for impersonation. Context matters.",10),
    ]:
        if regex.search(text): found.append({"code":code,"title":title,"detail":detail,"points":pts})
    payment_request = PAYMENT_REQUEST.search(text)
    payment_destination = PERSONAL_PAYMENT_DESTINATION.search(text)
    payment_confirmation = PAYMENT_CONFIRMATION.search(text)
    payment_context = bool(payment_request or payment_destination or PAYMENT.search(text))
    if payment_request:
        phrase = payment_request.group(0)
        found.append({"code":"payment_request","title":"Direct request to make or send a payment","detail":f"The message asks the reader to send money or make a payment. Verify the request through the seller's or organization's official channel. Matched phrase: \"{phrase}\".","points":20})
    if payment_confirmation and payment_context:
        phrase = payment_confirmation.group(0)
        found.append({"code":"payment_for_confirmation","title":"Payment tied to order or account confirmation","detail":f"The message connects a payment with confirming or unlocking an order, booking, account or delivery. This can be an advance-fee scam pattern. Matched phrase: \"{phrase}\".","points":15})
    if payment_destination and payment_context:
        phrase = payment_destination.group(0)
        found.append({"code":"personal_payment_destination","title":"Payment directed to a personal number or account","detail":f"The message appears to direct payment to a phone number, UPI ID, wallet or personal account instead of a verified business payment channel. Matched phrase: \"{phrase}\".","points":20})
    urls=get_urls(text)
    for u in urls:
        for finding in inspect_url(u): found.append({**finding,"source_url":u})
    if re.search(r"(?i)\b(gift card|crypto|wire transfer|otp|one.time code)\b",text) and re.search(r"(?i)\b(send|share|tell|provide|buy|transfer)\b",text):
        found.append({"code":"actionable_request","title":"Request to send value or a code","detail":"The text pairs an instruction with payment or authentication terminology.","points":18})
    # De-duplicate evidence, preserve first occurrence.
    seen=set(); unique=[]
    for f in found:
        key=(f['code'],f.get('source_url',''))
        if key not in seen: seen.add(key); unique.append(f)
    score=min(100,sum(int(x["points"]) for x in unique))
    band="Low" if score<25 else "Moderate" if score<50 else "High" if score<75 else "Critical"
    action="If you believe someone may be in immediate danger, contact local emergency services or a trusted safety professional. Preserve the message and do not confront the sender alone." if any(x["code"]=="violent_threat_language" for x in unique) else "Do not click links or share codes/payments. Verify through a known official channel." if score>=50 else "Pause before acting. Independently verify the sender and destination." if score>=25 else "No strong heuristic indicators found. This does not guarantee the content is safe; verify independently."
    return {"id":secrets.token_hex(8),"kind":kind,"score":score,"category":band,"confidence":min(95,50+len(unique)*7),"confidence_label":"Heuristic signal coverage (not probability of fraud)","indicators":unique,"urls":urls,"recommendation":action,"timestamp":datetime.now(timezone.utc).isoformat(),"method":"Transparent heuristic checks; no trained model or external reputation lookup.","caution":"A low risk score does not guarantee safety. This tool can miss new or targeted scams."}

def add_ai_analysis(result: dict, text: str) -> dict:
    """Augment heuristics; model failure falls back transparently, and cannot lower severe rule hits."""
    ai = classify_text(text)
    if ai is None:
        result["ai_status"] = "unavailable_fallback"
        result["method"] = "Transparent heuristic checks; AI service unavailable, so the result uses the labelled heuristic fallback."
        return result
    result["ai_status"] = "completed"
    result["ai_model"] = ai["model"]
    result["ai_summary"] = ai["summary"]
    result["risk_type"] = ai["risk_type"]
    result["indicators"].extend(ai["indicators"])
    result["score"] = max(result["score"], ai["score"], 95 if ai["risk_type"] == "violent_threat" else 0)
    result["category"] = "Low" if result["score"] < 25 else "Moderate" if result["score"] < 50 else "High" if result["score"] < 75 else "Critical"
    result["confidence"] = ai["confidence"]
    result["confidence_label"] = "AI classification confidence (not probability of safety)"
    result["method"] = f"AI-assisted classification plus transparent heuristics ({ai['model']}); not a guarantee or threat-intelligence lookup."
    if ai["risk_type"] == "violent_threat" or any(x["code"] == "violent_threat_language" for x in result["indicators"]):
        result["recommendation"] = "If you believe someone may be in immediate danger, contact local emergency services or a trusted safety professional. Preserve the message and do not confront the sender alone."
    elif result["score"] >= 50:
        result["recommendation"] = "Do not click links or share codes/payments. Verify through a known official channel."
    elif result["score"] >= 25:
        result["recommendation"] = "Pause before acting. Independently verify the sender and destination."
    return result

@app.get("/api/health")
def health(): return {"status":"ok","detection":"AI-assisted with heuristic fallback","ai_configured":bool(os.environ.get("MANUS_API_URL") and os.environ.get("MANUS_API_KEY")),"auth":"not configured","persistence":"not configured"}
@app.post("/api/scan/url")
def scan_url(body: ScanIn): return add_ai_analysis(scan_content(body.content.strip(), "url"), body.content.strip())
@app.post("/api/scan/{kind}")
def scan_text(kind: str, body: ScanIn):
    if kind not in {"email","message","document","image","qr","qrcode"}: raise HTTPException(404,"Unknown scanner type")
    text=body.content
    if kind=="email":
        # Pasted email headers are examined without following links.
        parsed=BytesParser(policy=policy.default).parsebytes(text.encode("utf-8",errors="replace"))
        bodyparts=[]
        if parsed.is_multipart():
            for part in parsed.walk():
                if part.get_content_type() in ("text/plain","text/html"):
                    try: bodyparts.append(str(part.get_content()))
                    except Exception: continue
        else:
            try: bodyparts=[str(parsed.get_content())]
            except Exception: bodyparts=[text]
        readable=html.unescape(re.sub(r"<[^>]+>"," "," ".join(bodyparts)))
        result=scan_content(readable,"email")
        sender=parsed.get("From"); reply=parsed.get("Reply-To")
        if sender and reply and sender.lower()!=reply.lower(): result["indicators"].append({"code":"reply_to_mismatch","title":"From and Reply-To differ","detail":"Sender and Reply-To headers are different; this can be legitimate but warrants checking.","points":16})
        result["email_headers"]={"from":str(sender) if sender else None,"reply_to":str(reply) if reply else None,"subject":str(parsed.get("Subject")) if parsed.get("Subject") else None}
        if sender and not sender.lower().startswith("<") and re.search(r"(?i)(gmail|outlook|yahoo)",sender) and re.search(r"(?i)(bank|microsoft|paypal|amazon|support)",sender): result["indicators"].append({"code":"brand_free_email","title":"Brand wording with consumer email provider","detail":"The display address mentions a brand while using a free-mail provider; verify independently.","points":12})
        result["score"]=min(100,sum(x["points"] for x in result["indicators"])); result["category"]="Low" if result["score"]<25 else "Moderate" if result["score"]<50 else "High" if result["score"]<75 else "Critical"
        return add_ai_analysis(result, text)
    scan_kind = "qr" if kind == "qrcode" else kind
    return add_ai_analysis(scan_content(text,scan_kind), text)

ALLOWED={".png":"image/png",".jpg":"image/jpeg",".jpeg":"image/jpeg",".webp":"image/webp",".pdf":"application/pdf",".eml":"message/rfc822",".txt":"text/plain",".md":"text/markdown",".csv":"text/csv",".json":"application/json",".docx":"application/vnd.openxmlformats-officedocument.wordprocessingml.document"}
async def read_upload(file: UploadFile) -> bytes:
    name=Path(file.filename or "upload").name
    ext=Path(name).suffix.lower()
    if ext not in ALLOWED: raise HTTPException(415,"Supported: JPG, PNG, WEBP, PDF, EML, TXT, MD, CSV, JSON, DOCX")
    data=await file.read(MAX_BYTES+1)
    if not data or len(data)>MAX_BYTES: raise HTTPException(413,"File must be between 1 byte and 10 MiB")
    return data
@app.post("/api/scan/upload")
async def scan_upload(file: UploadFile=File(...), kind: str=Form("document")):
    data=await read_upload(file); name=Path(file.filename or "upload").name; ext=Path(name).suffix.lower(); text=""; notes=[]
    # Type signatures: reject mismatched extensions, with parsers downstream still treating inputs as untrusted.
    signatures={".png":data.startswith(b"\x89PNG\r\n\x1a\n"),".jpg":data.startswith(b"\xff\xd8"),".jpeg":data.startswith(b"\xff\xd8"),".pdf":data.startswith(b"%PDF-"),".docx":data.startswith(b"PK\x03\x04")}
    if ext in signatures and not signatures[ext]: raise HTTPException(415,"File content does not match its extension")
    if ext in {".eml",".txt",".md",".csv",".json"}: text=data.decode("utf-8",errors="replace")
    elif ext==".pdf":
        try:
            from pypdf import PdfReader
            reader=PdfReader(io.BytesIO(data), strict=True)
            if len(reader.pages)>100: raise HTTPException(413,"PDF exceeds 100 pages")
            text="\n".join((p.extract_text() or "") for p in reader.pages)[:30000]
        except HTTPException: raise
        except Exception: notes.append("PDF text extraction unavailable or file malformed; scanned content was not OCR'd.")
    elif ext==".docx":
        try:
            from docx import Document
            doc=Document(io.BytesIO(data)); text="\n".join(p.text for p in doc.paragraphs)[:30000]
        except Exception: notes.append("DOCX text extraction dependency is not installed.")
    elif ext in {".png",".jpg",".jpeg",".webp"}:
        try:
            from PIL import Image
            image=Image.open(io.BytesIO(data)); image.verify(); image=Image.open(io.BytesIO(data))
            if image.width*image.height>25_000_000: raise HTTPException(413,"Image dimensions exceed 25 megapixels")
            try:
                import pytesseract
                text = pytesseract.image_to_string(image)[:30000]
            except Exception:
                notes.append("Image validated. OCR is unavailable in this runtime; image text was not extracted.")
            try:
                from pyzbar.pyzbar import decode
                image=Image.open(io.BytesIO(data))
                for item in decode(image): text += item.data.decode("utf-8",errors="replace")+"\n"
            except Exception: notes.append("QR decoding unavailable (optional system library not configured).")
        except HTTPException: raise
        except Exception: raise HTTPException(415,"Image could not be safely decoded")
    scan_kind = "qr" if kind in {"qr","qrcode"} else "image" if ext in {".png",".jpg",".jpeg",".webp"} else "document"
    res=scan_content(text, scan_kind) if text.strip() else scan_content("", scan_kind)
    if text.strip():
        res=add_ai_analysis(res, text)
    else:
        res["ai_status"]="skipped_no_text"
        res["method"]="No readable text was extracted; AI analysis was skipped and no safety conclusion can be drawn."
    res["upload"]={"filename":name,"bytes":len(data),"extracted_text_chars":len(text),"notes":notes or (["No extractable text found."] if not text else [])}
    # No input bytes are persisted, returned or logged.
    return res

@app.get("/{path:path}", include_in_schema=False)
async def serve_frontend(path: str):
    root = Path("dist").resolve()
    if not root.is_dir():
        raise HTTPException(404, "Frontend build is not present")
    candidate = (root / path).resolve()
    if candidate != root and root not in candidate.parents:
        raise HTTPException(404, "Not found")
    if candidate.is_file():
        return FileResponse(candidate)
    return FileResponse(root / "index.html")
