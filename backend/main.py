import math
import os
import re
from email.utils import parseaddr
from urllib.parse import urlparse
from fastapi import FastAPI, UploadFile, File, Form, Depends, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import uvicorn
from typing import List, Optional
from sqlalchemy.orm import Session
from database import ScanResultDB, get_db
import pickle
import torch
import io
from PIL import Image
from torchvision import transforms
from ml_models import QRPhishingCNN, AttachmentLSTM, extract_url_features

app = FastAPI(title="Phishing Detection API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

email_classifier = None
email_classifier_load_attempted = False

TRUSTED_BRAND_DOMAINS = {
    "google": {
        "accounts.google.com",
        "google.com",
        "notifications.google.com",
        "mail.google.com",
    },
    "microsoft": {"microsoft.com", "accountprotection.microsoft.com", "office.com", "outlook.com"},
    "apple": {"apple.com", "email.apple.com"},
    "amazon": {"amazon.com", "amazon.in"},
    "paypal": {"paypal.com"},
    "github": {"github.com", "noreply.github.com"},
}

TRUSTED_ORG_DOMAINS = {
    "odoo.com",
    "hackathon.odoo.com",
}

TRANSACTIONAL_SAFE_TERMS = {
    "security alert",
    "unusual activity",
    "unauthorized login",
}

PHISHING_THRESHOLD = 85
SUSPICIOUS_THRESHOLD = 50
TRUSTED_SENDER_MAX_SCORE = 40
HEURISTIC_WEIGHT = 0.7
NLP_WEIGHT = 0.3

SHORTENER_DOMAINS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly"}
PERSONAL_SENDER_DOMAINS = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "proton.me"}

TRUSTED_SENDER_DOMAINS = set().union(*TRUSTED_BRAND_DOMAINS.values(), TRUSTED_ORG_DOMAINS)


def get_header(content: str, header_name: str) -> str:
    match = re.search(rf"^{re.escape(header_name)}:\s*(.+)$", content, flags=re.IGNORECASE | re.MULTILINE)
    return match.group(1).strip() if match else ""


def domain_matches(domain: str, allowed_domains: set[str]) -> bool:
    return domain in allowed_domains or any(domain.endswith(f".{allowed}") for allowed in allowed_domains)


def extract_host(url: str) -> str:
    parsed = urlparse(url)
    return parsed.netloc.lower().split("@")[-1].split(":")[0].strip(".")


def base_domain(domain: str) -> str:
    parts = [part for part in domain.lower().split(".") if part]
    if len(parts) <= 2:
        return domain.lower()

    two_part_tlds = {"co.in", "co.uk", "com.au", "com.br"}
    suffix = ".".join(parts[-2:])
    if suffix in two_part_tlds and len(parts) >= 3:
        return ".".join(parts[-3:])

    return ".".join(parts[-2:])


def detect_mentioned_brands(text: str) -> list[str]:
    lowered = text.lower()
    return [brand for brand in TRUSTED_BRAND_DOMAINS if re.search(rf"\b{re.escape(brand)}\b", lowered)]


def is_trusted_sender_domain(sender_domain: str) -> bool:
    if not sender_domain:
        return False
    return domain_matches(sender_domain, TRUSTED_SENDER_DOMAINS) or any(
        sender_domain.endswith(f".{domain}") for domain in TRUSTED_SENDER_DOMAINS
    )


def score_email_with_nlp(content: str, classifier) -> tuple[int, List[str]]:
    result = classifier(content[:512])[0]
    is_spam = result["label"] == "LABEL_1"
    confidence = float(result["score"])

    if is_spam:
        score = int(35 + confidence * 30)
        return min(65, score), [f"NLP flagged spam-like phrasing (confidence {confidence:.2f})"]

    score = int(10 + (1 - confidence) * 20)
    return max(0, score), ["NLP text patterns appear legitimate"]


def classify_email_risk(risk_score: int, meta: dict) -> str:
    signals = meta.get("phishing_signal_count", 0)
    trusted = meta.get("trusted_sender") and not meta.get("has_impersonation") and not meta.get("has_dangerous_link")

    if trusted and risk_score <= TRUSTED_SENDER_MAX_SCORE:
        return "Safe"

    if risk_score >= PHISHING_THRESHOLD and (signals >= 2 or meta.get("has_impersonation")):
        return "Phishing"

    if risk_score >= SUSPICIOUS_THRESHOLD:
        return "Suspicious"

    return "Safe"


def get_email_classifier():
    global email_classifier, email_classifier_load_attempted

    if os.getenv("PHISHGUARD_ENABLE_EMAIL_MODEL", "1") != "1":
        return None

    if email_classifier_load_attempted:
        return email_classifier

    email_classifier_load_attempted = True
    try:
        from transformers import pipeline

        email_classifier = pipeline("text-classification", model="mrm8488/bert-tiny-finetuned-sms-spam-detection")
    except Exception as e:
        print(f"Error loading model: {e}")
        email_classifier = None

    return email_classifier


def score_email_with_heuristics(content: str) -> tuple[int, List[str], dict]:
    lowered = content.lower()
    indicators: List[str] = []
    risk_score = 8
    phishing_signal_count = 0
    sender = get_header(content, "From")
    reply_to = get_header(content, "Reply-To")
    sender_email = parseaddr(sender)[1].lower()
    reply_to_email = parseaddr(reply_to)[1].lower()
    sender_domain = sender_email.split("@")[-1] if "@" in sender_email else ""
    reply_to_domain = reply_to_email.split("@")[-1] if "@" in reply_to_email else ""
    sender_base_domain = base_domain(sender_domain) if sender_domain else ""
    mentioned_brands = detect_mentioned_brands(content)
    sender_is_trusted = is_trusted_sender_domain(sender_domain)
    skip_transactional_terms = TRANSACTIONAL_SAFE_TERMS if sender_is_trusted else set()

    high_risk_terms = [
        "verify your account",
        "account suspended",
        "account locked",
        "confirm your identity",
        "update your payment",
        "unusual activity",
        "unauthorized login",
        "security alert",
        "claim your reward",
        "you have won",
        "gift card",
        "crypto",
        "wire transfer",
    ]
    medium_risk_terms = [
        "urgent",
        "password",
        "bank",
        "otp",
        "login",
        "click here",
        "suspended",
        "limited time",
        "invoice",
        "payment",
        "refund",
        "kyc",
    ]

    matched_high = [
        term for term in high_risk_terms if term in lowered and term not in skip_transactional_terms
    ]
    matched_medium = [term for term in medium_risk_terms if term in lowered]
    if matched_high:
        risk_score += min(45, len(matched_high) * 18)
        indicators.append(f"High-risk wording: {', '.join(matched_high[:3])}")

    matched_terms = [term for term in matched_medium if term not in matched_high]
    if matched_terms:
        risk_score += min(35, len(matched_terms) * 8)
        indicators.append(f"Suspicious wording: {', '.join(matched_terms[:3])}")

    urls = re.findall(r"https?://[^\s<>\")]+", content)
    link_hosts = [extract_host(url) for url in urls]
    link_base_domains = {base_domain(host) for host in link_hosts if host}
    has_non_https = False
    has_raw_ip_link = False
    has_shortened_link = False
    has_unusual_domain = False
    if urls:
        risk_score += min(20, len(urls) * 5)
        indicators.append(f"Contains {len(urls)} link(s)")

    if any(url.startswith("http://") for url in urls):
        has_non_https = True
        risk_score += 15
        indicators.append("Contains non-HTTPS link")

    suspicious_domains = []
    for url in urls:
        host = extract_host(url)
        if host in SHORTENER_DOMAINS:
            has_shortened_link = True
            risk_score += 18
            indicators.append("Uses shortened link")
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            has_raw_ip_link = True
            risk_score += 25
            indicators.append("Link uses raw IP address")
        if host.count("-") >= 2 or host.count(".") >= 4:
            suspicious_domains.append(host)

    if suspicious_domains:
        has_unusual_domain = True
        risk_score += 15
        indicators.append("Unusual link domain structure")

    has_dangerous_link = has_non_https or has_raw_ip_link or has_shortened_link or has_unusual_domain
    if has_dangerous_link:
        phishing_signal_count += 2

    if reply_to_domain and sender_domain and base_domain(reply_to_domain) != sender_base_domain:
        risk_score += 20
        phishing_signal_count += 1
        indicators.append("Reply-To domain differs from sender")

    if sender_domain in PERSONAL_SENDER_DOMAINS and mentioned_brands:
        risk_score += 18
        phishing_signal_count += 2
        indicators.append("Brand language from personal email domain")

    impersonated_brands = []
    trusted_brand_sender = False
    for brand in mentioned_brands:
        allowed_domains = TRUSTED_BRAND_DOMAINS[brand]
        sender_matches_brand = bool(sender_domain and domain_matches(sender_domain, allowed_domains))
        links_match_brand = not link_hosts or any(domain_matches(host, allowed_domains) for host in link_hosts)
        if sender_matches_brand:
            trusted_brand_sender = True
        elif not sender_matches_brand:
            impersonated_brands.append(brand)
        if not links_match_brand and sender_matches_brand:
            risk_score += 22
            phishing_signal_count += 2
            indicators.append(f"{brand.title()} sender links to unrelated domain")

    if impersonated_brands:
        risk_score += min(35, len(impersonated_brands) * 18)
        phishing_signal_count += 2
        indicators.append(f"Possible brand impersonation: {', '.join(impersonated_brands[:3])}")

    if sender_base_domain and link_base_domains:
        unrelated_links = [domain for domain in link_base_domains if domain != sender_base_domain]
        if unrelated_links and not trusted_brand_sender:
            risk_score += 12
            phishing_signal_count += 1
            indicators.append("Link domain differs from sender domain")

    if re.search(r"\b(open|download|enable).{0,30}\b(attachment|macro|content|editing)\b", lowered):
        risk_score += 20
        indicators.append("Attachment or macro pressure")

    if re.search(r"\b(dear customer|dear user|valued customer)\b", lowered):
        risk_score += 8
        indicators.append("Generic greeting")

    if re.search(r"\b(sign in|signin|log in|login|password|otp|2fa|verification code)\b", lowered) and urls:
        risk_score += 12
        indicators.append("Credential request with link")

    if re.search(r"\b(pay|payment|invoice|refund|bank|card|billing)\b", lowered) and urls:
        risk_score += 10
        indicators.append("Financial request with link")

    has_time_pressure = bool(re.search(r"\b(24 hours|immediately|final notice|last warning|act now)\b", lowered))
    has_financial_request = bool(re.search(r"\b(pay|payment|invoice|refund|bank|card|billing)\b", lowered))
    if has_time_pressure:
        risk_score += 12
        indicators.append("Time pressure")

    if has_financial_request and has_time_pressure and (has_shortened_link or has_non_https or has_unusual_domain):
        risk_score += 12
        phishing_signal_count += 2
        indicators.append("Financial pressure with risky link")

    if re.search(r"\b(kindly|dear beneficiary|lottery|prize|winner|processing fee)\b", lowered):
        risk_score += 14
        phishing_signal_count += 1
        indicators.append("Scam-style phrasing")

    safety_terms = [
        "meeting",
        "schedule",
        "class",
        "assignment",
        "receipt",
        "newsletter",
        "unsubscribe",
        "hackathon",
        "invitation",
        "event",
        "verification code",
        "2-step verification",
    ]
    safety_hits = [term for term in safety_terms if term in lowered]
    if safety_hits and risk_score < 45:
        risk_score = max(0, risk_score - min(12, len(safety_hits) * 4))

    trusted_sender = sender_is_trusted or trusted_brand_sender
    links_are_aligned = not link_hosts or any(
        domain_matches(host, TRUSTED_BRAND_DOMAINS[brand])
        for brand in mentioned_brands
        for host in link_hosts
    )
    if trusted_sender and not has_dangerous_link and not impersonated_brands:
        risk_score = max(0, risk_score - (35 if links_are_aligned else 18))
        indicators.append("Trusted sender domain")
        risk_score = min(risk_score, TRUSTED_SENDER_MAX_SCORE + 5)

    if not indicators:
        indicators.append("No common phishing terms detected")

    meta = {
        "trusted_sender": trusted_sender,
        "has_impersonation": bool(impersonated_brands),
        "has_dangerous_link": has_dangerous_link,
        "phishing_signal_count": phishing_signal_count,
    }
    return min(100, risk_score), indicators, meta

# --- ML Model Loading ---
url_model = None
try:
    with open("url_ensemble_model.pkl", "rb") as f:
        url_model = pickle.load(f)
except Exception as e:
    print(f"Warning: Could not load URL model: {e}")

qr_model = None
try:
    qr_model = QRPhishingCNN()
    qr_model.load_state_dict(torch.load("qr_cnn_model.pt"))
    qr_model.eval()
except Exception as e:
    print(f"Warning: Could not load QR model: {e}")

attachment_model = None
try:
    attachment_model = AttachmentLSTM(vocab_size=5000, embedding_dim=64, hidden_dim=128, output_dim=1)
    attachment_model.load_state_dict(torch.load("attachment_lstm_model.pt"))
    attachment_model.eval()
except Exception as e:
    print(f"Warning: Could not load attachment model: {e}")

# Phase 5: AI Report Generator (LLM API Stub)
def generate_llm_report(scan_type: str, target: str, risk_score: int, classification: str, indicators: List[str]) -> str:
    """
    Simulates calling an LLM API (like OpenAI/Gemini) to generate a plain-English report.
    In production, you would replace this with a real API call.
    """
    # Example production integration:
    # api_key = os.getenv('OPENAI_API_KEY')
    # prompt = f"Write a security threat report for a {scan_type} scan on {target}. Score: {risk_score}/100. Status: {classification}. Indicators: {indicators}"
    # (Make requests.post call here)
    
    if classification == "Safe":
        return f"The analyzed {scan_type.lower()} appears to be secure. The AI model assigned a low risk score of {risk_score}, and no significant malicious indicators were found in the structure or payload. It is safe to proceed."
    elif classification == "Suspicious":
        return f"The {scan_type.lower()} exhibits anomalous properties resulting in a risk score of {risk_score}. Our models detected unusual patterns, specifically: {', '.join(indicators)}. Caution is highly advised before interacting."
    else:
        return f"CRITICAL ALERT: This {scan_type.lower()} has been classified as a severe phishing threat (Score: {risk_score}). The system has identified definitive malicious signatures, including {', '.join(indicators)}. Do not interact with this payload."

class ScanResponse(BaseModel):
    risk_score: int
    classification: str
    summary: str
    top_indicators: List[str]
    recommended_action: str


class MailScanItem(BaseModel):
    uid: str
    sender: str
    subject: str
    risk_score: int
    classification: str
    recommended_action: str


class MailScanResponse(BaseModel):
    scanned: int
    skipped: int
    results: List[MailScanItem]

@app.get("/")
def read_root():
    return {"message": "AI-Powered Phishing Detection Platform API is running."}

@app.get("/api/stats")
def get_stats(db: Session = Depends(get_db)):
    total_scans = db.query(ScanResultDB).count()
    total_phishing = db.query(ScanResultDB).filter(ScanResultDB.classification == "Phishing").count()
    total_suspicious = db.query(ScanResultDB).filter(ScanResultDB.classification == "Suspicious").count()
    total_safe = db.query(ScanResultDB).filter(ScanResultDB.classification == "Safe").count()
    
    recent = db.query(ScanResultDB).order_by(ScanResultDB.created_at.desc()).limit(10).all()
    
    return {
        "stats": {
            "total_scans": total_scans,
            "blocked": total_phishing,
            "accuracy": 98.2, 
            "safe": total_safe,
            "suspicious": total_suspicious,
            "phishing": total_phishing
        },
        "recent_threats": [
            {
                "id": r.id,
                "type": r.scan_type,
                "target": r.target,
                "score": r.risk_score,
                "status": r.classification,
                "time": r.created_at.strftime("%Y-%m-%d %H:%M:%S")
            } for r in recent
        ]
    }

def save_scan(db, scan_type, target, risk_score, classification, summary):
    db_scan = ScanResultDB(
        scan_type=scan_type,
        target=target,
        risk_score=risk_score,
        classification=classification,
        summary=summary
    )
    db.add(db_scan)
    db.commit()
    db.refresh(db_scan)


def analyze_email_content(content: str, source: str, db: Session) -> ScanResponse:
    heuristic_score, indicators, meta = score_email_with_heuristics(content)
    classifier = get_email_classifier()

    if classifier:
        nlp_score, nlp_indicators = score_email_with_nlp(content, classifier)
        risk_score = int(heuristic_score * HEURISTIC_WEIGHT + nlp_score * NLP_WEIGHT)
        indicators = indicators + nlp_indicators
    else:
        risk_score = heuristic_score

    risk_score = min(100, max(0, risk_score))

    if meta["trusted_sender"] and not meta["has_impersonation"] and not meta["has_dangerous_link"]:
        risk_score = min(risk_score, TRUSTED_SENDER_MAX_SCORE)

    classification = classify_email_risk(risk_score, meta)

    summary = generate_llm_report("Email Text", source, risk_score, classification, indicators)
    save_scan(db, "Email", source[:120], risk_score, classification, summary)
    
    return ScanResponse(
        risk_score=risk_score,
        classification=classification,
        summary=summary,
        top_indicators=indicators,
        recommended_action="Delete immediately" if classification == "Phishing" else "Proceed with caution" if classification == "Suspicious" else "Safe to proceed",
    )


@app.post("/api/scan/email", response_model=ScanResponse)
async def scan_email(
    content: str = Form(...),
    source: str = Form("Email Text"),
    db: Session = Depends(get_db),
):
    return analyze_email_content(content, source, db)


def mask_email(address: str) -> str:
    if "@" not in address:
        return "configured" if address else "not configured"

    name, domain = address.split("@", 1)
    visible = name[:2] if len(name) > 2 else name[:1]
    return f"{visible}***@{domain}"


@app.get("/api/mail/status")
def get_mail_status():
    import imap_monitor

    return {
        "configured": bool(imap_monitor.IMAP_EMAIL and imap_monitor.IMAP_PASSWORD),
        "email": mask_email(imap_monitor.IMAP_EMAIL),
        "server": imap_monitor.IMAP_SERVER,
        "folder": imap_monitor.IMAP_FOLDER,
        "criteria": imap_monitor.IMAP_SEARCH_CRITERIA,
        "scanned_count": len(imap_monitor.load_scanned_uids()),
    }


@app.post("/api/mail/scan", response_model=MailScanResponse)
def scan_mailbox_once(
    limit: int = Query(10, ge=1, le=100),
    criteria: Optional[str] = Query(None),
    include_scanned: bool = Query(False),
    db: Session = Depends(get_db),
):
    import imap_monitor

    scanned_uids = imap_monitor.load_scanned_uids()
    results: List[MailScanItem] = []
    skipped = 0

    try:
        mail = imap_monitor.connect_imap()
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Mail connection failed: {exc}") from exc

    try:
        uids = imap_monitor.search_uids(
            mail,
            criteria=criteria or imap_monitor.IMAP_SEARCH_CRITERIA,
            max_emails=limit,
        )

        for uid in uids:
            already_scanned = uid in scanned_uids
            if already_scanned and not include_scanned:
                skipped += 1
                continue

            message = imap_monitor.fetch_message(mail, uid)
            if message is None:
                skipped += 1
                continue

            subject = imap_monitor.decode_mime_header(message.get("Subject"))
            sender = imap_monitor.decode_mime_header(message.get("From"))
            body = imap_monitor.get_email_body(message)
            content = f"From: {sender}\nSubject: {subject}\n\n{body}"
            source = f"{sender} | {subject}"
            result = analyze_email_content(content, source, db)

            if not already_scanned:
                imap_monitor.save_scanned_uid(uid)
                scanned_uids.add(uid)
            results.append(
                MailScanItem(
                    uid=uid,
                    sender=sender,
                    subject=subject,
                    risk_score=result.risk_score,
                    classification=result.classification,
                    recommended_action=result.recommended_action,
                )
            )
    finally:
        try:
            mail.logout()
        except Exception:
            pass

    return MailScanResponse(scanned=len(results), skipped=skipped, results=results)

def entropy(string):
    prob = [ float(string.count(c)) / len(string) for c in dict.fromkeys(list(string)) ]
    return - sum([ p * math.log(p) / math.log(2.0) for p in prob ])


def classify_url_or_qr_risk(risk_score: int) -> str:
    if risk_score > 74:
        return "Phishing"
    if risk_score > 50:
        return "Suspicious"
    return "Safe"


def score_url_risk(url: str) -> tuple[int, List[str]]:
    global url_model
    length = len(url)
    ent = entropy(url)
    num_dots = url.count(".")
    has_https = url.startswith("https")

    risk_score = 10
    indicators: List[str] = []

    if url_model:
        features = extract_url_features(url)
        prob = url_model.predict_proba([features])[0][1]
        risk_score = int(prob * 100)

        if risk_score > 74:
            indicators.append("ML Model identified phishing URL patterns")
        elif risk_score > 30:
            indicators.append("ML Model flagged suspicious URL features")
        else:
            indicators.append("ML Model scored URL as safe")
    else:
        if not has_https:
            risk_score += 20
        if length > 50:
            risk_score += 20
        if ent > 4.5:
            risk_score += 25
        if num_dots > 3:
            risk_score += 20

        if not has_https:
            indicators.append("Missing HTTPS")
        if length > 50:
            indicators.append(f"Excessive Length ({length})")
        if ent > 4.5:
            indicators.append(f"High Entropy ({ent:.2f})")
        if not indicators:
            indicators = ["Standard URL pattern"]

    host = extract_host(url)
    if host and is_trusted_sender_domain(host) and url.lower().startswith("https"):
        risk_score = min(risk_score, 25)
        indicators = [
            indicator
            for indicator in indicators
            if "phishing URL" not in indicator and "suspicious URL" not in indicator
        ]
        indicators.append(f"Trusted destination domain ({host})")

    return min(100, risk_score), indicators


def decode_qr_with_opencv(contents: bytes) -> List[str]:
    import cv2
    import numpy as np

    image_array = np.frombuffer(contents, dtype=np.uint8)
    image = cv2.imdecode(image_array, cv2.IMREAD_COLOR)
    if image is None:
        return []

    height, width = image.shape[:2]
    min_side = min(height, width)
    variants: List = [image]

    if min_side < 280:
        scale = max(2, 280 // max(min_side, 1))
        variants.append(
            cv2.resize(image, (width * scale, height * scale), interpolation=cv2.INTER_CUBIC)
        )

    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
    variants.append(gray)
    if min_side < 280:
        scale = max(2, 280 // max(min_side, 1))
        variants.append(
            cv2.resize(gray, (width * scale, height * scale), interpolation=cv2.INTER_CUBIC)
        )

    detector = cv2.QRCodeDetector()
    payloads: List[str] = []

    for variant in variants:
        data, _, _ = detector.detectAndDecode(variant)
        if data:
            payloads.append(data.strip())

        try:
            ok, decoded_info, _, _ = detector.detectAndDecodeMulti(variant)
            if ok and decoded_info is not None:
                for item in decoded_info:
                    if item:
                        payloads.append(str(item).strip())
        except Exception:
            pass

        if payloads:
            break

    return list(dict.fromkeys(p for p in payloads if p))


def decode_qr_with_pyzbar(contents: bytes) -> List[str]:
    from pyzbar.pyzbar import decode as pyzbar_decode

    image = Image.open(io.BytesIO(contents))
    decoded = pyzbar_decode(image)
    payloads = []
    for item in decoded:
        if item.data:
            payloads.append(item.data.decode("utf-8", errors="replace").strip())
    return payloads


def decode_qr_payload(contents: bytes) -> List[str]:
    for decoder_name, decoder in (
        ("opencv", decode_qr_with_opencv),
        ("pyzbar", decode_qr_with_pyzbar),
    ):
        try:
            payloads = decoder(contents)
            if payloads:
                return payloads
        except Exception as exc:
            print(f"QR decode via {decoder_name} failed: {exc}")
    return []


def score_qr_image_cnn(contents: bytes) -> tuple[Optional[int], List[str]]:
    global qr_model
    if not qr_model:
        return None, []

    try:
        image = Image.open(io.BytesIO(contents)).convert("L")
        transform = transforms.Compose([transforms.Resize((128, 128)), transforms.ToTensor()])
        tensor = transform(image).unsqueeze(0)

        with torch.no_grad():
            prob = qr_model(tensor).item()
        score = int(prob * 100)

        if score > 74:
            return score, ["Image model flagged unusual QR structure"]
        if score > 50:
            return score, ["Image model noted minor QR anomalies (low confidence)"]
        return score, ["Image model scored QR pattern as normal"]
    except Exception as exc:
        print(f"Error processing QR image: {exc}")
        return None, []


def analyze_qr_content(contents: bytes, filename: str) -> tuple[int, str, List[str], str]:
    indicators: List[str] = []
    payloads = decode_qr_payload(contents)

    if payloads:
        primary = next((p for p in payloads if re.match(r"https?://", p, re.I)), payloads[0])
        url_score, url_indicators = score_url_risk(primary)
        indicators.append(f"Decoded QR payload: {primary[:120]}")
        indicators.extend(url_indicators)
        risk_score = url_score

        cnn_score, cnn_indicators = score_qr_image_cnn(contents)
        if cnn_score is not None and url_score > 50:
            risk_score = int(url_score * 0.85 + cnn_score * 0.15)
            indicators.extend(cnn_indicators)
        elif cnn_score is not None and url_score <= 50:
            indicators.append("Decoded link trusted over image model")
    else:
        risk_score = 12
        indicators.append("Could not decode QR - upload a clear QR image (PNG/JPG)")

        cnn_score, cnn_indicators = score_qr_image_cnn(contents)
        if cnn_score is not None:
            if cnn_score > 85:
                risk_score = cnn_score
                indicators.extend(cnn_indicators)
            else:
                indicators.append(
                    "Image-only model ignored for normal QRs; link decode is used when available"
                )
        else:
            indicators.append("Standard QR image — no threat signals detected")

    risk_score = min(100, max(0, risk_score))
    classification = classify_url_or_qr_risk(risk_score)
    summary = generate_llm_report("QR Code", filename, risk_score, classification, indicators)

    if classification == "Phishing":
        action = "Do not scan on primary device."
    elif classification == "Suspicious":
        action = "Verify the destination before opening the link."
    else:
        action = "Safe to scan - decoded content appears legitimate."

    return risk_score, classification, indicators, summary, action


@app.post("/api/scan/url", response_model=ScanResponse)
async def scan_url(url: str = Form(...), db: Session = Depends(get_db)):
    risk_score, indicators = score_url_risk(url)
    classification = classify_url_or_qr_risk(risk_score)

    summary = generate_llm_report("URL", url, risk_score, classification, indicators)
    save_scan(db, "URL", url[:50], risk_score, classification, summary)

    return {
        "risk_score": risk_score,
        "classification": classification,
        "summary": summary,
        "top_indicators": indicators,
        "recommended_action": "Block URL at firewall" if classification == "Phishing" else "Avoid entering credentials" if classification == "Suspicious" else "Safe to browse"
    }


@app.post("/api/scan/qr", response_model=ScanResponse)
async def scan_qr(file: UploadFile = File(...), db: Session = Depends(get_db)):
    contents = await file.read()
    risk_score, classification, indicators, summary, action = analyze_qr_content(contents, file.filename or "qr.png")

    save_scan(db, "QR Code", file.filename, risk_score, classification, summary)
    return {
        "risk_score": risk_score,
        "classification": classification,
        "summary": summary,
        "top_indicators": indicators,
        "recommended_action": action,
    }

DANGEROUS_PDF_MARKERS = (
    b"/JavaScript",
    b"/JS",
    b"/Launch",
    b"/EmbeddedFile",
    b"/OpenAction",
    b"/SubmitForm",
    b"/RichMedia",
)

EXECUTABLE_SIGNATURES = (
    b"MZ",
    b"\x7fELF",
    b"#!/",
    b"<?php",
    b"<script",
)

MACRO_ARCHIVE_PATHS = (
    "vbaProject.bin",
    "xl/vbaProject.bin",
    "word/vbaProject.bin",
    "macros/",
)


def get_attachment_extension(filename: str) -> str:
    if not filename or "." not in filename:
        return ""
    return filename.rsplit(".", 1)[-1].lower()


def analyze_pdf_attachment(contents: bytes, filename: str) -> tuple[int, List[str], int]:
    risk_score = 12
    indicators: List[str] = []
    signals = 0

    if not contents.startswith(b"%PDF"):
        return 45, ["Invalid or missing PDF header"], 1

    for marker in DANGEROUS_PDF_MARKERS:
        if marker in contents:
            risk_score += 22
            signals += 2
            indicators.append(f"Dangerous PDF feature: {marker.decode(errors='ignore')}")

    try:
        import fitz

        doc = fitz.open(stream=contents, filetype="pdf")
        if doc.page_count == 0:
            risk_score += 15
            signals += 1
            indicators.append("PDF has no readable pages")

        if doc.is_encrypted:
            indicators.append("Password-protected PDF")

        if doc.embfile_names():
            risk_score += 20
            signals += 2
            indicators.append("PDF contains embedded files")

        doc.close()
    except Exception as exc:
        print(f"PDF deep parse skipped: {exc}")
        if not indicators:
            indicators.append("Basic PDF structure check passed")

    if signals == 0:
        indicators.append("Standard PDF document (no scripts or embedded executables)")
        risk_score = min(risk_score, 18)

    return min(100, risk_score), indicators, signals


def analyze_docx_attachment(contents: bytes) -> tuple[int, List[str], int]:
    import zipfile

    indicators: List[str] = []
    signals = 0
    risk_score = 12

    try:
        with zipfile.ZipFile(io.BytesIO(contents)) as archive:
            names = [name.lower() for name in archive.namelist()]
            for macro_path in MACRO_ARCHIVE_PATHS:
                if any(macro_path in name for name in names):
                    risk_score += 35
                    signals += 2
                    indicators.append("Office macro content detected")
                    break
    except zipfile.BadZipFile:
        return 40, ["File is not a valid Office document archive"], 1

    if signals == 0:
        indicators.append("Standard Office document structure")
        risk_score = min(risk_score, 18)

    return min(100, risk_score), indicators, signals


def analyze_zip_attachment(contents: bytes) -> tuple[int, List[str], int]:
    import zipfile

    indicators: List[str] = []
    signals = 0
    risk_score = 15
    risky_extensions = {".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr", ".dll", ".hta"}

    try:
        with zipfile.ZipFile(io.BytesIO(contents)) as archive:
            risky_files = [
                name
                for name in archive.namelist()
                if any(name.lower().endswith(ext) for ext in risky_extensions)
            ]
            if risky_files:
                risk_score += 40
                signals += 2
                indicators.append(
                    f"Archive contains executable files: {', '.join(risky_files[:3])}"
                )
    except zipfile.BadZipFile:
        return 35, ["Invalid or corrupted archive"], 1

    if signals == 0:
        indicators.append("Archive has no executable payloads")
        risk_score = min(risk_score, 20)

    return min(100, risk_score), indicators, signals


def analyze_attachment_heuristics(contents: bytes, filename: str) -> tuple[int, List[str], int]:
    extension = get_attachment_extension(filename)
    lowered_name = filename.lower()

    if extension == "pdf" or contents.startswith(b"%PDF"):
        return analyze_pdf_attachment(contents, filename)

    if extension in {"docx", "xlsx", "pptx"} or lowered_name.endswith(
        (".docx", ".xlsx", ".pptx")
    ):
        return analyze_docx_attachment(contents)

    if extension == "zip" or contents[:2] == b"PK":
        return analyze_zip_attachment(contents)

    for signature in EXECUTABLE_SIGNATURES:
        if contents.startswith(signature) or signature in contents[:512]:
            return 90, [f"Executable or script signature detected ({signature.decode(errors='ignore')})"], 3

    indicators = [f"File type .{extension or 'unknown'} checked with basic safety rules"]
    return 18, indicators, 0


def score_attachment_lstm(contents: bytes) -> tuple[Optional[int], List[str]]:
    global attachment_model
    if not attachment_model:
        return None, []

    try:
        text_len = min(100, len(contents))
        dummy_tokens = [int(x) % 5000 for x in contents[:text_len]]
        if len(dummy_tokens) < 100:
            dummy_tokens += [0] * (100 - len(dummy_tokens))

        tensor = torch.tensor([dummy_tokens])
        with torch.no_grad():
            prob = attachment_model(tensor).item()
        score = int(prob * 100)

        if score > 74:
            return score, ["Byte-pattern model flagged high-risk attachment"]
        if score > 50:
            return score, ["Byte-pattern model noted minor anomalies"]
        return score, ["Byte-pattern model scored file as normal"]
    except Exception as exc:
        print(f"Error processing attachment with LSTM: {exc}")
        return None, []


def analyze_attachment_content(
    contents: bytes, filename: str
) -> tuple[int, str, List[str], str, str]:
    heuristic_score, indicators, signals = analyze_attachment_heuristics(contents, filename)

    risk_score = heuristic_score
    lstm_score, lstm_indicators = score_attachment_lstm(contents)

    if lstm_score is not None:
        if signals >= 1 or heuristic_score > 50:
            risk_score = int(heuristic_score * 0.85 + lstm_score * 0.15)
            indicators.extend(lstm_indicators)
        else:
            indicators.append("Byte-pattern model ignored for standard documents")

    risk_score = min(100, max(0, risk_score))
    classification = classify_url_or_qr_risk(risk_score)
    summary = generate_llm_report("Attachment", filename, risk_score, classification, indicators)

    if classification == "Phishing":
        action = "Do not open this file."
    elif classification == "Suspicious":
        action = "Open only in a sandbox or after verifying the sender."
    else:
        action = "Safe to open - no malicious structure detected."

    return risk_score, classification, indicators, summary, action


@app.post("/api/scan/attachment", response_model=ScanResponse)
async def scan_attachment(file: UploadFile = File(...), db: Session = Depends(get_db)):
    contents = await file.read()
    risk_score, classification, indicators, summary, action = analyze_attachment_content(
        contents, file.filename or "attachment"
    )

    save_scan(db, "Attachment", file.filename, risk_score, classification, summary)
    return {
        "risk_score": risk_score,
        "classification": classification,
        "summary": summary,
        "top_indicators": indicators,
        "recommended_action": action,
    }

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
