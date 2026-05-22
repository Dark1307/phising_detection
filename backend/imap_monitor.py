import email
import imaplib
import os
import time
import json
from email.header import decode_header
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


def load_env_file(path: Path = Path(".env")) -> None:
    if not path.exists():
        return

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue

        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


load_env_file()

IMAP_SERVER = os.getenv("IMAP_SERVER", "imap.gmail.com")
IMAP_PORT = int(os.getenv("IMAP_PORT", "993"))
IMAP_FOLDER = os.getenv("IMAP_FOLDER", "INBOX")
IMAP_EMAIL = os.getenv("IMAP_EMAIL", "")
IMAP_PASSWORD = os.getenv("IMAP_PASSWORD", "")
IMAP_SEARCH_CRITERIA = os.getenv("IMAP_SEARCH_CRITERIA", "UNSEEN")
IMAP_POLL_SECONDS = int(os.getenv("IMAP_POLL_SECONDS", "30"))
IMAP_MAX_EMAILS = int(os.getenv("IMAP_MAX_EMAILS", "25"))
IMAP_STATE_FILE = Path(os.getenv("IMAP_STATE_FILE", "imap_scanned_uids.txt"))
API_ENDPOINT = os.getenv("PHISHGUARD_EMAIL_SCAN_URL", "http://localhost:8000/api/scan/email")


def require_config() -> None:
    missing = [name for name, value in {"IMAP_EMAIL": IMAP_EMAIL, "IMAP_PASSWORD": IMAP_PASSWORD}.items() if not value]
    if missing:
        raise RuntimeError(f"Missing required environment variable(s): {', '.join(missing)}")


def connect_imap() -> imaplib.IMAP4_SSL:
    require_config()
    mail = imaplib.IMAP4_SSL(IMAP_SERVER, IMAP_PORT)
    mail.login(IMAP_EMAIL, IMAP_PASSWORD)
    mail.select(IMAP_FOLDER)
    return mail


def decode_mime_header(value: str | None) -> str:
    if not value:
        return "(no subject)"

    decoded_parts: list[str] = []
    for part, encoding in decode_header(value):
        if isinstance(part, bytes):
            decoded_parts.append(part.decode(encoding or "utf-8", errors="replace"))
        else:
            decoded_parts.append(part)
    return "".join(decoded_parts)


def decode_payload(part: email.message.Message) -> str:
    payload = part.get_payload(decode=True)
    if not payload:
        return ""

    charset = part.get_content_charset() or "utf-8"
    return payload.decode(charset, errors="replace")


def get_email_body(message: email.message.Message) -> str:
    if message.is_multipart():
        for part in message.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition"))
            if content_type == "text/plain" and "attachment" not in content_disposition:
                return decode_payload(part)
        return ""

    return decode_payload(message)


def load_scanned_uids() -> set[str]:
    if not IMAP_STATE_FILE.exists():
        return set()

    return {line.strip() for line in IMAP_STATE_FILE.read_text(encoding="utf-8").splitlines() if line.strip()}


def save_scanned_uid(uid: str) -> None:
    with IMAP_STATE_FILE.open("a", encoding="utf-8") as file:
        file.write(f"{uid}\n")


def search_uids(
    mail: imaplib.IMAP4_SSL,
    criteria: str = IMAP_SEARCH_CRITERIA,
    max_emails: int = IMAP_MAX_EMAILS,
) -> list[str]:
    status, data = mail.uid("search", None, criteria)
    if status != "OK" or not data or not data[0]:
        return []

    uids = [uid.decode("ascii") for uid in data[0].split()]
    if max_emails > 0:
        return uids[-max_emails:]
    return uids


def fetch_message(mail: imaplib.IMAP4_SSL, uid: str) -> email.message.Message | None:
    status, data = mail.uid("fetch", uid, "(RFC822)")
    if status != "OK":
        print(f"Could not fetch UID {uid}: {status}")
        return None

    for response_part in data:
        if isinstance(response_part, tuple):
            return email.message_from_bytes(response_part[1])
    return None


def scan_message(message: email.message.Message) -> None:
    subject = decode_mime_header(message.get("Subject"))
    sender = decode_mime_header(message.get("From"))
    body = get_email_body(message)
    full_content = f"From: {sender}\nSubject: {subject}\n\n{body}"
    source = f"{sender} | {subject}"

    payload = urlencode({"content": full_content, "source": source}).encode("utf-8")
    request = Request(
        API_ENDPOINT,
        data=payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )

    with urlopen(request, timeout=30) as response:
        result = json.loads(response.read().decode("utf-8"))

    print(f"Scanned: {subject} -> Score: {result['risk_score']}, Status: {result['classification']}")


def monitor_inbox() -> None:
    print(f"Starting IMAP monitor for {IMAP_EMAIL} on {IMAP_SERVER}/{IMAP_FOLDER}")
    print(f"Search criteria: {IMAP_SEARCH_CRITERIA}; max per poll: {IMAP_MAX_EMAILS or 'all'}")

    scanned_uids = load_scanned_uids()

    while True:
        try:
            mail = connect_imap()
            for uid in search_uids(mail):
                if uid in scanned_uids:
                    continue

                message = fetch_message(mail, uid)
                if message is None:
                    continue

                try:
                    scan_message(message)
                    scanned_uids.add(uid)
                    save_scanned_uid(uid)
                except (HTTPError, URLError, TimeoutError) as exc:
                    print(f"API scan failed for UID {uid}: {exc}")

            mail.logout()
        except Exception as exc:
            print(f"IMAP monitor error: {exc}")

        time.sleep(IMAP_POLL_SECONDS)


if __name__ == "__main__":
    monitor_inbox()
