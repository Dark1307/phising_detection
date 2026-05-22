# Mail Verification Setup

The mail verifier uses IMAP to read your mailbox and sends email text to the local PhishGuard API at `/api/scan/email`.

It does not need your normal email password. Use an app password from your mail provider.

## 1. Start the backend

```powershell
cd P:\projects\impact\backend
.\venv\Scripts\python.exe main.py
```

## 2. Configure your mailbox

For Gmail, enable 2-step verification and create an app password.

Create `P:\projects\impact\backend\.env` with:

```env
IMAP_SERVER=imap.gmail.com
IMAP_PORT=993
IMAP_FOLDER=INBOX
IMAP_EMAIL=your_email@gmail.com
IMAP_PASSWORD=your_app_password
PHISHGUARD_EMAIL_SCAN_URL=http://localhost:8000/api/scan/email
```

Or set the values only for the current PowerShell session:

```powershell
$env:IMAP_SERVER="imap.gmail.com"
$env:IMAP_PORT="993"
$env:IMAP_FOLDER="INBOX"
$env:IMAP_EMAIL="your_email@gmail.com"
$env:IMAP_PASSWORD="your_app_password"
$env:PHISHGUARD_EMAIL_SCAN_URL="http://localhost:8000/api/scan/email"
```

For Outlook, use:

```powershell
$env:IMAP_SERVER="outlook.office365.com"
$env:IMAP_PORT="993"
```

## 3. Choose what to scan

Scan new unread mail only:

```powershell
$env:IMAP_SEARCH_CRITERIA="UNSEEN"
$env:IMAP_MAX_EMAILS="25"
```

Scan existing mailbox history:

```powershell
$env:IMAP_SEARCH_CRITERIA="ALL"
$env:IMAP_MAX_EMAILS="0"
```

The monitor records scanned message UIDs in `imap_scanned_uids.txt`, so it does not re-scan the same messages on the next run.

## 4. Run the monitor

```powershell
cd P:\projects\impact\backend
.\venv\Scripts\python.exe imap_monitor.py
```

Keep this terminal open while you want automatic mail verification running.
