# PhishGuard Platform

AI-powered phishing detection for **URLs**, **emails**, **QR codes**, and **attachments**, with a React dashboard and FastAPI backend.

## Features

- Manual threat scanner (4 input types)
- Live dashboard with scan history and charts
- IMAP mailbox scanning (Gmail / Outlook)
- Hybrid detection: ML models + security heuristics

## Tech stack

| Layer | Stack |
|-------|--------|
| Frontend | React, TypeScript, Vite, Chart.js |
| Backend | FastAPI, SQLAlchemy, PyTorch, XGBoost, Transformers |

## Setup (local)

### Backend

```powershell
cd backend
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
# Edit .env with YOUR credentials (never commit .env)
python main.py
```

API runs at `http://localhost:8000`

### Frontend

```powershell
cd frontend
npm install
copy .env.example .env
npm run dev
```

### Train models (optional)

```powershell
cd backend
.\venv\Scripts\python.exe training_scripts\train_xgboost_url.py
.\venv\Scripts\python.exe training_scripts\train_cnn_qr.py
.\venv\Scripts\python.exe training_scripts\train_lstm_attachment.py
```

Place `url_phishing.csv` in `backend/dataset/` before URL training (not included in repo due to size).

## Environment variables

See `backend/.env.example` and `frontend/.env.example`.  
**Do not commit real passwords or app tokens.**

## Uploading to GitHub safely

1. Confirm `.env` is **not** tracked: `git status` must not list `backend/.env`
2. Only commit `.env.example` files with placeholder values
3. If you ever pushed secrets by mistake, rotate Gmail app password immediately
4. Large folders (`venv`, `node_modules`, `dataset`) are gitignored

## License

Academic / portfolio use — add your license if needed.
