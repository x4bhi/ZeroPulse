# Contributing to ZeroPulse

Thank you for contributing to **ZeroPulse** by [@x4bhi](https://github.com/x4bhi).

## Local Development Setup

### Backend (FastAPI + SQLite FTS5)
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe sync_cli.py --feeds cisa_kev first_epss nvd exploits
.\.venv\Scripts\python.exe -m pytest -v
```

### Frontend (React + TypeScript + Vite + Tailwind CSS v4)
```powershell
cd frontend
npm ci
npx tsc --noEmit
npm run build
```

## Pull Request Guidelines
1. Keep UI changes aligned with the existing dark and light theme design tokens.
2. Preserve backend API schemas, FTS5 search indexes, and ingestion contracts.
3. Retain original copyright headers and `NOTICE` attribution for **x4bhi (@x4bhi)** in all modified or derived files.
4. Ensure `pytest -v`, `npx tsc --noEmit`, and `npm run build` pass before submitting a PR.
