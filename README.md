# Cybercrime Evidence Correlation Agent

A lightweight college-hackathon investigation dashboard. Upload text, PDFs, or images; analyse evidence with regular expressions; correlate findings, calculate risk, and download a PDF case report.

## Requirements

- Node.js 18+
- Python 3.10+
- MongoDB Community Server or MongoDB Atlas

## Setup

### Backend

```bash
cd backend
python -m venv .venv
# Windows: .venv\\Scripts\\activate
pip install -r requirements.txt
copy .env.example .env
python app.py
```

Set `MONGO_URI` in `.env` (for example `mongodb://localhost:27017/cybercrime_agent`). The API runs on `http://localhost:5000`.

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Open the Vite address shown in the terminal (normally `http://localhost:5173`). Optionally set `VITE_API_URL` in `frontend/.env` for a deployed backend.

## Deployment

Deploy `frontend` to Vercel with `npm run build`. Deploy `backend` to Render using `gunicorn app:app`, set `MONGO_URI`, and set the frontend's `VITE_API_URL` to its public URL before building.

## Structure

```
frontend/   React + Vite dashboard
backend/    Flask API and analysis engine
uploads/    Saved evidence (created automatically)
reports/    Generated PDFs (created automatically)
```

The application intentionally starts with an empty database; cases are created only by investigators.
