# Smart Hospital Queue Management & Simulation System

## Features
- Discrete-event hospital queue simulation.
- FCFS and priority queue policies.
- Scenario comparison, staffing optimization, surge testing, and M/M/c analysis.
- Login and registration with PBKDF2-HMAC-SHA256 password hashing and unique salts.
- SQLite user accounts and per-user simulation history.

## Run locally
```bash
python -m pip install -r requirements.txt
python -m streamlit run streamlit_app.py
```

## Important deployment note
The SQLite database (`hospital_users.db`) is created automatically. For a hosted deployment,
use persistent storage for this file. If the hosting platform uses ephemeral storage, accounts
and history may be lost after a restart. For multi-instance production deployment, replace
SQLite with a managed database and add HTTPS, rate limiting, password reset, and account
recovery. This is an academic prototype, not a production hospital patient-record system.

## Files
- `streamlit_app.py`: Streamlit UI, authentication, and user-specific history.
- `smart_hospital_simulation.py`: discrete-event simulation engine.
- `requirements.txt`: Python dependencies.
