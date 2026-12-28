# Euphoria BioTrack
Counting What Lives in a Place. Team Euphoria, ASIP.

## Run locally
```
cd backend
pip install -r requirements.txt
uvicorn main:app --reload
```
Open http://127.0.0.1:8000 (internet needed for React, Leaflet and map tiles).

## First run
The database starts empty. The first screen asks you to create the administrator account. Then use **User Management** to add researchers, coordinators and observers, or turn on observer self-registration in **Settings**.
Delete `backend/biotrack.db` and `backend/uploads/` to start over.

## Roles
Field Observer (add observations), Researcher and NGO Coordinator (create surveys), Administrator (verification, users, settings). Everyone can view all records. Sensitive-species coordinates are generalised for non-admins.

## Features
Dashboard, observation form with photo and audio, species records, verification with audit trail, surveys with effort per method, Leaflet map, analytics, CSV and PDF reports, user management, settings, session expiry (12 h), login rate limit.

## Added: Evidence Coverage tab (method comparison, species-by-method matrix, per-site coverage checks and next-step suggestions).
## Demo mode: sign in as admin, open Settings, Demo data, Load demo data (fictional records plus demo_observer, demo_researcher, demo_coordinator, password euphoria-demo1). Remove demo data before real use.
## Not yet built
Editing or deleting observations, zone boundaries, AI identification (must stay "coming soon"; never auto-verify), mobile app, PostgreSQL and cloud storage for hosting.
