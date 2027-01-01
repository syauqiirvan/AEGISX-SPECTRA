<p align="center">
  <img
    src="docs/assets/aegisx-demo.png"
    alt="AEGISX SPECTRA Logo"
    width="900"
  />
</p>

<h1 align="center">AEGISX–SPECTRA</h1>

<p align="center">
  Integrated Cybersecurity Management & Endpoint Protection Platform
</p>

<p align="center">
  <strong>AEGISX</strong> — Central Management Console
  <br/>
  <strong>SPECTRA</strong> — Endpoint Security Agent
</p>

---

## Project Demonstration

<p align="center">
  <a href="docs/assets/aegisx_demo.mp4">
    <img src="docs/assets/aegisx-demo.gif" width="900" alt="AEGISX-SPECTRA Demo"/>
  </a>
</p>

A short demonstration of the AEGISX–SPECTRA platform,
showcasing its interface and security capabilities.

---

## Overview

AEGISX–SPECTRA is an integrated cybersecurity platform
designed to provide centralized security management
and endpoint protection.

The platform consists of two primary components:

- **AEGISX:** Central management platform, consisting of
  the backend and web dashboard.
- **SPECTRA:** Endpoint security agent responsible for
  endpoint monitoring, detection, and response execution.

> Project status: Active Development.

# AEGISX–SPECTRA

**AEGISX** is the central management platform. Its `Dashboard` provides the web console and its `Backend` provides API, authentication, event handling, detection, policy, database, and threat-intelligence services. **SPECTRA** is the endpoint agent.

> **Status:** development / controlled-lab project. This repository contains an EDR-focused codebase and is not a production-ready security platform. Use only on systems you own or are explicitly authorized to monitor.

## Repository layout

```text
AEGISX-SPECTRA/
├── AEGISX/
│   ├── Backend/             # FastAPI API, auth, database, detection and threat intelligence
│   │   └── app/
│   └── Dashboard/           # React + Vite management console
├── SPECTRA/                 # Endpoint agent and detection rules
├── docs/
├── tests/
├── controller.py            # Starts/stops Backend, SPECTRA and Dashboard
├── install_autostart.ps1
├── cek_resource.ps1
├── cek_ti.ps1
├── PANDUAN.md
├── README.md
└── .gitignore
```

## Requirements

- Windows 10/11
- Python 3.12 recommended
- Node.js and npm
- Git

## 1. Clone

```powershell
git clone <YOUR_PRIVATE_REPOSITORY_URL>
cd AEGISX-SPECTRA
```

## 2. Configure the Backend

```powershell
cd AEGISX\Backend
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env` and set strong, unique values for required tokens and API keys. Do not commit `.env`.

Initialize the dashboard account:

```powershell
python set_password.py
```

Run the API from `AEGISX\Backend`:

```powershell
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

API docs: http://127.0.0.1:8000/docs

## 3. Configure SPECTRA

Open another PowerShell terminal from the repository root:

```powershell
cd SPECTRA
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Set `BACKEND_URL` and `ENROLLMENT_TOKEN` in `SPECTRA/.env`. The enrollment token must match `AGENT_ENROLLMENT_TOKEN` in `AEGISX/Backend/.env`.

Run the agent:

```powershell
python agent.py
```

## 4. Configure the Dashboard

Open another terminal from the repository root:

```powershell
cd AEGISX\Dashboard
Copy-Item .env.example .env.local
npm install
npm run dev
```

Open http://127.0.0.1:5173. Configure `VITE_API_BASE` to point to the backend URL.

## 5. Run components using the controller (optional)

Create the Backend and SPECTRA virtual environments and install their dependencies, then run `npm install` in `AEGISX\Dashboard`.

From the repository root:

```powershell
py -3.12 -m pip install python-dotenv requests
py -3.12 controller.py
```

The controller reads `AEGISX/Backend/.env` for Telegram credentials and writes runtime logs under `logs/`. Keep bot tokens private.

The optional Windows logon task can be installed from an elevated PowerShell:

```powershell
.\install_autostart.ps1
```

Only enable autostart after manually verifying all components.

## 6. Tests

From the repository root:

```powershell
py -3.12 -m pip install -r AEGISX\Backend\requirements.txt
py -3.12 -m pytest tests
```

## Environment and sensitive data

- Keep `.env`, `.env.local`, API keys, bot tokens, passwords, and credentials local.
- Commit `.env.example` files only with placeholders.
- SQLite databases, WAL/SHM files, logs, endpoint inventories, queued telemetry, and migrated allow/block lists are runtime data and must not be committed.
- If a credential was ever committed or shared, revoke/rotate it. Removing it later does not erase it from Git history.

## Security limitations

This is a controlled-lab MVP, not a production EDR. Keep the backend bound to localhost and do not expose it directly to the public internet. Review the implementation before enabling automated response. Some capabilities in development notes may be incomplete or not implemented.
