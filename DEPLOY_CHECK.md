# Deployment check summary

Prepared for Render Web Service deployment.

Fixed items:

- Removed the large desktop/proxy dependency set from Render `requirements.txt`, including the failing `ruamel.yaml.clib` pin.
- Added Gunicorn for production startup.
- Pinned the Render Python runtime to the Python 3.12 line with `.python-version`.
- Moved Jinja templates into `templates/` so Flask can find them.
- Initialized SQLite and the UID file when `app.py` is imported by Gunicorn.
- Made the Flask development server read `PORT` when run directly.
- Added `render.yaml` and `/health` deployment configuration.
- Added configurable `DATA_DIR`, `SECRET_KEY`, and `FIREBASE_DATABASE_URL` support.
- Hardened SQLite timeout behavior and several JSON/input edge cases.
- Disabled the separate proxy listener by default on Render and made its API return a clear disabled status instead of crashing.
- Kept original proxy/interceptor source files, but they are not part of the Render web process.

Validation performed:

- Python syntax compilation: passed for all Python files.
- Jinja parsing: passed for all four templates.
- Render runtime dependency list contains only Flask, Requests, and Gunicorn.
- `ruamel.yaml.clib` is not installed by the Render build.

Recommended Render settings:

- Build Command: `pip install -r requirements.txt`
- Start Command: `gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 120`
- Health Check Path: `/health`
- Root Directory: blank, if these files are at the GitHub repository root.

For persistent changes to SQLite/UID files, attach a Render persistent disk at `/var/data` and set `DATA_DIR=/var/data`. Without a disk, Render filesystem changes are ephemeral.
