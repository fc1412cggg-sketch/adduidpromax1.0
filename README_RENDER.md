# Render deployment

This package is prepared for the Render Python Web Service runtime.

## Render settings

- Language: Python 3
- Root Directory: leave blank when these files are at repository root
- Build Command: `pip install -r requirements.txt`
- Start Command: `gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 120`
- Health Check Path: `/health`

The repository includes `.python-version` set to Python 3.12 so Render does not use its newer default Python runtime.

## Environment variables

Recommended:

- `SECRET_KEY`: generate a random secret in Render.
- `FIREBASE_DATABASE_URL`: optional; only set it if you want to override the default Firebase URL.
- `DATA_DIR`: optional. Use `/var/data` only if a Render persistent disk is mounted there.
- `ENABLE_PROXY`: keep `0` on Render.

## Storage note

`bot_data.db` and `kc_uid.txt` are local files. Render's normal filesystem is ephemeral, so edits can be lost on a restart/redeploy. For persistent UID/log data, use a paid persistent disk mounted at `/var/data` and set `DATA_DIR=/var/data`, or migrate storage to a hosted database.

## Proxy note

The web dashboard is Render-ready. The separate mitmproxy/interceptor mode is intentionally disabled on Render because it requires a second network listener and local dependencies that are not part of the web dashboard deployment. The original proxy scripts are kept in the repository for reference/local use, but they are not imported by the Render web process.
