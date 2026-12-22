# Tohpical Telegram Bot — Render deployment

## What changed
- Uses environment variables; no bot token or Telethon credentials are hardcoded in `main.py`.
- Before creating/migrating the SQLite schema or accepting updates, the app reads the newest `scam_bot.db` document from `BACKUP_CHANNEL_ID`, validates it with SQLite `integrity_check`, and restores it to `DB_PATH`.
- If no backup exists and `BACKUP_REQUIRED=true`, startup stops instead of silently creating an empty database.
- After startup, a consistent SQLite snapshot is uploaded to the same channel every `BACKUP_INTERVAL_MINUTES` (default 30).
- Render persistent disk remains enabled as an additional local persistence layer.

## Important Telegram limitation / permissions
Telegram Bot API cannot read old channel history. Therefore `TG_API_ID`, `TG_API_HASH`, and `TG_SESSION` are required: the Telethon user account must already be logged in and must be a member of the backup channel with permission to view its history. The bot represented by `BOT_TOKEN` must be an administrator in that channel with permission to post documents. The user session and bot token are secrets.

## First-time setup (important)
1. Create or choose a private Telegram backup channel. Add the bot as admin with permission to post documents. Add the Telegram user account used for `TG_SESSION` to the channel so it can read history.
2. Obtain a Telethon StringSession using your `TG_API_ID` and `TG_API_HASH` (from `my.telegram.org`). Set `TG_SESSION` to that string.
3. **Before first deployment**, upload the existing SQLite database file to the backup channel as a document with the exact filename `scam_bot.db`. If your current database has another filename, rename the uploaded document to `scam_bot.db` or change `BACKUP_FILENAME` consistently.
4. Set `BACKUP_CHANNEL_ID` to the channel's numeric ID (recommended) or public `@username`.
5. Deploy. On every restart, the newest matching database document is restored before the bot starts.

## Render steps
1. Put `main.py`, `requirements.txt`, `render.yaml`, `.gitignore`, `runtime.txt`, and `README.md` at the repository root.
2. In Render, choose **New → Blueprint** and connect the repository.
3. Fill all `sync: false` environment variables in Render's Environment tab.
4. Ensure the persistent disk is attached at `/var/data`; `DB_PATH` is already configured to `/var/data/scam_bot.db`.
5. Deploy and inspect logs for `Restored latest database backup from Telegram channel` and then `Bot starting...`.

## All environment variables
| Variable | Required? | Purpose / example |
|---|---|---|
| `BOT_TOKEN` | Yes | New token from @BotFather. Revoke the token exposed in the uploaded source and use a newly generated one. |
| `CHANNEL_USERNAME` | Yes for current report-channel features | Existing report publication and membership-gate channel, without `@` (default `worksafer`). |
| `PRIME_ADMIN_IDS` | Recommended | Comma-separated Telegram numeric user IDs (current defaults preserved). |
| `POWERED_BY` | Optional | Footer branding (default `@vergenetworks`). |
| `MIDDLEMAN_URL` | Optional | Middleman button URL. |
| `MIDDLEMAN_TEXT` | Optional | Middleman button label. |
| `TG_API_ID` | Yes | Telegram API ID from `my.telegram.org`; used by Telethon to read backup channel history and existing lookup feature. |
| `TG_API_HASH` | Yes | Telegram API hash from `my.telegram.org`. |
| `TG_SESSION` | Yes | Authorized Telethon StringSession; keep secret. |
| `BACKUP_CHANNEL_ID` | Yes | Backup channel numeric ID (recommended) or public `@username`. |
| `BACKUP_INTERVAL_MINUTES` | Optional | Backup interval in minutes; default `30`. |
| `BACKUP_FILENAME` | Optional | Exact document filename to restore/search; default `scam_bot.db`. |
| `BACKUP_REQUIRED` | Optional | `true` means fail startup if no backup found; default `true`. |
| `DB_PATH` | Yes on Render | SQLite path; Blueprint sets `/var/data/scam_bot.db`. |

## Notes
- The original uploaded `tohpical.py` did not contain periodic database upload or startup database restore code. This package adds that feature.
- The report channel (`CHANNEL_USERNAME`) and database backup channel (`BACKUP_CHANNEL_ID`) are separate settings and may point to different channels.
- Do not deploy two copies of the bot simultaneously with the same token.
