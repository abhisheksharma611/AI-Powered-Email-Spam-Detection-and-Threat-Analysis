<div align="center">

# 🛡️ AI-Powered Email Spam Detection and Threat Analysis

[![Typing SVG](https://readme-typing-svg.demolab.com?font=Fira+Code&size=18&pause=1000&color=2563EB&center=true&vCenter=true&width=620&lines=Reads+your+Gmail.+Explains+every+verdict.;RoBERTa+%2B+Ensemble%2C+6+classes%2C+0%E2%80%93100+risk.;Local-first.+No+data+leaves+your+machine.)](https://github.com/abhisheksharma611/AI-Powered-Email-Spam-Detection-and-Threat-Analysis)

![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![Python 3.11](https://img.shields.io/badge/Python-3.11-blue.svg)
![Flask 2.3](https://img.shields.io/badge/Flask-2.3-black.svg)
![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)
![Local First](https://img.shields.io/badge/Data-local--only-orange.svg)

A local-first web app that reads your Gmail, classifies each message into one
of six categories with a fine-tuned RoBERTa + sklearn ensemble, and explains
every verdict with a risk breakdown, urgency score, sender reputation, and an
AI-written summary. Mailbox changes require your explicit review and consent.
Built as a 7th-semester major project by **Abhishek Kumar T**. No hosting; Gmail
and optional local Ollama are the only external services used.

</div>

## 📸 Screenshots

<div align="center">

<table>
<tr>
<td align="center"><img src="docs/screenshots/landing.png" width="380" alt="Landing page"><br>🏠 Landing</td>
<td align="center"><img src="docs/screenshots/dashboard.png" width="380" alt="Dashboard"><br>📊 Dashboard</td>
</tr>
<tr>
<td align="center"><img src="docs/screenshots/results.png" width="380" alt="Results table"><br>📋 Results</td>
<td align="center"><img src="docs/screenshots/email-view.png" width="380" alt="Email view with analysis"><br>✉️ Email view</td>
</tr>
</table>

</div>

Screenshots live as PNGs under `docs/screenshots/`. App icons:
`static/img/logo.png` (37,653 bytes, navbar + login) and
`static/img/favicon.ico` (15,406 bytes, tab icon).

## Features

- **📅 Selectable scan period**, choose 7 days, 30 days, this month, or a custom
  date range before scanning. Your choice is remembered per account, so the next
  scan starts where you left off. Gmail's `before:` operator is exclusive, so
  custom ranges are sent as `before:<end>+1 day` to include the end date.
- **🧠 6-class classification**, legitimate, spam, promotion, phishing, malware,
  newsletter. Only spam, phishing, and malware count as threats.
- **Risk scoring (0-100)** with a visible breakdown: base model score plus
  urgency, learned-keyword, and sender-reputation boosts.
- **⏰ Urgency detection**, time-pressure language ("act now", "within 24 hours")
  scored separately from malice.
- **👤 Sender reputation**, per-sender history with time decay; repeat offenders
  raise the score of their future mail.
- **🌱 Adaptive keywords**, the app learns dangerous terms from high-confidence
  phishing/malware mail and boosts later mail containing them (capped, no
  runaway feedback).
- **📥 Gmail scan**, latest 50 mails, batched fetching with retry and backoff.
- **⚡ Sync + background scans**, small scans render directly; large ones run in
  a cancellable background task with a progress bar.
- **✏️ Single-text analysis** without touching Gmail. The unsafe redundant bulk-text route was removed.
- **📈 Analytics + threat console**, category mix, urgency top-5, risk
  distribution, 7-day trend, high-risk timeline, plus fragment endpoints so the
  table and console refresh without a full page load.
- **🔍 Per-mail view**, sanitized body (XSS-stripped), 90–120 word AI explanation,
  full risk breakdown, and an optional 50–80 word AI summary.

## 🏷️ Category & Risk Legend (as shown in the UI)

| Category | Badge | Meaning |
|---|---|---|
| ✅ Not Spam (`legitimate`) | green | Safe mail |
| 📢 Promotion | orange | Marketing, never counted as spam |
| 📰 Newsletter | sky blue | Subscriptions, never counted as spam |
| 🚨 Spam | red | Bulk junk |
| 🎣 Phishing | bright red | Credential-theft attempt |
| 🦠 Malware | purple | Malicious payload suspected |

Risk pills: 🟢 Low (0–40), ⚠️ Medium (41–69), 🔴 High (70–100).
Icons come from Font Awesome (CDN) plus the emoji above; charts from Chart.js.

## 🏗️ Architecture

```text
Browser (Jinja pages + vanilla JS + Chart.js)
  │  Flask routes (app.py, auth guard -> rate limit -> service call)
  ├── utils/auth.py          Google OAuth 2.0 (Authlib, offline + consent, nonce)
  ├── utils/gmail_client.py  Gmail read + consented writes, bounded attachments
  ├── models/predictor.py    0.90 × RoBERTa ONNX + 0.10 × Ensemble fused
  ├── utils/helpers.py       urgency + sender reputation + learned keywords
  │                          + risk breakdown + 90-120 word explanation
  ├── utils/mail_actions.py  reviewed actions, undo, durable delayed delete
  ├── utils/ai_explanation.py  optional local Ollama summary (gemma2:2b, silent skip)
  └── models/email_model.py  SQLite via SQLAlchemy (nine owner-aware models)
```

One request path, one analysis pipeline: synchronous and background scans call
the same `run_analysis()` path, so attachment handling, prediction, guardrails,
and stored results use the same contracts.

## 🔄 How One Scan Works

```text
Login with Google -> Dashboard -> Scan inbox
  -> Gmail API fetches latest 50 (batches of 50, 429-aware retry)
  -> 0.90 × RoBERTa + 0.10 × Ensemble votes per message
  -> risk + urgency + sender reputation layered on top
  -> Results table -> open any mail for the full breakdown
```

## 🗺️ Pages & Routes

33 Flask route decorators are declared in `app.py` (measured 2026-11-27). The
main table, plus endpoints that are easy to miss:

| Route | What it does |
|---|---|
| `/` | 🏠 Landing page (redirects to dashboard when logged in) |
| `/login` | 🔑 Google sign-in page |
| `/auth/<provider>` | Starts the OAuth flow (currently only `google` is wired) |
| `/callback/<provider>` | OAuth callback — stores session; refresh token is stored in **plaintext** in `emails.db` (see Security Model) |
| `/logout` | 👋 POST — clears session, time-aware goodbye message |
| `/dashboard` | 📊 Greeting, clock, scan-period picker, last-scan banner, recent mail |
| `/analyze_emails` | 📥 POST + CSRF — synchronous Gmail scan (rate-limited 10/min) |
| `/api/start_analysis` | ⚡ Starts a background scan, returns a task id (5/min) |
| `/api/analysis_status/<task_id>` | 📶 Progress polling for the frontend bar (120/min) |
| `/api/cancel_analysis/<task_id>` | 🛑 Cancels a running scan |
| `/results` | 📋 Filterable, sortable, paginated table (50/page) |
| `/results-fragment` | ♻️ Table-only partial, for refreshing rows without the full page |
| `/last-scan` | 🕘 The most recent 50 mails, same table |
| `/email/<email_id>` | 🔍 One mail: sanitized body + analysis + AI summary |
| `/analytics` | 📈 Urgency, risk distribution, 7-day trend |
| `/analytics-fragment` | ♻️ Analytics partial, refreshed by AJAX |
| `/admin/threat-console` | 🚨 High-risk timeline, category/urgency streams |
| `/threat-console` | 🚨 Operational threat console view (feeds + filters) |
| `/threat-console-fragment` | ♻️ Console partial, refreshed in place |
| `/api/analyze_text` | ✏️ Single-text classification (POST JSON, 10/min) |
| `/api/last_scan` | JSON summary of the latest scan (30/min) |
| `/api/status` | Model status, categories, endpoint map |
| `/api/service_status` | Current Ollama/Gmail readiness for Dashboard Retry controls (GET, login) |
| `/api/regenerate_explanation/<email_id>` | Clears and retries one cached AI explanation (POST + CSRF) |
| `/api/summarize_email/<email_id>` | Owner-requested Results-only short summary; no explanation-cache write (POST + CSRF) |
| `/health` | 💚 Liveness plus database, classifier, parser, and readiness state |
| `/set-timezone` | 🌍 POST + CSRF — stores the browser timezone/locale in session |
| `/favicon.ico` | 🧿 Serve the tab icon |
| `/actions/review` | Creates an immutable owner-bound review snapshot (POST + CSRF) |
| `/actions/consent` | Issues consent tokens for a reviewed selection (POST + CSRF) |
| `/actions/execute` | Executes or schedules one consented action (POST + CSRF) |
| `/actions/undo` | Reverses one available reversible action (POST + CSRF) |
| `/actions/cancel` | Cancels a scheduled delete before worker execution (POST + CSRF) |
| `/actions/audit` | Lists only the signed-in owner's action history |
| `/email/<email_id>/domain/recheck` | Refreshes owner-scoped domain evidence (POST + CSRF, 5/min) |
| `/email/<email_id>/attachments/retry` | Reloads bounded attachment evidence (POST + CSRF, 5/min) |

## 🔌 API Reference

Authenticated `POST`, `PUT`, `PATCH`, and `DELETE` requests require the
session-bound token from `<meta name="csrf-token">` in the `X-CSRF-Token`
header (form field `csrf_token` and JSON `csrf_token` are also accepted).
Missing or cross-session tokens return `400 {"ok": false, "reason":
"csrf_invalid"}`. Action and signal-refresh responses are `Cache-Control: no-store`.

`GET /email/<email_id>` returns current bounded attachment evidence for the
standalone page or Results modal without returning file bytes. The two signal
refresh POSTs persist evidence but do not recompute the stored category or risk
score; their response and the refreshed panel say so explicitly.

`POST /actions/consent` requires `review_token` and an 8–100 character
`request_key`. Delete reviews also require `"confirm_text": "DELETE"`; invalid
confirmation returns `confirmation_required` before any pending audit row is
created. `POST /actions/execute` validates the same phrase again for delete.

**`POST /api/analyze_text`** (login + JSON + CSRF required)

```json
{ "text": "You have won a prize, claim within 24 hours" }
```

Returns `category`, `category_info`, `is_spam`, `risk_score`, `risk_level`,
`confidence`, `model_source`, `degraded`, `guard_applied`, per-class
`probabilities`, `spam_probability`, `analysis_time`.
Limits: 5000 chars, 10 req/min. Missing models -> **503**, never a fake label.
Empty text -> 400, wrong content type -> 415.

`POST /api/summarize_email/<email_id>` is the owner-requested, Results-only short
summary feature. It returns 50–80 words built from sender, category and attachment
facts, never reads or writes `Email.ai_explanation`, and keeps the explanation
modal and its Retry route separate. Do not change this behavior without a new
explicit request.

**`POST /api/start_analysis`** -> `{ "task_id": ... }`, then poll
`GET /api/analysis_status/<task_id>` (`progress`, `status`, `complete`,
`error`). Cancel with `POST /api/cancel_analysis/<task_id>`. Tasks are
per-user isolated and expire.

### Consented mailbox actions

1. `POST /actions/review` with `action` (`label`, `quarantine`,
   `block_sender`, or `delete`), `email_ids`, and optionally
   `block_scope=senders|domains`. The response contains an immutable
   `review_token`, item count, targets, and consequences.
2. `POST /actions/consent` with that `review_token` and an 8–100 character
   `request_key`. Replaying the same request returns the same consent tokens.
3. `POST /actions/execute` with one `token`. Delete also requires
   `confirm_text: "DELETE"`; it is scheduled for 24 hours later, not run inline.
4. Cancel a pending delete through `POST /actions/cancel` with its `audit_id`.
   Reversible actions expose an undo token for 24 hours and use
   `POST /actions/undo`. `GET /actions/audit` shows current owner-scoped state.

`block_sender` creates a Gmail filter that archives future mail out of the Inbox
(`removeLabelIds: ['INBOX']`); it does not mark it as Spam. Undo deletes that
filter.

Deletes are durable database work, not an in-process timer. Schedule this
command on the same host as the app and database (for example every five
minutes with Windows Task Scheduler or cron):

```bash
flask mail-actions run-due
```

The worker claims due rows, executes them through Gmail, retries failures after
five minutes, recovers claims stale for 15 minutes, and treats Gmail 404/410 as
already completed. It prints a JSON summary. Multiple scheduler processes are
safe because each row is conditionally claimed before the Gmail call.

### ⏱️ Rate limits (in-process, single worker)

Implemented as a dict + `threading.Lock` keyed on IP, not a decorator-based
limiter library. Over-limit calls get JSON `429` with `Retry-After`.

| Endpoint | Limit |
|---|---|
| `/analyze_emails`, `/api/analyze_text` | 10/min |
| `/api/start_analysis` | 5/min |
| `/email/<id>` | 20/min |
| `/email/<id>/domain/recheck`, `/email/<id>/attachments/retry` | 5/min each |
| `/api/last_scan` | 30/min |
| `/api/analysis_status` | 120/min |
| `/api/cancel_analysis` | none declared, the polling route carries the cap |

## 🧰 Prerequisites

- Python 3.11, `pip`, `git`, a Google account.
- Enough disk for the ONNX model, tokenizer cache, three ensemble artifacts, and Python dependencies.
- Windows PowerShell commands below; macOS/Linux equivalents differ only in
  venv activation (`source venv/bin/activate`) and `cp` vs `Copy-Item`.

## Setup — Step by Step

**1️⃣ Clone and enter the folder:**

```powershell
git clone https://github.com/abhisheksharma611/AI-Powered-Email-Spam-Detection-and-Threat-Analysis.git
cd "AI-Powered-Email-Spam-Detection-and-Threat-Analysis"
```

**2️⃣ Virtual environment + dependencies:**

```powershell
python -m venv venv; venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**3️⃣ Environment file** (everyone brings their own keys — see Gmail Keys):

```powershell
Copy-Item .env.example .env   # then edit .env and fill values
```

**4️⃣ Model weights** (code ships without them — download once):

```powershell
gh release download v1.0-models -D models/ --repo abhisheksharma611/AI-Powered-Email-Spam-Detection-and-Threat-Analysis
```

Verify that the release contains `roberta_model.onnx` and `tokenizer_cache/`
as well as the three ensemble artifacts. Older releases may contain only the
training `.pth`; serving does not load that file. If the ONNX export is missing,
export it from the approved `.pth` in an environment where PyTorch is allowed.

**To retrain instead** (needs `KAGGLE_USERNAME` / `KAGGLE_KEY`, a CUDA GPU, and
several hours): rebuild the datasets with `models/roberta_train.py`, then run
`models/roberta_train.py` followed by `models/ensemble_train.py`. The exact
recipe is in [Training](#-training-exact-recipe) below.

**5️⃣ Database:**

```powershell
flask db upgrade
```

Alembic is the schema authority; importing the app does not create or alter
tables. The complete migration chain is included, and a fresh scratch database
reached head on 2026-11-26.

**6️⃣ Run** — pick one:

```powershell
python app.py                 # dev server, http://localhost:5000
gunicorn app:app --workers 1  # production-style, single worker only
python run_local.py           # guided setup + run (installs deps, checks .env)
```

Then: login with Google → Dashboard → Scan inbox (10 mails to start) →
Results → open a mail → Analytics.

## 🔑 Gmail Keys (Everyone Brings Their Own)

1. Google Cloud -> new project -> enable the **Gmail API**.
2. OAuth consent screen (External, Test mode is enough for a demo).
3. OAuth Client ID (Web app) -> redirect URI
   `http://localhost:5000/callback/google`.
4. Paste the ID and secret into `.env`.

The app requests `gmail.modify` so it can scan mail and perform actions you
explicitly review and approve. Detection alone never labels, quarantines,
blocks, or deletes anything. Delete requires typed confirmation and a 24-hour
delay; it runs only when the documented worker is scheduled. Revoke access
anytime from Google Account -> Security. Never commit `.env`,
`credentials.json`, `emails.db`, or `flask_session/` — see `SECURITY.md`.

## ⚙️ Configuration (`.env`)

| Variable | Purpose |
|---|---|
| `FLASK_SECRET_KEY` | 🔐 Flask session/cookie key. Required in production; development has an explicit fallback. |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | 🔑 Your OAuth client from Google Cloud. Kept out of session data. |
| `SESSION_FILE_DIR` | Server-side session cache directory. Defaults to `flask_session/`; use a persistent private directory in production. |
| `SESSION_COOKIE_SECURE` | Set to `1`, `true`, or `yes` when serving over HTTPS. |
| `FLASK_ENV` / `DEBUG` | 🛠️ `development` locally. |
| `ADMIN_EMAILS` | 👮 Reserved for future admin gating. |
| `KAGGLE_USERNAME` / `KAGGLE_KEY` | 📦 Only if you re-download public training sources. |
| `SERVER_NAME` / `PREFERRED_URL_SCHEME` | 🌐 Local OAuth redirect building. |
| `OLLAMA_BASE_URL` / `OLLAMA_MODEL` | 🤖 Optional per-mail AI summaries, served by **local Ollama**. Defaults to `http://localhost:11434` with `gemma2:2b`. Not running → summaries skipped silently. |
| `OLLAMA_TIMEOUT` / `OLLAMA_NUM_CTX` / `OLLAMA_NUM_PREDICT` / `OLLAMA_KEEP_ALIVE` | ⚙️ Ollama tuning. Defaults 90 s / 4096 ctx / 190 tokens / 5 m. `OLLAMA_NUM_PREDICT` is the hard token ceiling on one explanation — it must leave room for the closing "what to do" sentence, so do not set it below ~150. |

**Which model writes the per-mail summary?** `gemma2:2b`, run by Ollama on your
own machine at `localhost:11434`. It is not Nemotron and it is not an NVIDIA
API — nothing is sent to a cloud provider. A commented-out NVIDIA NIM block also
sits in `utils/ai_explanation.py`; it is inactive and reads no credentials.

Database is SQLite (`emails.db`, created by Alembic). Sessions now use
Flask-Session with a server-side CacheLib filesystem store; the browser cookie
holds only an opaque session ID. Access/refresh tokens are not browser-readable,
and the Google client secret is injected only into the runtime Google client.
Refresh tokens are also stored in plaintext in `oauth_store` so scans and the
scheduled-delete worker can run without an active browser session. Neither the
session cache nor SQLite is encrypted at rest: protect the host, filesystem
permissions, and backups. Set `FLASK_SECRET_KEY` and `SESSION_COOKIE_SECURE=1`
for HTTPS deployments. Forwarded headers are ignored unless the immediate peer
is listed in `TRUSTED_PROXY_IPS`.

## 🤖 Models

Serving uses these local artifacts in `models/`:

| File | Role |
|---|---|
| `roberta_model.onnx` | Fine-tuned `roberta-base`, six labels, served through ONNX Runtime DirectML when available |
| `tokenizer_cache/` | Local RoBERTa tokenizer files; serving uses `local_files_only=True` |
| `ensemble_model.joblib` | Five-head soft-voting ensemble (NB, LogReg, RF, GB, MLP) |
| `vectorizer.joblib` | 20k TF-IDF (1–2gram) vocabulary |
| `encoder.joblib` | Label map |

`best_roberta_model.pth` is a training/export artifact only. PyTorch may be
blocked by Windows Application Control; the serving path does not import it.
If only one classifier branch loads, the API labels the result as degraded and
single-source; if neither loads, analysis fails explicitly rather than returning
fake probabilities.

Training and evaluation use `MAX_LEN=320`; ONNX inference defaults to 384 for
serving headroom. This truncation difference remains a documented limitation.

### 🏋️ Training (exact recipe)

- **Split:** pinned group-aware manifest (`models/split_manifest.csv`) with 7,203 train / 1,028 validation / 2,055 test rows and zero near-duplicate groups crossing splits. Training code uses seed 42; stratified 80/10/10 is a fallback only when the manifest is unavailable. `test_set.csv` is frozen and evaluation-only.
- **RoBERTa** (`models/roberta_train.py`): `roberta-base`, batch 8 ×
  grad-accum 2 (effective 16), `MAX_LEN=320`, AdamW LR 2e-5, 12 epochs, early stop
  (patience 3) on **macro-F1** to protect the small malware class,
  class-weighted loss, FP16 on CUDA.
- **Ensemble** (`models/ensemble_train.py`): TF-IDF 20k (1–2gram,
  sublinear, min_df 2, max_df 0.95) on cleaned text plus 10 engineered
  engineered signals from raw text (see `models/utils/preprocessing.py` — length,
  caps ratio, special-char ratio, URL flag, phone flag, urgency-word score, and
  4 marker features) → one fit each of MultinomialNB,
  balanced LogisticRegression, balanced RandomForest, GradientBoosting,
  MLP (128×64), combined as soft-voting.
- **Eval:** `python models/evaluate.py --model both` prints accuracy,
  macro/weighted precision/recall/F1, confusion matrices, per-class results and
  latency. `python models/evaluate.py --orchestrator` scores the deployed
  90% RoBERTa + 10% ensemble predictor. The production batch-path measurements
  below also assert that every prediction used both branches.

### Measured results — 27 Nov 2026 batch run

A later stabilization gate reported **98.00% fused accuracy** on the same 2,055-row
holdout. The table below preserves the earlier 27 Nov batch measurement and its
matching confusion matrix. That run used `prepare_for_model()` with its 200-word
cap, the deployed ONNX RoBERTa model through DirectML, `Predictor.predict_batch()`,
and the serve-time body guard. All **2,055 / 2,055** combined predictions reported
`model_source = roberta+ensemble`; none silently fell back to one branch.

| Path | Accuracy | Macro F1 | Weighted F1 | Avg inference |
| --- | --- | --- | --- | --- |
| **Default 90% RoBERTa + 10% ensemble** | **97.96%** | **97.84%** | **97.96%** | **14.52 ms/email** |
| RoBERTa ONNX only | 98.00% | 97.90% | 98.01% | 14.56 ms/email |
| 5-model scikit-learn ensemble only | 97.47% | 97.29% | 97.47% | 0.37 ms/email |

The blend did **not** outperform RoBERTa-only on this holdout. The branches
disagreed on 58 emails; the full predictor changed one verdict relative to
RoBERTa-only, and the body guard fired once. The separate PyTorch checkpoint
evaluation also measured 98.00% accuracy, so the exported serving model
reproduced the checkpoint's classifications.

Combined-predictor per-class F1:

| Class | F1 | Support |
| --- | --- | --- |
| Spam | 98.20% | 478 |
| Not Spam | 98.48% | 426 |
| Promotion | 98.02% | 355 |
| Malware | 99.05% | 211 |
| Newsletter | 97.75% | 378 |
| Phishing | 95.55% | 207 |

Combined-predictor confusion matrix (rows = actual, columns = predicted):

| Actual \ Predicted | Spam | Not Spam | Promotion | Malware | Newsletter | Phishing |
| --- | --- | --- | --- | --- | --- | --- |
| Spam | 464 | 0 | 1 | 0 | 0 | 13 |
| Not Spam | 0 | 422 | 0 | 0 | 3 | 1 |
| Promotion | 0 | 4 | 346 | 0 | 5 | 0 |
| Malware | 1 | 0 | 0 | 208 | 0 | 2 |
| Newsletter | 0 | 5 | 4 | 0 | 369 | 0 |
| Phishing | 2 | 0 | 0 | 1 | 0 | 204 |

Latency excludes one-time model loading (2.94 s) and input preparation
(0.03 ms/email). Combined batch throughput was 68.8 emails/s on this machine;
the PyTorch CPU checkpoint evaluator averaged 205.07 ms/email. These are
holdout measurements, not a claim about live-inbox precision.

## 🗃️ Dataset

**The dataset is not committed to this repository.** The CSVs are excluded via
`.gitignore` — clone the repo and the app runs fine, because model weights come
from the Release and the data is training-only. (`split_manifest.csv` is
untracked but is NOT covered by `.gitignore`.)

To retrain, rebuild it from the public sources listed in
`models/roberta_train.py` (needs your own `KAGGLE_USERNAME` / `KAGGLE_KEY`).

`models/final_training_dataset.csv` — **10,286 rows** (measured 2026-11-09), merged
from public spam/phishing collections plus author-written synthetic mails, into
`text, label, category, sender_email` (1,030 phishing + 1,070 malware = 2,100
threat rows). Class counts: spam 2,391 · not spam 2,132 · newsletter 1,890 ·
promotion 1,773 · malware 1,070 · phishing 1,030.

`models/test_set.csv` — **2,055 rows**, the same six classes: spam 478 ·
not spam 426 · newsletter 378 · promotion 355 · malware 211 · phishing 207.
Frozen: evaluation only, never trained on.

`models/split_manifest.csv` (10,287 lines incl. header) pins all 10,286 rows to
train (7,203) / validation (1,028) / test (2,055) groups, 0 straddling groups,
and lives next to the dataset on disk — untracked, though not `.gitignore`d.

## 🧮 Scoring Engine (exactly as coded)

**Base risk** by category: legitimate 5, newsletter 10, promotion 30,
spam 50, phishing 80, malware 85 — scaled by model confidence, halved
below 25% confidence, clamped 0-100. Level: High ≥ 70, Medium ≥ 41,
else Low.

**Urgency** (independent of malice): immediate-pressure words
(immediately, urgent, asap, right now, act now) +40; 24–48h deadlines
+30; hour mentions +25; day deadlines +20; week-level +10; important
sender (manager, HR, security, finance, C-suite patterns) +20. Product /
newsletter context (e.g. "new release available") halves deadline boosts
so launch announcements don't read as attacks.

**Sender reputation:** per-sender counters (phishing ×4, malware ×4,
spam ×2, high-urgency ×1) decayed monthly toward half weight, normalized
against mail volume. Medium history adds +10, High adds +20 to new mail; a sender reads Low until it
has 10+ seen mails with at least 2 flagged hits.

**Learned keywords:** terms extracted from phishing/malware mail at
≥95% confidence (stopwords and short tokens filtered, weight grows with
frequency, capped at 20 total boost). Only high-confidence verdicts teach,
so one misclassification can't poison the memory.

Every verdict stores its `risk_breakdown` (each component's points,
matched keywords, detection flags) and a 90–120 word plain-language
`explanation_summary`. Results-only bulk AI Summarize uses a separate
50–80 word contract and never overwrites the explanation cache.

## 📬 Gmail Integration Notes

- Lists message IDs first, then fetches bodies in batches of 50 with a
  short pause between batches; Gmail `429`s requeue with exponential
  backoff (up to 3 rounds) instead of failing the scan.
- HTML bodies convert to text for the model; the full email view keeps
  sanitized HTML via bleach (scripts, iframes, forms, event handlers, and
  `javascript:` URLs stripped).
- Dates parse from RFC 2822 headers to UTC; analytics buckets by day.
- Expired/invalid grants surface a clean "login again" prompt, never a
  traceback. Refresh tokens are topped up from the plaintext `oauth_store` row
  when Google omits them on re-login.

## 🔒 Security Model

- Server-side sessions use a private filesystem cache; OAuth tokens are absent
  from the browser cookie, and the OAuth client secret is never stored in session
  data. Refresh tokens remain plaintext in the local `oauth_store` table.
- Authenticated state-changing requests require a session-bound CSRF token.
  Mailbox reviews, consent, execution, undo, cancellation, and audit queries are
  bound to the signed-in owner. Action responses are not cacheable.
- Mailbox writes require an immutable review and explicit per-item consent.
  Reversible actions retain bounded undo evidence; permanent delete is delayed
  24 hours and remains cancelable until worker execution.
- Security headers on every response: `nosniff`, `DENY` framing, a
  Content-Security-Policy that still allows `unsafe-inline`/`unsafe-eval`
  (so it does **not** block injected inline scripts), `Referrer-Policy`.
- Per-user data isolation on every query (`user_email` scope); task ids
  checked against the session owner.
- `bleach` sanitization plus a script-free, sandboxed iframe isolates every
  rendered email body from application CSS and scripts. Sender CSS cannot restyle
  the host UI, and remote images require explicit consent before loading.
- Detection never triggers a mailbox write by itself. A classifier mistake is
  advisory until the owner reviews and approves an action.
- See `SECURITY.md` for disclosure rules.

## 🛢️ Database Schema

The app has nine SQLAlchemy models: `Email`, `SenderReputation`,
`LearnedKeyword`, `OAuthStore`, `ScanSession`, `DomainReputation`,
`AttachmentScan`, `MailActionAudit`, and `ActionUndo`. Reputation, keyword,
domain, attachment, action, and undo records are scoped to an owner where
applicable. There are 14 Alembic revisions in the stabilization working tree,
including a complete email/OAuth root, idempotent historical revisions, the
updated-at trigger revision, per-user ownership reconciliation, and action
idempotency/cancellation/retry fields.

## 🧪 Testing & CI

`.github/workflows/ci.yml` installs `requirements-test.txt`, compiles the app,
models, utilities, and migrations, performs a fresh `flask db upgrade`, and runs
`python -m pytest "Phase 3 Report/tests" -q`. Migration or test failures are no
longer suppressed. The dependency manifest selects `onnxruntime-directml` on
Windows and the portable CPU `onnxruntime` package on Linux, so the Ubuntu runner
does not attempt to install the Windows-only DirectML wheel.

For local tests:

```powershell
pip install -r requirements-test.txt
python -m pytest "Phase 3 Report/tests" -q
```

`Phase 3 Report/tests/conftest.py` selects a temporary SQLite database and runs
Alembic before any app import, so tests do not bind to live `emails.db`. Do not
reassign `DATABASE_URL` in individual test modules after app import. Destructive
fixtures must use their own isolated Flask engine. The latest full suite passed
**708 tests, 3 skipped, 23 existing dependency/legacy warnings in 27.14s** on
2026-11-30; earlier counts in dated docs are historical. Python compilation and
the staged diff checks also passed. A fresh scratch migration reached
`add_action_durability` with nine application tables. The final palette pass used
scratch-browser evidence under `models/_backup/browser_evidence_ui_badge_2026-11-29/`;
the approved values are defined in `static/css/style.css`.

Authenticated Microsoft Edge verification covered Dashboard, Analytics, Results,
email detail, and Threat Console at **1440×1000** and **390×844**, each in light
and dark mode. The UI parity pass saved **38 screenshots** plus a contact sheet
under `models/_backup/browser_evidence_ui_parity_2026-11-29/`, including all six
categories in the desktop table, mobile cards, Results modal, and standalone
detail. Bulk selection, active filters, disabled colors, Analytics sticky pills,
and Threat Console keyboard scrolling were verified without live mailbox writes.
The literal category palette intentionally keeps exact cross-page colors; small
footer and heading text on white can fall below WCAG AA, an accepted trade-off.

## 📁 Folder Structure

<details>
<summary>📁 Folder Structure (as in VS Code) — click to expand</summary>

```text
AI-Powered-Email-Spam-Detection-and-Threat-Analysis/
├── .github/
│   ├── ISSUE_TEMPLATE/
│   │   ├── bug_report.md
│   │   └── feature_request.md
│   └── workflows/
│       └── ci.yml                    # compile + fresh migration + pytest, no deploy
├── coder/                            # scratch verification helpers, no app imports
│   ├── README.md                     # what each helper does and its safe scope
│   ├── ui_badge_server.py            # scratch Flask server + fake Gmail
│   ├── ui_badge_check.py             # Playwright computed-style verifier
│   ├── ui_badge_*.py                 # one-off diagnostics
│   └── navbar_active_options.html    # five-option active-pill sheet
├── docs/
│   └── screenshots/
│       ├── landing.png               # landing page (PNG)
│       ├── dashboard.png             # dashboard (PNG)
│       ├── results.png               # results table (PNG)
│       └── email-view.png            # email view (PNG)
├── migrations/
│   └── versions/                     # 14 Alembic revisions, single head
│       ├── add_sender_reputation.py
│       ├── add_learned_keywords.py
│       ├── add_risk_breakdown.py
│       ├── add_ai_explanation_cache.py
│       ├── make_sender_counts_notnull.py
│       ├── fix_updated_at_trigger.py
│       ├── add_scan_scope.py         # per-user scan period / date range
│       └── add_scan_sessions.py      # ScanSession table + scan_id on Email
├── models/
│   ├── email_model.py                # Email, SenderReputation, LearnedKeyword, OAuthStore, ScanSession
│   ├── predictor.py                  # 0.90 RoBERTa + 0.10 ensemble orchestrator
│   ├── roberta_model.py              # loader + batched inference
│   ├── roberta_train.py / ensemble_train.py / evaluate.py
│   ├── utils/preprocessing.py        # shared train/serve text features
│   ├── final_training_dataset.csv    # local only: 10,286 rows, sender_email included
│   └── test_set.csv                  # local only: 2,055 rows, frozen holdout
├── static/
│   ├── css/style.css                 # custom theme
│   ├── img/logo.png                  # navbar + login artwork (37,653 B)
│   ├── img/favicon.ico               # browser tab icon (15,406 B)
│   └── js/main.js                    # polling, charts, timezone sync
├── templates/                        # 14 Jinja files (CDN: Bootstrap 5,
│                                      # Font Awesome icons, Chart.js)
│   ├── base.html / index.html / login.html / dashboard.html
│   ├── results.html / email_view.html / analytics.html
│   ├── threat_console.html
│   ├── _email_row_macro.html / _email_rows_fragment.html   # row + partial macros
│   └── 404.html / 500.html / 403.html
├── utils/
│   ├── auth.py / gmail_client.py / helpers.py / ai_explanation.py
├── app.py / config.py                # Flask app, routes, analysis pipeline
├── requirements.txt / Procfile / runtime.txt / alembic.ini
├── run_local.py                      # guided local setup + run
├── LICENSE / README.md / SECURITY.md / CONTRIBUTING.md / CODE_OF_CONDUCT.md
└── .env.example / .gitignore
```

Media formats in repo: **PNG** (screenshots, logo), **ICO** (favicon), plus
tracked demo assets `docs/demo.mp4` (8.3 MB) and `docs/demo-poster.jpg` — the
old "no JPGs ship" claim was false. Category/risk icons are Font Awesome
classes + emoji (see legend above), not image files.

</details>

## 🩺 Troubleshooting

| Symptom | Fix |
|---|---|
| `/api/analyze_text` returns 503 | 🧠 Neither classifier branch is available — check the ONNX/ensemble artifacts and `/health`. |
| Google `redirect_uri_mismatch` | 🔑 Redirect URI in Cloud Console must match exactly, including scheme/host/port. |
| Migration refuses legacy ownerless rows | 🛢️ More than one account owns existing mail, so reputation/keyword ownership cannot be guessed. Assign ownership explicitly before upgrading. |
| Port 5000 busy | 🔌 `python app.py` takes `PORT` env, or stop the other server. |
| Scan returns nothing | 📭 Empty inbox or revoked token — re-login; check terminal for Gmail 429 backoff lines. |
| Training/export fails at `import torch` | 🐍 PyTorch is needed only for training/export and may be blocked by Windows Application Control (`WinError 4551`). Serving uses ONNX Runtime and does not import torch. |
| `ModuleNotFoundError` | 🐍 venv not activated or `pip install -r requirements.txt` skipped. |

## ⚠️ Honest Limitations

- **Inbox false-positive bug.** The targeted classifier fix passes local
  synthetic spoof, holdout, guard, and sender-usage gates. The original
  **45-email live Gmail refetch remains unauthorised and unverified**, so the
  live-inbox outcome is still pending.
- **The 0.90 RoBERTa / 0.10 ensemble fusion is measured-inert.** On the
  2,055-row holdout the blend changed **0 of 2,055** predictions (branches
  disagreed on 61 of them; stored in `Phase 3 Report/measured_results.py`).
  It changes the confidence number, never the winner. Kept per explicit user
  decision — not because it helps.
- **Current measured holdout:** fused accuracy **98.00%**, phishing recall
  **98.55%**, threat catch **99.28%**, guard over-blocks **0**, degraded rows
  **0**. Sender ablation changes **427** predictions and drops accuracy to
  **77.81%**, confirming sender usage. Three Phase 0 comparisons remain red
  because Phase 0 used a different 1,895-row holdout: accuracy **-0.73 pt**,
  phishing recall **-0.37 pt**, threat catch **-0.19 pt**.
- Measured 27 Nov 2026: the deployed ONNX/DirectML batch path averaged
  14.52 ms per email (68.8 emails/s); the PyTorch CPU checkpoint evaluator
  averaged 205.07 ms. Single-request latency and other hardware will differ.
- Urgency heuristics can still over-fire on some `noreply@` senders.
- The in-process rate limiter and task store mean single-worker runs only.
  Forwarded headers are ignored unless the immediate peer is listed in
  `TRUSTED_PROXY_IPS`; configure that allowlist behind a trusted proxy.
  Do not rely on scheduled deletion until `flask mail-actions run-due` is
  configured and verified on the deployment host.
- `models/roberta_model.py` defaults to `max_len=384` while training and
  evaluation used `320`; inference is consistent within itself either way, but
  the two paths are not bitwise-identical in truncation.
- CPU inference latency was not measured; the GPU-host figures stored in
  `Phase 3 Report/measured_results.py` are ≈ 9 ms (RoBERTa) / ≈ 17 ms (fused)
  per mail.
- `torch` cannot be imported on the maintainer's machine as of 2026-11-14
  (Windows Application Control policy, `WinError 4551`). This blocks training
  and ONNX export, not the ONNX-based serving path.

<div align="center">

## 🤝 Contributing, 🔒 Security, 📜 License

Branch/PR rules → [`CONTRIBUTING.md`](CONTRIBUTING.md) ·
Secret handling → [`SECURITY.md`](SECURITY.md) ·
MIT — see [`LICENSE`](LICENSE)

Copyright (c) 2026 **Abhishek Kumar T**

[⬆ Back to top](#-ai-powered-email-spam-detection-and-threat-analysis)

</div>
