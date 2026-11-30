<div align="center">

# 🛡️ AI-Powered Email Spam Detection and Threat Analysis

[![Typing SVG](https://readme-typing-svg.demolab.com?font=Fira+Code&size=18&pause=1000&color=2563EB&center=true&vCenter=true&width=620&lines=Reads+your+Gmail.+Explains+every+verdict.;RoBERTa+%2B+Ensemble%2C+6+classes%2C+0%E2%80%93100+risk.;Local-first.+No+data+leaves+your+machine.)](https://github.com/abhisheksharma611/AI-Powered-Email-Spam-Detection-and-Threat-Analysis)

![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![Python 3.11](https://img.shields.io/badge/Python-3.11-blue.svg)
![Flask 2.3](https://img.shields.io/badge/Flask-2.3-black.svg)
![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)
![Local First](https://img.shields.io/badge/Data-local--only-orange.svg)

A local-first web app that reads your Gmail and sorts each message into six categories with a fine-tuned RoBERTa model and a scikit-learn ensemble. Every result includes a risk breakdown, urgency score, sender reputation, and an AI summary when local Ollama is running. You review and approve mailbox changes before they happen.

Built as a 7th-semester major project by **Abhishek Kumar T**. There is no hosted backend. The app talks to Gmail and optional local Ollama; Bootstrap, Font Awesome, and Chart.js load from CDNs.

</div>

## 📸 Screenshots

<div align="center">

<table>
<tr>
<td align="center"><img src="docs/screenshots/landing%20page.png" width="380" alt="Landing page"><br>🏠 Landing</td>
<td align="center"><img src="docs/screenshots/dashboard%20page.png" width="380" alt="Dashboard"><br>📊 Dashboard</td>
</tr>
<tr>
<td align="center"><img src="docs/screenshots/results%20page.png" width="380" alt="Results table"><br>📋 Results</td>
<td align="center"><img src="docs/screenshots/email-view%20page.png" width="380" alt="Email view with analysis"><br>✉️ Email view</td>
</tr>
</table>

</div>

The screenshots are PNG files in `docs/screenshots/`. The navbar and login page use `static/img/logo.png` (37,653 bytes), and the browser tab uses `static/img/favicon.ico` (15,406 bytes).

## ✨ Features

- 📅 Pick a scan period: 7 days, 30 days, this month, or a custom date range. The app remembers your choice for each account. Gmail's `before:` operator excludes the end date, so custom ranges use `before:<end>+1 day` to include it.
- 🧠 Classify mail into six categories: legitimate, spam, promotion, phishing, malware, and newsletter. Spam, phishing, and malware count as threats.
- 🧮 Show a risk score from 0 to 100, with the model score, urgency, learned keywords, and sender reputation broken out separately.
- ⏰ Score urgency from time-pressure wording such as "act now" and "within 24 hours". Urgency is tracked apart from malice.
- 👤 Keep a per-sender reputation history with time decay. Repeated offenders raise the score of later mail from the same sender.
- 🌱 Learn keywords from high-confidence phishing and malware mail. Later messages that contain those words get a capped boost, which prevents runaway feedback.
- 📥 Fetch the latest 50 Gmail messages in batches, with retry and backoff for rate limits.
- ⚡ Run small scans directly and large scans in a cancellable background task with a progress bar.
- ✏️ Analyze a single piece of text without touching Gmail. The old raw-text bulk route has been removed.
- 📈 Show category mix, urgency top-5, risk distribution, a 7-day trend, and a high-risk timeline. Fragment endpoints refresh the table and console without reloading the whole page.
- 🔍 Open a sanitized email body with a 90–120 word AI explanation, the full risk breakdown, and an optional 50–80 word AI summary.

## 🏷️ Category and risk legend

| Category | Badge | Meaning |
|---|---|---|
| ✅ Not Spam (`legitimate`) | green | Safe mail |
| 📢 Promotion | orange | Marketing, never counted as spam |
| 📰 Newsletter | sky blue | Subscriptions, never counted as spam |
| 🚨 Spam | red | Bulk junk |
| 🎣 Phishing | bright red | Credential-theft attempt |
| 🦠 Malware | purple | Malicious payload suspected |

Risk pills: 🟢 Low (0–40), ⚠️ Medium (41–69), 🔴 High (70–100).
Icons come from Font Awesome through a CDN, with the emoji shown above. Charts use Chart.js.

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

Synchronous and background scans both call `run_analysis()`. They share the same attachment handling, prediction, guard, and storage code.

## 🔄 How a scan works

```text
Login with Google -> Dashboard -> Scan inbox
  -> Gmail API fetches latest 50 (batches of 50, 429-aware retry)
  -> 0.90 × RoBERTa + 0.10 × Ensemble votes per message
  -> risk + urgency + sender reputation layered on top
  -> Results table -> open any mail for the full breakdown
```

## 🗺️ Pages and routes

`app.py` had 33 Flask route decorators when this count was measured on 2026-11-27. These are the main pages and the endpoints that are easy to miss.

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

## 🔌 API reference

Authenticated `POST`, `PUT`, `PATCH`, and `DELETE` requests need the session token from `<meta name="csrf-token">`. Send it in the `X-CSRF-Token` header. The app also accepts `csrf_token` in form data or a JSON `csrf_token` field. A missing token or a token from another session returns `400 {"ok": false, "reason":
"csrf_invalid"}`. Action and signal-refresh responses use `Cache-Control: no-store`.

`GET /email/<email_id>` returns the current bounded attachment evidence for the standalone page or Results modal. It does not return file bytes. The two signal-refresh POSTs save the new evidence, but they leave the stored category and risk score unchanged. Both the response and the refreshed panel say so.

`POST /actions/consent` needs a `review_token` and a `request_key` between 8 and 100 characters. Delete reviews also need `"confirm_text": "DELETE"`. If the phrase is wrong, the API returns `confirmation_required` before it creates a pending audit row. `POST /actions/execute` checks the phrase again for delete.

### ✏️ Analyze one text

`POST /api/analyze_text` requires login, JSON, and CSRF.

```json
{ "text": "You have won a prize, claim within 24 hours" }
```

The response includes `category`, `category_info`, `is_spam`, `risk_score`, `risk_level`, `confidence`, `model_source`, `degraded`, `guard_applied`, per-class `probabilities`, `spam_probability`, and `analysis_time`.

The limit is 5,000 characters and 10 requests per minute. If the models are missing, the API returns 503 instead of inventing a label. Empty text returns 400, and the wrong content type returns 415.

### 📝 Summarize one email

`POST /api/summarize_email/<email_id>` is the owner-requested summary feature on the Results page. It builds a 50–80 word summary from the sender, category, and attachment facts. It never reads or writes `Email.ai_explanation`, and it stays separate from the explanation modal and its Retry route. Keep this behavior unless the owner asks for a change.

### ⚡ Start and track a scan

`POST /api/start_analysis` returns `{ "task_id": ... }`. Poll `GET /api/analysis_status/<task_id>` for `progress`, `status`, `complete`, and `error`. Use `POST /api/cancel_analysis/<task_id>` to cancel the scan. Tasks belong to one user and expire.

### 🤝 Consented mailbox actions

1. Send `POST /actions/review` with an `action` (`label`, `quarantine`, `block_sender`, or `delete`), a list of `email_ids`, and, when needed, `block_scope=senders|domains`. The response contains an immutable `review_token`, item count, targets, and consequences.
2. Send `POST /actions/consent` with that `review_token` and an 8–100 character `request_key`. Replaying the same request returns the same consent tokens.
3. Send `POST /actions/execute` with one `token`. Delete also needs `confirm_text: "DELETE"` and is scheduled for 24 hours later instead of running immediately.
4. Cancel a pending delete with `POST /actions/cancel` and its `audit_id`. Reversible actions have an undo token that lasts 24 hours; use `POST /actions/undo` to reverse them. `GET /actions/audit` shows the signed-in owner's current action state.

`block_sender` creates a Gmail filter that archives future mail out of the Inbox by using `removeLabelIds: ['INBOX']`. It does not mark the mail as Spam. Undo removes the filter.

Deletes are stored in the database, not held in an in-process timer. Run this command on the same host as the app and database, for example every five minutes with Windows Task Scheduler or cron.

```bash
flask mail-actions run-due
```

The worker claims due rows, calls Gmail, retries failures after five minutes, and recovers claims that have been stale for 15 minutes. It treats Gmail 404 and 410 responses as already completed and prints a JSON summary. More than one scheduler process is safe because each row is claimed conditionally before the Gmail call.

### ⏱️ Rate limits

The app uses an in-process dictionary and `threading.Lock`, keyed by IP. It is not a decorator-based limiter. Calls over the limit return JSON `429` with `Retry-After`. The current setup supports one worker.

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

- Python 3.11, `pip`, `git`, and a Google account.
- Enough disk space for the ONNX model, tokenizer cache, three ensemble files, and Python dependencies.
- The examples below use Windows PowerShell. On macOS or Linux, activate the environment with `source venv/bin/activate` and use `cp` instead of `Copy-Item`.

## 🛠️ Setup

### 1️⃣ Clone the repository

```powershell
git clone https://github.com/abhisheksharma611/AI-Powered-Email-Spam-Detection-and-Threat-Analysis.git
cd "AI-Powered-Email-Spam-Detection-and-Threat-Analysis"
```

### 2️⃣ Create the environment and install dependencies

```powershell
python -m venv venv; venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 3️⃣ Add your environment file

Each developer supplies their own keys. Copy the example and fill in the values.

```powershell
Copy-Item .env.example .env   # then edit .env and fill values
```

### 4️⃣ Download the model files

The code repository does not contain the model files. Download them once from the release.

```powershell
gh release download v1.0-models -D models/ --repo abhisheksharma611/AI-Powered-Email-Spam-Detection-and-Threat-Analysis
```

Check that the release includes `roberta_model.onnx`, `tokenizer_cache/`, and the three ensemble files. Older releases may contain only the training `.pth`. Serving does not load that file. If the ONNX export is missing, export it from the approved `.pth` in an environment where PyTorch is allowed.

To retrain instead, you need `KAGGLE_USERNAME`, `KAGGLE_KEY`, a CUDA GPU, and several hours. Rebuild the datasets with `models/roberta_train.py`, then run `models/roberta_train.py` and `models/ensemble_train.py`. The full recipe is in [Training](#-training-exact-recipe).

### 5️⃣ Create the database

```powershell
flask db upgrade
```

Alembic owns the schema. Importing the app does not create or change tables. The repository includes the full migration chain, and a fresh scratch database reached head on 2026-11-26.

### 6️⃣ Run the app

Choose one option.

```powershell
python app.py                 # dev server, http://localhost:5000
gunicorn app:app --workers 1  # production-style, single worker only
python run_local.py           # guided setup + run (installs deps, checks .env)
```

Sign in with Google, open Dashboard, and scan 10 messages to start. Then open Results, inspect a message, and check Analytics.

## 🔑 Gmail keys

1. Create a project in Google Cloud and enable the Gmail API.
2. Configure the OAuth consent screen. External mode in Test mode is enough for a demo.
3. Create an OAuth Client ID for a web application and add `http://localhost:5000/callback/google` as the redirect URI.
4. Put the client ID and secret in `.env`.

The app requests `gmail.modify` so it can read mail and carry out actions that you review and approve. Detection alone never labels, quarantines, blocks, or deletes anything. Delete asks you to type a confirmation phrase and waits 24 hours. It runs only when the documented worker is scheduled.

You can revoke access from Google Account → Security. Never commit `.env`, `credentials.json`, `emails.db`, or `flask_session/`. See `SECURITY.md` for the disclosure rules.

## ⚙️ Configuration

The app reads these values from `.env`.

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

Ollama runs `gemma2:2b` on your own machine at `localhost:11434`. The app does not send summaries to a cloud provider. The NVIDIA NIM block in `utils/ai_explanation.py` is commented out and reads no credentials.

The database is SQLite (`emails.db`), created by Alembic. Sessions use Flask-Session with a server-side CacheLib filesystem store, so the browser cookie holds only an opaque session ID. Access and refresh tokens are not readable from the cookie, and the Google client secret is injected only into the runtime Google client.

Refresh tokens are stored in plaintext in `oauth_store` so scans and the scheduled-delete worker can run without an active browser session. The session cache and SQLite database are not encrypted at rest. Protect the host, filesystem permissions, and backups. Set `FLASK_SECRET_KEY` and `SESSION_COOKIE_SECURE=1` for HTTPS. Forwarded headers are ignored unless the immediate peer appears in `TRUSTED_PROXY_IPS`.

## 🤖 Models

Serving uses these local files in `models/`.

| File | Role |
|---|---|
| `roberta_model.onnx` | Fine-tuned `roberta-base`, six labels, served through ONNX Runtime DirectML when available |
| `tokenizer_cache/` | Local RoBERTa tokenizer files; serving uses `local_files_only=True` |
| `ensemble_model.joblib` | Five-head soft-voting ensemble (NB, LogReg, RF, GB, MLP) |
| `vectorizer.joblib` | 20k TF-IDF (1–2gram) vocabulary |
| `encoder.joblib` | Label map |

`best_roberta_model.pth` is used only for training and export. Windows Application Control may block PyTorch, but the serving path does not import it. If one classifier branch loads, the API marks the result as degraded and single-source. If neither branch loads, analysis fails instead of returning made-up probabilities.

Training and evaluation use `MAX_LEN=320`. ONNX inference defaults to 384 for serving headroom. This truncation difference is a known limitation.

### 🏋️ Training (exact recipe)

- Split: the pinned group-aware manifest is `models/split_manifest.csv`, with 7,203 train rows, 1,028 validation rows, and 2,055 test rows. No near-duplicate group crosses a split. Training uses seed 42. Stratified 80/10/10 is a fallback when the manifest is unavailable. `test_set.csv` is frozen for evaluation only.
- RoBERTa: `models/roberta_train.py` uses `roberta-base`, batch 8, gradient accumulation 2 for an effective batch of 16, `MAX_LEN=320`, AdamW with a 2e-5 learning rate, 12 epochs, and early stopping with patience 3 on macro-F1 to protect the small malware class. It uses class-weighted loss and FP16 on CUDA.
- Ensemble: `models/ensemble_train.py` uses TF-IDF with 20,000 features, 1–2 grams, sublinear term frequency, `min_df=2`, and `max_df=0.95`. It adds 10 engineered signals from raw text through `models/utils/preprocessing.py`: length, caps ratio, special-character ratio, URL flag, phone flag, urgency-word score, and four marker features. It fits MultinomialNB, balanced LogisticRegression, balanced RandomForest, GradientBoosting, and MLP (128×64), then combines them with soft voting.
- Eval: `python models/evaluate.py --model both` prints accuracy, macro and weighted precision, recall, F1, confusion matrices, per-class results, and latency. `python models/evaluate.py --orchestrator` scores the deployed 90% RoBERTa and 10% ensemble predictor. The production batch measurements below also check that every prediction used both branches.

### 📊 Measured results from the 27 Nov 2026 batch run

A later stabilization gate reported 98.00% fused accuracy on the same 2,055-row holdout. The table below keeps the earlier 27 Nov batch result and its matching confusion matrix. That run used `prepare_for_model()` with the 200-word cap, the deployed ONNX RoBERTa model through DirectML, `Predictor.predict_batch()`, and the serve-time body guard. All 2,055 combined predictions reported `model_source = roberta+ensemble`; none fell back to one branch.

| Path | Accuracy | Macro F1 | Weighted F1 | Avg inference |
| --- | --- | --- | --- | --- |
| **Default 90% RoBERTa + 10% ensemble** | **97.96%** | **97.84%** | **97.96%** | **14.52 ms/email** |
| RoBERTa ONNX only | 98.00% | 97.90% | 98.01% | 14.56 ms/email |
| 5-model scikit-learn ensemble only | 97.47% | 97.29% | 97.47% | 0.37 ms/email |

The blend did not beat RoBERTa-only on this holdout. The branches disagreed on 58 messages. The full predictor changed one verdict compared with RoBERTa-only, and the body guard fired once. The separate PyTorch checkpoint evaluation also reached 98.00% accuracy, so the exported serving model matched the checkpoint's classifications.

Combined-predictor per-class F1:

| Class | F1 | Support |
| --- | --- | --- |
| Spam | 98.20% | 478 |
| Not Spam | 98.48% | 426 |
| Promotion | 98.02% | 355 |
| Malware | 99.05% | 211 |
| Newsletter | 97.75% | 378 |
| Phishing | 95.55% | 207 |

Combined-predictor confusion matrix, with actual classes in rows and predicted classes in columns:

| Actual \ Predicted | Spam | Not Spam | Promotion | Malware | Newsletter | Phishing |
| --- | --- | --- | --- | --- | --- | --- |
| Spam | 464 | 0 | 1 | 0 | 0 | 13 |
| Not Spam | 0 | 422 | 0 | 0 | 3 | 1 |
| Promotion | 0 | 4 | 346 | 0 | 5 | 0 |
| Malware | 1 | 0 | 0 | 208 | 0 | 2 |
| Newsletter | 0 | 5 | 4 | 0 | 369 | 0 |
| Phishing | 2 | 0 | 0 | 1 | 0 | 204 |

Latency excludes one-time model loading (2.94 seconds) and input preparation (0.03 ms per email). Combined batch throughput was 68.8 emails per second on this machine. The PyTorch CPU checkpoint evaluator averaged 205.07 ms per email. These are holdout measurements and do not describe live-inbox precision.

## 🗃️ Dataset

The CSV files are excluded through `.gitignore` and are not committed. The app gets model weights from the release, while the data is used only for training. `split_manifest.csv` is also untracked, but it is not covered by `.gitignore`.

To rebuild the data, follow the public sources listed in `models/roberta_train.py`. You need your own `KAGGLE_USERNAME` and `KAGGLE_KEY`.

`models/final_training_dataset.csv` has 10,286 rows, measured on 2026-11-09. It combines public spam and phishing collections with synthetic messages written for the project. The column layout is `text, label, category, sender_email`. There are 1,030 phishing rows and 1,070 malware rows, for 2,100 threat rows. The class counts are 2,391 spam, 2,132 not spam, 1,890 newsletter, 1,773 promotion, 1,070 malware, and 1,030 phishing.

`models/test_set.csv` has 2,055 rows across the same six classes: 478 spam, 426 not spam, 378 newsletter, 355 promotion, 211 malware, and 207 phishing. It is frozen for evaluation and never used for training.

`models/split_manifest.csv` has 10,287 lines including the header. It pins all 10,286 rows to 7,203 train, 1,028 validation, and 2,055 test groups, with no group split across sets. It lives beside the dataset on disk and is untracked.

## 🧮 Scoring engine

Base risk by category is 5 for legitimate, 10 for newsletter, 30 for promotion, 50 for spam, 80 for phishing, and 85 for malware. The score is scaled by model confidence, halved below 25% confidence, and clamped from 0 to 100. High is ≥ 70, Medium is ≥ 41, and Low is below 41.

Urgency is scored separately from malice. Immediate-pressure words such as "immediately", "urgent", "asap", "right now", and "act now" add 40. Deadlines of 24–48 hours add 30, hour mentions add 25, day deadlines add 20, and week-level deadlines add 10. Important sender patterns for managers, HR, security, finance, and C-suite roles add 20. Product or newsletter context, such as "new release available", halves deadline boosts so launch announcements do not look like attacks.

Sender reputation uses per-sender counters with weights of 4 for phishing, 4 for malware, 2 for spam, and 1 for high urgency. The counters decay each month toward half weight and are normalized against mail volume. Medium history adds 10 and High history adds 20 to later mail. A sender stays Low until it has at least 10 seen messages and two flagged hits.

Learned keywords come from phishing and malware mail with confidence of at least 95%. Stopwords and short tokens are removed. The weight grows with frequency and is capped at a total boost of 20. Only high-confidence results teach the system, so one wrong classification cannot poison the keyword memory.

Every verdict stores `risk_breakdown`, including component points, matched keywords, and detection flags, plus a 90–120 word plain-language `explanation_summary`. The Results-only bulk AI Summarize feature uses a separate 50–80 word contract and never overwrites the explanation cache.

## 📬 Gmail integration

The client lists message IDs first, then fetches bodies in batches of 50 with a short pause between batches. Gmail `429` responses are retried with exponential backoff for up to three rounds instead of failing the scan.

HTML bodies are converted to text for the model. The full email view keeps sanitized HTML through `bleach`, which removes scripts, iframes, forms, event handlers, and `javascript:` URLs.

Dates are parsed from RFC 2822 headers into UTC, and analytics groups them by day.

Expired or invalid grants show a "login again" prompt instead of a traceback. When Google leaves out a refresh token during re-login, the client keeps the existing token from the plaintext `oauth_store` row.

## 🔒 Security model

- Sessions live in a private filesystem cache. OAuth tokens are not stored in the browser cookie, and the OAuth client secret is not kept in session data. Refresh tokens remain plaintext in the local `oauth_store` table.
- Authenticated state-changing requests need a session-bound CSRF token. Mailbox review, consent, execution, undo, cancellation, and audit queries belong to the signed-in owner. Action responses are not cacheable.
- Mailbox writes need an immutable review and explicit consent for each item. Reversible actions keep bounded undo evidence. Permanent delete waits 24 hours and can be canceled until the worker runs.
- Every response includes `nosniff`, `DENY` framing, a Content-Security-Policy, and `Referrer-Policy`. The current policy still allows `unsafe-inline` and `unsafe-eval`, so it does not block injected inline scripts.
- Every query scopes data by `user_email`, and task IDs are checked against the session owner.
- bleach sanitization and a script-free sandboxed iframe keep rendered email bodies away from application CSS and scripts. Sender CSS cannot restyle the host UI. Remote images load only after explicit consent.
- Detection never changes the mailbox on its own. A classifier result stays advisory until the owner reviews and approves an action.
- `SECURITY.md` contains the disclosure rules.

## 🛢️ Database schema

The app has nine SQLAlchemy models: `Email`, `SenderReputation`, `LearnedKeyword`, `OAuthStore`, `ScanSession`, `DomainReputation`, `AttachmentScan`, `MailActionAudit`, and `ActionUndo`. Reputation, keyword, domain, attachment, action, and undo records are scoped to an owner where needed.

There are 14 Alembic revisions, including the email/OAuth root, idempotent historical migrations, updated-at triggers, per-user ownership reconciliation, and action idempotency, cancellation, and retry fields.

## ✅ Continuous integration

`.github/workflows/ci.yml` installs `requirements.txt`, compiles the app, models, utilities, and migrations, and runs `flask db upgrade` against a fresh scratch SQLite database. The dependency file selects `onnxruntime-directml` on Windows and the portable CPU `onnxruntime` package on Linux.

Report deliverables, local test artifacts, datasets, model binaries, and private runtime files are kept out of GitHub through `.gitignore`. The four product screenshots in `docs/screenshots/` are tracked.

## 📁 Folder structure

<details>
<summary>📁 Folder structure in VS Code</summary>

```text
AI-Powered-Email-Spam-Detection-and-Threat-Analysis/
├── .github/
│   ├── ISSUE_TEMPLATE/
│   │   ├── bug_report.md
│   │   └── feature_request.md
│   └── workflows/
│       └── ci.yml                    # compile + fresh migration, no deploy
├── docs/
│   └── screenshots/
│       ├── landing page.png          # landing page (PNG)
│       ├── dashboard page.png        # dashboard (PNG)
│       ├── results page.png          # results table (PNG)
│       └── email-view page.png       # email view (PNG)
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

The repository uses PNG for screenshots and the logo, and ICO for the favicon. Category and risk icons use Font Awesome classes and emoji from the legend above.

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

## ⚠️ Known limitations

- The targeted classifier fix passes the local synthetic spoof, holdout, guard, and sender-usage gates. The original 45-email live Gmail refetch is still unauthorised and unverified, so the live-inbox result remains pending.
- The 0.90 RoBERTa and 0.10 ensemble fusion changed 0 of 2,055 predictions on the holdout. The branches disagreed on 61 messages. The blend changes the confidence number but not the winning class. It stays in place because the owner chose it.
- The current measured holdout has 98.00% fused accuracy, 98.55% phishing recall, 99.28% threat catch, 0 guard over-blocks, and 0 degraded rows. Sender ablation changes 427 predictions and lowers accuracy to 77.81%, which confirms that sender information affects the model. Three Phase 0 comparisons are still red because Phase 0 used a different 1,895-row holdout: accuracy is 0.73 points lower, phishing recall 0.37 points lower, and threat catch 0.19 points lower.
- On 27 Nov 2026, the deployed ONNX/DirectML batch path averaged 14.52 ms per email, or 68.8 emails per second. The PyTorch CPU checkpoint evaluator averaged 205.07 ms. Single-request latency and other hardware will differ.
- Urgency heuristics can still over-fire on some `noreply@` senders.
- The in-process rate limiter and task store support one worker. Forwarded headers are ignored unless the immediate peer is listed in `TRUSTED_PROXY_IPS`, so configure that allowlist when running behind a trusted proxy. Scheduled deletion is not ready to rely on until `flask mail-actions run-due` is configured and verified on the deployment host.
- `models/roberta_model.py` defaults to `max_len=384`, while training and evaluation used `320`. Inference is consistent within itself, but truncation is not bitwise identical between the two paths.
- CPU inference latency has not been measured. The stored GPU-host figures are ≈ 9 ms for RoBERTa and ≈ 17 ms for the fused path per message.
- `torch` could not be imported on the maintainer's machine as of 2026-11-14 because Windows Application Control blocked it with `WinError 4551`. This blocks training and ONNX export, not ONNX-based serving.

<div align="center">

## 🤝 Contributing, 🔒 Security, 📜 License

Branch/PR rules → [`CONTRIBUTING.md`](CONTRIBUTING.md) ·
Secret handling → [`SECURITY.md`](SECURITY.md) ·
MIT → [`LICENSE`](LICENSE)

Copyright (c) 2026 **Abhishek Kumar T**

[⬆ Back to top](#-ai-powered-email-spam-detection-and-threat-analysis)

</div>
