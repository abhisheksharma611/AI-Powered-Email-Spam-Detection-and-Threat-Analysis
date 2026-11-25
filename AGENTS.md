# AGENTS.md — working rules for this repo

Read `plan.md` first. It holds the goal, the phases, the gates, and the **current
status including an open blocker**.

---

## Current blocker — BLOCKED AGAIN as of 2026-11-14

Timeline (verified 2026-11-14):
- 2026-10-10 21:55 — blocked (WinError 4551 on `torch_python.dll`).
- 2026-10-10 ~22:38 — `best_roberta_model.pth` retrained; ~22:51 the ensemble/vectorizer/encoder joblibs. Phase 6b DID complete despite the 21:55 "BLOCKED" stamp that was never updated.
- 2026-10-11 — blocker judged cleared; stored record: `python -m pytest "Phase 3 Report/tests" -q` → **123 passed** (2026-10-11).
- 2026-11-14 — **the block is back.** `python -c "import torch"` → `OSError: [WinError 4551] An Application Control policy has blocked this file. Error loading "...torch\lib\c10_cuda.dll"`. Same error via `.venv-eval` (resolves to the same site-packages). The Flask server cannot start; `models/roberta_train.py`, `models/ensemble_train.py`, `models/evaluate.py` cannot run.

Re-check with `python -c "import torch"` before assuming either way — this policy flips by itself.

"123 passed" is a stored 2026-10-11 record, not a current verification. CI does not run the suite (no pytest in `requirements.txt`, `ci.yml` compiles only). `.pytest_cache` shows a red run 2026-10-24; the test files were edited 2026-10-25; no green artifact was stored after that.

**2026-11-22 resolution (serve path):** Smart App Control is in Enforcement mode and no longer allows unsigned torch DLLs reliably. The Flask app no longer imports torch at serve time. `models/roberta_model.py` now runs the exported `models/roberta_model.onnx` through signed `onnxruntime-directml` with the DML (RTX 3050) provider. `models/predictor.py` torch import removed. Export from `best_roberta_model.pth` is one-time and needs torch + `onnx`. Retraining still needs torch and may be blocked by SAC; use a working torch build only for training/export.
**2026-11-23 user decision:** The Phase 3 report and `finalpptphase3.pptx` deliberately keep PyTorch wording in requirements, listing captions, diagrams and PPT slide 10, and the Results slide keeps the caption "Threat console - flagged senders". Do not "fix" these to ONNX or zero-threat wording without a new explicit request.

---

## The goal, in one paragraph

The live inbox has **45 emails wrongly labelled `phishing` / `malware` / `spam`** — every
single one is actually a newsletter, promotion or legitimate message. Fix that. **Without
creating a sender-spoofing bypass**: `From: donotreply@paypal.com` carrying a
credential-stealing body must still come out `phishing`. Body overrides domain, always.

Do not "improve the model" beyond this. It is a targeted false-positive fix.

---

## Non-negotiable project conventions

These have been violated before and caused real breakage.

| Rule | Why |
|---|---|
| **Never `pandas.to_csv` on the training CSVs** | Use `csv.writer(f, lineterminator='\n', quoting=csv.QUOTE_MINIMAL)`. Pandas rewrites quoting and line endings. |
| **Regenerate `models/split_manifest.csv` after EVERY dataset change** | All 10,286 rows are pinned to train/val/test. New rows land in no split otherwise. This has already bitten this project once. |
| **Keep the 90:10 RoBERTa/ensemble fusion** | Explicit user decision. Do not re-optimise it. Note: measured on the 2,055-row holdout, fusion changed **0 of 2,055** predictions (branches disagreed on 61; stored in `Phase 3 Report/measured_results.py`). Kept by user decision regardless. |
| **Class balance rule** | Additions to `phishing` and `malware` must be **exactly equal**, and the bulk of new rows goes to the four non-threat classes. Approved totals: +728 (9,479 → 10,207). On disk today: **10,286** (Phase 2 delivered +727; Phase 4 added +80; one newsletter row lost to dedupe). phishing 1,030 / malware 1,070 — equal ✓. The extra 79 rows have no in-repo approval trail; treat 10,207 as the approved design and 10,286 as measured reality. |
| **Never derive a label from the model's own output** | The inbox's observed class is contaminated by the bug being fixed — 4 trusted senders read `phishing` when they are `not spam`. Use the adjudicated labels. |
| **Back up before any overwrite** | Timestamped into `models/_backup/`. |
| **Anonymize real personal addresses** | `abhishek8123416980@gmail.com` is a real person's address. Never write it into a shared artifact. |
| **Real names and real companies stay in training text** | Explicit user requirement. Do not strip them as "PII". |

---

## Where things live

| Concern | File |
|---|---|
| **Classifier input construction — the single shared entry point** | `utils/gmail_client.py` → `prepare_for_model()` |
| App builds model text | `app.py:735` (primary) and `app.py:775` (thin-input fallback) |
| RoBERTa training | `models/roberta_train.py` (`MAX_LEN` is **320**, not 256) |
| Ensemble training | `models/ensemble_train.py` |
| Evaluation | `models/evaluate.py` |
| Inference + fusion | `models/predictor.py` → `predict_single` / `predict_batch` |
| Training data | `models/final_training_dataset.csv` (10,286 rows) |
| Split pinning | `models/split_manifest.csv` |
| Backups | `models/_backup/` |

**`prepare_for_model()` is imported by roberta_train, ensemble_train, evaluate and app from
the same place.** Any change to how the model input is built belongs there and only there.
If you find yourself building model text anywhere else, you have introduced a train/serve
skew — and nothing will raise.

---

## Verification discipline

**Do not claim something works without running it.** Every claim in a report needs the
command output or the measurement behind it.

Before finishing, these gates must pass (they are in `plan.md` Phase 7). **As of 2026-11-14, none of them has stored evidence anywhere in this repo — the fix is implemented but not verified:**

- [ ] All 45 previously-mislabelled emails are now in a correct class
- [ ] Spoof test: `paypal.com` + phishing body → `phishing`
- [ ] Spoof test: `google.com` + macro attachment → `malware`
- [ ] Regression: genuine phishing is still caught — measure true-positive rate before/after
- [ ] Guard over-block count is measured, not assumed
- [ ] Holdout accuracy compared against the Phase 0 baseline (98.73%). Phase 3 Report stored: fused **97.96%** / RoBERTa 98.00% / ensemble 97.47% on 2,055 rows — 0.77 pt **below** baseline, never reconciled.
- [ ] **Sender-usage check:** accuracy on sender-bearing vs sender-absent rows. If identical, the backfill failed and Phases 1–4 accomplished nothing. Say so.

Operational hazards found in the 2026-11-14 audit — know these before running tests or the app:

- `Phase 3 Report/tests/test_web.py` does `import app`. That binds the engine to whatever `DATABASE_URL` resolves to (default: live `emails.db`), and importing `app.py` runs `db.create_all()` plus the `ensure_model_columns()` self-heal (`ALTER TABLE ADD COLUMN`, idempotent) and, only if it added columns, BACKFILL `UPDATE`s. It cannot `drop_all()`, but it can alter the live DB. Set `os.environ['DATABASE_URL']` to a scratch copy **before** importing, or copy `emails.db` aside first.
- Same discipline for ANY test/script that imports `app`, `models.predictor` etc.: `DATABASE_URL` must be set pre-import, or the scratch comes first.
- `/api/analyze_text` (`app.py:2665`) and `/bulk_analyze` (`app.py:2721`) call `predictor.predict_single(text)` directly, bypassing `prepare_for_model()` — no footer strip, no word cap, no `sender:` prefix. Known shape, not a crash, but not the shared pipeline either.
- Serve-time guard fires post-fusion and escalates only (`predictor.py:355-420`), but its **shortener/phish-link marker (plan 5.1) is missing** and `guard_applied` is **never consumed** — no counter, no DB record; over-block count can only be scraped from logs.
- Engineered features skew: `ensemble_train.py` extracts from RAW text; serve extracts from the prepared string (with `sender:` prefix). Both internally consistent at each stage, unmeasured delta.
- Served input is `f"{subject} {body}"` while training rows are bare bodies — both carry the `sender:` prefix, so the serve shape is not the train shape (subject prepended).

---

## Things that are true and easy to get wrong

- **The sender IS in the model input** (post 2026-10-10 rebuild). `app.py:735` and `app.py:775` build the model text: `prepare_for_model(..., sender=...)` (keyword-only, local part dropped, `sender:<domain> ` prepended AFTER the word cap). RoBERTa/ensemble/evaluate trainers pass `sender_email` the same way. The sender only feeds the reputation penalty (+20 cap) at serve time on top of that — unchanged.
- **`is_trusted_sender()` / `TRUSTED_SENDER_DOMAINS` does NOT change a category.** It only suppresses the reputation penalty. Adding a domain there will not move an email out of `phishing`. This is documented in its own docstring.
- **Nothing in the training data is mislabelled.** Zero phishing/malware rows name any flagged brand. There is no poisoned row to remove — this work is about teaching an unseen *shape*, not deleting a twin. (Pre-rebuild finding; no rows were deleted in the rebuild.)
- **Training rows carry no sender address.** Measured 2026-11-14: 25 of 10,286 rows contain `@`, all incidental.
- **Pre-rebuild corpus had zero rows under 40 words.** Post-rebuild measured 2026-11-14: **581 rows** under 40 words (not spam 208, spam 75, phishing 43, malware 58, newsletter 123, promotion 74), deliberately added by Phase D; shortest row is 8 words.
- **`otp` is skewed**: 186 rows measured 2026-11-14, **147 of them `spam`** (22 not spam, 15 phishing).
- **96.4% of pre-rebuild rows named no brand**, so their senders were synthesized (approved).

---

## Database safety — this has now cost the project data TWICE

**Both incidents were the same mistake: assigning `app.config["SQLALCHEMY_DATABASE_URI"]`
after `from app import app`, then calling `db.drop_all()`.**

`config.py:22` reads `$DATABASE_URL` **at import**, and flask-sqlalchemy builds its
engine during app init. A post-import `app.config[...] = ...` assignment is a
**silent no-op** — no error, no warning. `db.drop_all()` then hits whatever the
engine was actually bound to, which is the live `emails.db`.

| # | Date | Script | Cost |
|---|---|---|---|
| 1 | 2026-10-11 | `verify_coverage.py` | 95 emails + reputation rows lost |
| 2 | 2026-10-11 | `verify_threat_nonzero.py` | 94 emails lost; 18 synthetic rows written into the live DB |

**The rules that actually work:**

- **Set `os.environ["DATABASE_URL"]` BEFORE `from app import app`.** There is no
  post-import way to rebind.
- **Assert the engine, do not assume it.** `str(db.engine.url)` inside an
  `app.app_context()`, checked against the scratch path, immediately before any
  `drop_all()`. A docstring claiming "emails.db is never opened" is not a guard —
  the broken script asserted exactly that and was still wrong.
- **Never judge a DB is-untouched by file size.** SQLite barely shrinks after a
  DELETE without `VACUUM`. The size guard passed at 495616 → 495616 while the file
  held 18 fake rows instead of 94 real ones. **Assert row count and content.**
- **Safe pattern** (see `Phase 3 Report/tests/test_adaptive.py:28`): build a fresh
  `Flask(__name__)`, set the URI on *it*, call `db.init_app(app)` — then `drop_all()`
  is scoped to that app and cannot reach the live file.

**Recovery status after incident 2:** restored from
`models/_backup/emails_db_pre_userscope_2026-10-10_193858.db` (94 rows).
The contaminated file is preserved, not deleted, at
`models/_backup/emails_db_CONTAMINATED_synthetic_2026-10-11_104745.db`.
The 94 emails from the most recent scan are **not in any local backup** — they are
recoverable only by re-scanning Gmail.

---

## How you may edit this project — standing rule

**Every change to a file in this folder must be made with the Edit or Write tool.**
Do not modify a project file by running a script that rewrites it — no
`python -c "...open(p,'w')..."`, no PowerShell `Set-Content`/`Out-File` on a source
or template file, no sed-style in-place edit. Scripts are for *running* and
*verifying*; the Edit/Write tool is for *changing*.

Stated by the user on 2026-10-11 after a rewrite-by-script caused breakage.

This is about traceability: an Edit tool shows exactly which lines changed and
leaves a reviewable diff. A script that rewrites a file can silently reformat,
re-encode or mangle content that was not meant to touch — and has done so here.

Running verification scripts is fine and encouraged. Just never let one write to
a project file. Copying a file to make a backup is fine.

---

## Known failing tests (pre-existing, do not chase)

`phase2docs/test_report_assets.py` has 4 failures — PDF layout and use-case diagram drift.
That suite reads no database and imports nothing this project changes. It does **not** contradict
itself: line 833 asserts `assertIn("two SQLAlchemy tables", text)` and line 839 contains
`"four SQLAlchemy tables"` inside an `assertNotIn` stale-list (the test is internally consistent —
it pins the *report's* wrong claim; the app has 5 models: Email, SenderReputation, OAuthStore,
ScanSession, LearnedKeyword). Leave them unless explicitly asked.

`Phase 3 Report/tests/` must stay green — it was **123 passed on 2026-10-11** (70+27+26 collected, counted by hand). Not re-verified since: CI ignores the suite, `.pytest_cache` records a red run 2026-10-24, and the test files changed 2026-10-25. Note that `test_web.py` at import binds the live `emails.db` engine (see Verification discipline above) — run it only with `DATABASE_URL` set to a scratch copy.

Fresh-clone hazard (2026-11-14): `.gitignore:168` (`fix_*.py`) excludes `migrations/versions/fix_updated_at_trigger.py`, so a clone's migration chain breaks at `sender_counts_notnull` and `flask db upgrade` aborts. README claims the chain builds from empty; it does not. One-line fix: add `!migrations/versions/fix_updated_at_trigger.py` to `.gitignore`.

---

## Image attachments

Images are deliberately NOT classified. On 2026-11-25 the user chose to keep the
explicit `image_only` / "not classified (OCR required)" state. Do not add
pytesseract, Tesseract, or any OCR dependency without a new explicit request.
PDF, DOCX and TXT are classified normally through the shared predictor.

## Honesty rules

- **Do not assume.** If a number is needed, measure it. If it cannot be measured, say so and record the gap.
- **Do not fabricate real-world phishing or malware samples.** Only use samples you can attribute to a public safety advisory or known campaign. If you cannot verify one, leave the gap recorded.
- **Report failures as failures.** A red gate reported honestly is worth more than a green-sounding summary.
- **State the side effects.** Wiping a table, changing a threshold, or altering a schema must be reported with what it cost, even when it worked.