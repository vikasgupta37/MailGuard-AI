# MailGuard AI
**Agentic phishing email detection and threat analysis · UC17**

[![Demo · Live Now](https://img.shields.io/badge/DEMO-LIVE%20NOW-FF6533?style=for-the-badge&logo=icloud&logoColor=white&labelColor=555555)](https://mailguard-ai-phi.vercel.app/)
[![Project · Repository](https://img.shields.io/badge/PROJECT-REPOSITORY-8AC800?style=for-the-badge&logo=github&logoColor=white&labelColor=555555)](https://github.com/vikasgupta37/MailGuard-AI)

Detect. Analyze. Protect.

MailGuard helps a security analyst assess a reported email, inspect the evidence and decide whether to approve a simulated notice. The local dashboard accepts EML files, raw RFC email and twelve synthetic scenarios. Each assessment includes a verdict, confidence, weighted findings, source records, unknowns and drafts for the reporter and SOC.

![Local analyst dashboard](evaluation/results/dashboard.png)

## Run on Windows
Use PowerShell from the repository root. Install Python 3.13 or 3.12, Node.js 22.12+ and npm. This build was tested on Python 3.12.14 and Node 26.13.1.

```powershell
.\scripts\setup.ps1
.\scripts\run_backend.ps1
```

In a second terminal:

```powershell
.\scripts\run_frontend.ps1
```

Open http://127.0.0.1:5173. The API health endpoint is http://127.0.0.1:8000/api/v1/health and its OpenAPI documentation is at /docs. Stop each server with Ctrl+C. If Python is outside the launcher registry, pass its full executable path with `setup.ps1 -Python <path>`. The existing project environment already has the required dependencies.

On Linux/macOS create a venv, install `python -m pip install -r requirements.txt`, run `npm ci --prefix frontend`, then launch `python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000` and `npm run dev --prefix frontend`. Use the activated venv. Windows was the verified platform.

## Configuration and modes
On the sign-in page, select **SOC analyst** and enter the host-generated access code, or choose **Reporter** to open a guest demo. Refreshing the tab keeps the current session. **Sign out** in the sidebar revokes its token. Signing in again opens a fresh demo workspace.

Setup copies .env.example to .env if needed. Offline mode runs the actual parser, knowledge lookups, scoring, SQLite storage and review workflow. A new offline browser session creates six analyses from labeled demo emails, so dashboard values come from stored reports.

| Setting | Meaning |
|---|---|
| MAILGUARD_MODE | offline or foundry |
| OPENAI_API_KEY | Organizer-assigned key in the backend environment for live mode |
| OPENAI_MODEL | Organizer-approved model. gpt-4.1-mini is the guide’s example |
| DATABASE_URL | Local SQLite URL, default sqlite:///./mailguard.db |
| MAILGUARD_MAX_BYTES | Raw input limit, default 262144 |
| LOG_LEVEL / APP_ENV | Backend logging level / environment label |

To enable model calls, set MAILGUARD_MODE=foundry, set the assigned API key and approved model in the backend environment, then restart the backend. Keep the key out of the frontend, recordings and source control. A missing key returns a controlled error. The dashboard defaults to a reporter session. To unlock the simulated SOC role, read the generated code locally and enter it in the review form:

```powershell
Get-Content -LiteralPath .local/analyst-code
```

## Connected Gmail inbox
Open **Connected inbox** and select **Continue with Google** to grant read-only Gmail access. For local setup, enable the Gmail API in your Google Cloud project, configure the OAuth consent screen and create a **Web application** OAuth client. Add http://127.0.0.1:5173/ as an authorized redirect URI, including the trailing slash. If you open MailGuard at http://localhost:5173/, register that URI as well. For an external consent screen in Testing, add the Google account you plan to use to the test users list. [Google OAuth setup](https://developers.google.com/identity/protocols/oauth2/web-server).

Set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in the project’s local `.env` file and restart the backend. Google access is scoped to the current MailGuard session, stored encrypted, and expires within an hour. Connect again when it expires.

**Use an app password** is available on localhost. MailGuard lists 20 inbox messages at a time. Select **Analyze** beside a message to open its report, or **Load older emails** to browse earlier messages.

Inbox analysis runs on the MailGuard backend using offline rules. MailGuard fetches headers for the list and downloads the full message only when you request analysis. The browser keeps the app password in memory until you disconnect, sign out, or reload. Reports appear in the current workspace history without saving the full message.

### Gmail on Vercel

In the Google OAuth web client, register the Vercel production URL as an authorized redirect URI with a trailing slash. For MailGuard’s current deployment, use `https://mailguard-ai-phi.vercel.app/`. Enable the Gmail API and add demo accounts as test users if Google Auth Platform has the app in Testing.

In Vercel’s Production environment, set the backend variables `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `MAILGUARD_GOOGLE_TOKEN_KEY`, then redeploy. The token key is a Fernet key. Generate it with `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"` and store it as a sensitive environment variable. Use the production domain when connecting Gmail. Google classifies `gmail.readonly` as a restricted scope and applies [verification requirements](https://developers.google.com/identity/protocols/oauth2/production-readiness/restricted-scope-verification) to public OAuth apps.

## Microsoft framework
The guide’s local agent pattern is implemented with Microsoft Agent Framework core 1.26.0, OpenAI connector 1.18.2 and Foundry hosting 1.0.0b261112. FastAPI creates one case-scoped MailGuardPhishingAnalyser for a live assessment. The model sees normalized evidence through one bounded read-only tool. It selects supported evidence and a notice focus. Python checks the proposed verdict and citations and constructs the final report. Provider transport was simulated for automated verification. An organizer credential is still needed for live verification.

The optional Foundry Responses host accepts allowlisted synthetic scenario IDs. From the root run `.\.venv\Scripts\python main.py` and test it from PowerShell:

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8088/responses -ContentType application/json -Body '{"input":"UC17-01","store":false}'
```

## Judge walkthrough
1. Select **Analyze email → Sample email → UC17-01**. Run the analysis and open a weighted finding to inspect its evidence and source record.
2. Run **UC17-09**. Check the unavailable authentication results, unknown reputation and low confidence. **UC17-10** exercises input rejection.
3. Unlock analyst review. Try **Simulate notice** on a pending revision. Approve it, simulate the notice and inspect the receipt. Edit the draft and save a revision to demonstrate renewed approval.
4. Open **Demo lab** for expected and observed outcomes. Use **History** to filter the saved assessments. The browser test below records the walkthrough in `evaluation/results/mailguard-demo.webm`.

## Workflow

```mermaid
flowchart TD
    Start["Open MailGuard"] --> Source{"Choose an email source"}
    Source -->|"Connected Gmail"| Auth["Authorize read-only access with Google"]
    Auth --> Select["Select an email and click Analyze"]
    Source -->|"Upload, paste, or Demo Lab"| Submit["Submit an email or run a sample"]

    Select --> Parse["Parse headers, body, links, and attachment metadata"]
    Submit --> Parse
    Parse --> Check["Check sender, authentication, links, and phishing indicators"]
    Check --> Score["Score the evidence and record missing information"]
    Score --> Report["Show the verdict, score, confidence, and evidence"]
    Report --> History["Save the assessment to workspace history"]
    History --> Review{"Optional review of a draft notice"}
    Review -->|"Approve and simulate delivery"| Receipt["Record a simulated delivery receipt"]
    Review -->|"Reject"| Reject["Record the rejection"]
```

See the [workflow guide](docs/workflow.md) for the sequence diagrams.

## Architecture and checks

The [architecture diagram](docs/architecture.md) shows how the interface, Gmail connection, scoring engine, and assessment history work together. The [GitHub Actions workflow](.github/workflows/ci.yml) runs the offline backend tests and frontend build on pushes to `main` and pull requests.

## Project layout
| Path | Implementation |
|---|---|
| backend/app | FastAPI routes, MIME parser, local lookups, scoring, Pydantic models, agent and transactional storage |
| frontend/src | React/TypeScript investigation dashboard with Tailwind, Vite and Lucide |
| main.py, azure.yaml | Local Microsoft Responses host and reference manifest |
| knowledge, sample_emails | Versioned synthetic knowledge, provisional rubric and twelve email fixtures |
| backend/tests, frontend/tests | pytest and browser workflow checks |
| evaluation | Labels, scenario manifest, recorded demo, benchmark and JUnit evidence |
| scripts, docs | Setup, run, verification and submission materials |

## Verification
```powershell
.\scripts\run_tests.ps1
.\.venv\Scripts\python scripts/verify_environment.py
```

To repeat the Chrome recording, start both services in offline mode, install the Playwright video encoder with `frontend\node_modules\.bin\playwright.cmd install ffmpeg`, then run `node frontend/tests/demo.mjs`. The script uses an isolated browser context and its own workspace session. Chrome must be installed. Set MAILGUARD_BROWSER=msedge to use installed Edge.

## Troubleshooting
- **Empty workspace after opening a new tab** — the browser session owns its records. Use the original tab to reopen existing work.
- **Port already in use** — reuse the existing local service or stop that process before restarting. Vite proxies /api to port 8000.
- **Model error or quota response** — verify the assigned model and key locally. Failed live calls produce a service error. The offline demo and recording remain available.
- **Approval conflict** — reopen the report and inspect the current revision, decision and receipt.
- **Malformed or oversized email** — provide a valid From header and use an EML within the configured size limit.

See [architecture](docs/architecture.md), [workflow](docs/workflow.md), [security](docs/security.md), [evaluation](docs/evaluation.md), [limitations](docs/limitations.md), and [submission checklist](docs/submission-checklist.md).
