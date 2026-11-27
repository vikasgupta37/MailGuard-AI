# Architecture
The local FastAPI service authenticates workspace sessions, reads connected Gmail messages, and scores phishing evidence. The React UI displays message metadata and assessment reports. Gmail analysis stays on the machine.

```mermaid
flowchart TB
    User["Reporter or SOC analyst"]

    subgraph Local["Local MailGuard workspace"]
        UI["React and Vite interface"]
        API["FastAPI and workspace session checks"]
        Inbox["Connected inbox"]
        Parser["Bounded RFC and MIME parser"]
        Rules["Phishing rules and evidence IDs"]
        Knowledge["Versioned rubric, reputation and organization data"]
        Agent["Optional Foundry analysis"]
        Report["Validated assessment report"]
        Review["Analyst approval and simulated notice"]
        Store[("SQLite history and audit records")]

        UI <-->|"Session token and JSON"| API
        API -->|"EML, pasted email or demo fixture"| Parser
        API --> Inbox
        Inbox -->|"Requested message"| Parser
        Parser --> Rules
        Knowledge --> Rules
        Rules --> Report
        Rules -->|"Eligible non-inbox analyses"| Agent
        Agent --> Report
        Report --> Store
        Store --> API
        API -->|"Decision and revision"| Review
        Review --> Store
    end

    User --> UI
    UI <-->|"OAuth sign-in and consent"| Google["Google Accounts"]
    Inbox <-->|"Read-only Gmail API or IMAP"| Gmail["Gmail"]
    Agent <-->|"Normalized findings"| Model["OpenAI Responses API"]
```

Google OAuth tokens are held in backend memory for the current workspace session. The inbox also supports Google app passwords over read-only IMAP. Inbox listing shows headers and fetches the raw message when the user chooses **Analyze**. The inbox route always uses the local scoring engine.

The parser extracts headers, content parts, destination/display domains and attachment hashes. Exact domain lookups use normalized IDNA names. Registrable-domain comparisons use a bundled suffix snapshot and explicit handling of reserved test domains. The reputation table and organization registry remain local. Rule categories, descriptions, weights and thresholds live in assessment_rubric.json. Each rule contributes its weight once per assessment.

SQLite schema version 2 stores sessions, analysis report snapshots, evaluation records, revision-specific drafts and audit events, and unique mock receipts. Each report contains parsed metadata, evidence records, indicators, confidence and source snapshots. The version 1 migration retains the current draft of each existing case. New edits preserve both drafts under the new revision. Sending checks the approved text and revision inside the same immediate transaction as receipt creation. Newer unknown schema versions stop startup.

The optional Responses host runs the same case pipeline through a Microsoft workflow executor. Its local protocol accepts synthetic case IDs and returns a report. The browser uses FastAPI for the owner-scoped persistence and approval flow.
