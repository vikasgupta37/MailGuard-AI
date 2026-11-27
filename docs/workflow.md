# Analyst workflow
```mermaid
sequenceDiagram
 actor Reporter
 participant API
 participant Rules as Parser and rules
 participant Agent as Foundry agent
 participant DB as SQLite
 actor Analyst
 Reporter->>API: Submit EML, raw text or fixture
 API->>Rules: Validate, parse and retrieve local evidence
 Rules-->>API: Provisional verdict and evidence bundle
 opt Foundry mode
 API->>Agent: Review case
 Agent->>Rules: Read normalized findings
 Agent-->>API: Verdict, selected evidence IDs, notice focus
 end
 API->>DB: Persist validated report and pending revision
 API-->>Reporter: Report, evidence and draft notices
 Analyst->>API: Approve current revision
 API->>DB: Verify owner, role and revision then record decision
 Analyst->>API: Simulate notice
 API->>DB: Verify approval and create unique receipt
 API-->>Analyst: Receipt and approval history
```

**Normal and evidence demos.** Run UC17-01. Open an indicator and inspect the triggering observation, weight and knowledge record. The cited reputation is synthetic. Inspect the SOC note and reporter draft before choosing an action.

**Exception demo.** UC17-09 yields unknown sender reputation and unavailable authentication. UC17-10 returns a validation error. A provider outage or invalid model response leaves the request without a saved assessment.

**Approval demo.** Pending sends are denied. Only the owner’s elevated mock analyst session can approve or reject. Repeated approval and send operations are idempotent. Rejected revisions cannot send. Saving an edit creates a pending revision. Concurrent submissions serialize in SQLite.
