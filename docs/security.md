# Security boundary
The application is designed for loopback use on a trusted demonstration computer. It handles untrusted MIME, displayed sender identities, HTML, authentication headers, attachment metadata and analyst input.

| Threat | Implemented control | Residual exposure |
|---|---|---|
| Instructions hidden in mail | Model input consists of typed finding codes, weights and case-local evidence IDs. The only model tool reads that case. | Phrase detection covers a limited vocabulary. |
| Active links and attachments | HTML is parsed for text and links. The UI renders escaped React text. Files are hashed in memory. | Static checks cannot establish payload safety. |
| Resource exhaustion | Request body cap, MIME depth/part limits, attachment limits, at most 100 links, provider timeout, bounded tool calls, output tokens and repair. | A local user can create additional sessions and consume disk. |
| Unsupported AI claims | Validated schema, exact candidate verdict, evidence membership and focus-to-indicator checks. Safe draft templates. | Incorrect rules can still produce incorrect verdicts. |
| Forged approvals | Random opaque session token, hashed server lookup, local analyst code, ownership checks, revision checks and atomic receipts. | Host access permits administrative control of local files. |
| Disclosure | Backend environment key, projected metadata, fixed errors, correlation-based logs. Raw body and URL paths omitted from saved reports. | Domains, analyst edits and intentionally submitted synthetic fixture metadata persist. Pattern-based secret checks have limited coverage. |
| Untrusted origin | Allowed local hosts, explicit origin checking for writes, bearer credentials and a loopback-only development proxy. | This is a local simulation with no production SSO. |

The role code is created under ignored .local on first startup. Keep it and the database on the trusted machine. The model has no access to notices, sessions, SMTP, operating-system commands, external reputation services or other case records. Each simulated delivery has a revision-specific approval event and receipt. The optional local Foundry host is a separate read-only fixture demonstration.

Local defenses are documented independently of Azure AI Content Safety and Prompt Shields. Neither managed service was provisioned or evaluated. Use approved synthetic or anonymized inputs. Restrict sharing to source and verified artifacts. After the demonstration stop local processes, review usage with the organizer and revoke temporary keys when applicable.
