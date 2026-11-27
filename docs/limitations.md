# Scope and limitations

MailGuard is a local UC17 decision-support demonstration. The fixture corpus and rubric were developed together. Their agreement measures regression behavior on twelve examples. Independent analyst labels and a held-out corpus are needed to estimate field accuracy or time saved.

Authentication results describe claims in the submitted headers. Only the built-in synthetic fixtures have known provenance. The application performs no DNS validation of SPF, DKIM signatures or DMARC policy. Uploaded mail with incomplete trust evidence can require analyst review even when every reported check passes.

The local domain list is small and exact-match. A missing entry is unknown. The bundled public suffix snapshot supports domain alignment. The project uses lightweight phrase, filename, domain-similarity and identity rules. These can miss paraphrases, image-only content and Unicode impersonation. Scanning attachment bytes is limited to metadata and hashing.

The model can prioritize recorded evidence and choose a supported notice focus. A local renderer composes the final drafts. Each missing or invalid provider response fails the live request. Azure Content Safety and Prompt Shields were unavailable as approved local services. Local checks have narrower coverage.

Local sessions and the host-generated analyst code demonstrate approval and ownership boundaries on a single trusted computer. Anyone who controls that computer can read its database and role code. Browser session storage preserves access while the tab is open. Enterprise identity, distributed rate limiting and encrypted storage would require further work.

Python 3.12.14 and the installed Microsoft packages were verified on Windows. Python 3.13, organizer key permissions and live model quality remain unverified. The baseline comes from the supplied participant guide. A separate organizer template repository was unavailable.
