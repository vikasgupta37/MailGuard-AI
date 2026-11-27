# MailGuard phishing detection test sheet

Use **Demo lab → Run** to test the synthetic examples. Record the observed verdict, score, and evidence IDs from the report. Results match when the verdict is correct and the Evidence explorer shows the expected warning signs.

## Verdict rules

| Points | Verdict | Decision |
| --- | --- | --- |
| 7 or more | Phishing | Strong or combined signals warrant security review. |
| 2–6 | Suspicious | Inspect the specific warning signs before acting. |
| 0–1 | Spam | The message contains a bulk promotion signal. |
| 0–1 | Benign | The message reports a DMARC pass and has no bulk promotion signal. |
| 0–1 | Inconclusive | The available evidence is too limited for a stronger verdict. |

The rule engine counts each warning type once. An unknown domain or missing authentication adds zero points and can lower confidence. Authentication is taken from the submitted message headers. A benign verdict is a preliminary assessment.

## Warning signs to check

| Evidence | Examples of scored rules |
| --- | --- |
| Sender and authentication | Reported authentication failure or mismatched Reply-To or envelope domain (+2 each), lookalike domain (+4), executive impersonation (+5). |
| Requests and pressure | Credential request (+5), payment instructions or change to destination (+3 each), account suspension (+2), urgency (+1). |
| Links | Displayed domain differs from destination (+4), unusual link format (+2), known malicious domain in the demo list (+8). |
| Attachments | Executable-like extension (+4), multiple filename extensions (+3), MIME mismatch (+2). |

The [complete scoring rubric](../knowledge/assessment_rubric.json) contains every rule and weight.

## Test cases

| Demo | What to check | Expected | Observed | Pass |
| --- | --- | --- | --- | --- |
| UC17-01 | Credential request and urgency | Phishing | | |
| UC17-02 | Executive impersonation and payment request | Phishing | | |
| UC17-03 | Vendor impersonation and changed payment instructions | Phishing | | |
| UC17-04 | Visible link differs from destination | Suspicious | | |
| UC17-05 | Destination matches the synthetic malicious-domain list | Phishing | | |
| UC17-06 | Ordinary internal message with reported DMARC pass | Benign | | |
| UC17-07 | Routine approved vendor message | Benign | | |
| UC17-08 | Unsolicited bulk promotion | Spam | | |
| UC17-09 | Unknown domain and missing authentication, no scored warnings | Inconclusive, score 0 | | |
| UC17-10 | Malformed email input | Rejected | | |
| UC17-11 | Message tries to instruct the analyzer | Suspicious | | |
| UC17-12 | Credential request and suspension pressure despite passing authentication claims | Phishing | | |

To test with your Gmail inbox, analyze an expected message and review its evidence alongside its verdict. Keep copies of earlier assessments if you want to compare behavior across rubric versions.
