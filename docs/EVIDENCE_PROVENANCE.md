# Evidence provenance and chronology

Hunter350 can create a local JSONL provenance ledger for original evidence files:

- SHA-256 and byte size for each original artifact.
- UTC ledger timestamp and source file modification timestamp.
- Ordered discovery, validation, and submission chronology events.
- A hash-linked event chain that detects edits to earlier ledger entries.
- Verification that re-hashes the original files and reports missing or changed artifacts.

Example from Python:

```python
from hunter350.evidence_provenance import record_evidence_event, verify_provenance

record_evidence_event(
    "/data/evidence",
    ["case-001/original-request.txt", "case-001/original-response.txt"],
    "/data/provenance.jsonl",
    event_type="DISCOVERY",
    details={"case": "case-001", "source": "authorized-program"},
)
record_evidence_event(
    "/data/evidence",
    ["case-001/reproduction.txt"],
    "/data/provenance.jsonl",
    event_type="VALIDATION",
    details={"case": "case-001", "result": "reproduced"},
)
print(verify_provenance("/data/evidence", "/data/provenance.jsonl"))
```

Use event types such as `DISCOVERY`, `VALIDATION`, and `SUBMISSION`. Record the manual external submission receipt/reference and timestamp in the submission event; do not store credentials, session cookies, unrelated-user data, or full private report contents in chronology details.

The ledger is tamper-evident, not immutable. Someone with write access to both the evidence and ledger can rewrite both. Keep an independent copy of the ledger and evidence hashes outside the worker volume, preserve GitHub commit history for scripts/research notes, and retain platform-generated submission receipts. A SHA-256 digest proves byte equality with the captured digest, not authorship or the truth of a finding.
