# Version N documentation template

Create `docs/versions/vN/README.md`, `ARCHITECTURE.md`, `EVE_NG_TEST_PLAN.md`, and `RESULTS.md` from this checklist.

## README.md

- Version and status
- Problem addressed and user-visible behavior
- Features delivered and deferred
- Supported inputs, environment, and setup
- Known limitations

## ARCHITECTURE.md

- Data flow and component boundaries
- Event schema and storage schema versions
- State, queue, and storage limits
- Privacy and failure behavior
- Changes from the prior version

## EVE_NG_TEST_PLAN.md

- EVE-NG topology and software versions
- Benign, attack, concurrent, and overload cases
- Expected-alert manifest and ground-truth method
- Precision, recall, benign-trial false alarm rate, time to detect, CPU, memory, and loss metrics
- Pass criteria decided before testing

## RESULTS.md

- Date, operator, commit, lab topology, and exact commands
- PCAP/log hashes and manifest revision
- Per-case observations and aggregate metrics
- Deviations, defects, and retest outcomes
- Verdict with remaining limits
