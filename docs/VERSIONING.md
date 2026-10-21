# Documentation for every version

Each ARGUS version has a directory named `docs/versions/vN/` (or `vN.M/` for a numbered release) and a changelog entry. Do not mark a version validated until its EVE-NG results are recorded. The existing `v1/` folder records the earlier offline prototype; `v1.0/` records the new target release without rewriting that history.

Required files for each version:

1. `README.md` — scope, delivered features, excluded features, status, and known limitations.
2. `ARCHITECTURE.md` — inputs, outputs, state limits, data flow, and design decisions.
3. `EVE_NG_TEST_PLAN.md` — topology, traffic scenarios, fixtures, metrics, and acceptance criteria.
4. `RESULTS.md` — commands, software versions, evidence identifiers, observed values, failures, and final verdict.

Use [the template](versions/TEMPLATE.md) when starting a version. Preserve previous version folders as historical records; corrections should be dated and explained. The release number in `pyproject.toml` and the changelog must agree with the software shipped for that version.
