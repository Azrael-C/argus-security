# Claude, Gemini, and Codex workflow

The ARGUS repository and the EVE-NG trial manifest are the shared source of truth. Agents hand off files and review findings, not unsupported claims of test success.

1. **Claude:** maintain cited research, methodology, and a documented comparison of authorized NIDS/IPS behavior. Record REA observations with target version, question, evidence, and limits.
2. **Gemini:** independently review architecture and create EVE-NG cases with expected outcomes before examining ARGUS results. Report defects with a reproducible case.
3. **Codex:** implement and integrate the version on an isolated branch, run local tests, fix review findings, and update version documentation.
4. **Human lab operator:** run the EVE-NG trials and preserve PCAPs, SSH logs, manifests, hashes, and capture-health observations.

Each version has its own documentation folder. A result is recorded as **local synthetic**, **EVE-NG observed**, or **pending**. Only the EVE-NG observed category can satisfy the lab release gate.
