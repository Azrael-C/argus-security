# Version 1 activity and AI/ML monitor

The AI/ML page summarizes **saved evidence during offline replay**. Each active UTC minute records failed and accepted OpenSSH logins, SSH TCP SYN observations, and DFA alerts. The page plots the latest 60 retained minutes and lists up to 720 retained minutes. The JSON `monitoring` object carries the same windows, total window count, anomaly count, model status, and truncation flag. An inactive minute is omitted rather than recorded as zero.

## Scoring method

The local `online-zscore-v1` baseline uses three features per minute: failed logins, SSH SYN count, and failed logins divided by accepted logins plus one. It keeps online means and sample variances. A minute is scored **before** it can update those statistics. The score is the largest positive standardized deviation across the three features, using a standard-deviation floor of 1.0. A score of 3.0 or more marks an anomalous minute; the largest contributing feature is shown in the table.

The model waits for five eligible baseline minutes before scoring. Minutes that emitted a DFA alert or were already marked anomalous do not train the baseline. With sparse or all-alert evidence, the model can remain **Warming** throughout the replay. This behavior is visible in the status card and JSON. The monitor uses bounded memory: at most 720 minute records plus three running-statistic objects.

## Interpretation

- A score is a relative activity deviation, **not** an attack probability or a validated classifier result.
- The deterministic SSH failure-burst rule remains the only source of alerts. The model cannot suppress or create a DFA alert and cannot block traffic.
- Baseline quality depends on representative benign minutes. A short synthetic replay may have no usable baseline. Changing traffic patterns can raise false positives or hide unusual activity.
- There is no live sensor feed in v1. Re-import new PCAP/log evidence and rerun replay to refresh the page.
- Only the latest 720 windows appear in JSON and the UI; the total and anomaly counts cover the full replay. SQLite stores alerts and run metrics, not activity windows.

The [EVE-NG test plan](EVE_NG_TEST_PLAN.md) still determines whether detection behavior and overhead are acceptable. The [CPU check](PERFORMANCE.md) uses a synthetic capture and is not a lab throughput claim.
