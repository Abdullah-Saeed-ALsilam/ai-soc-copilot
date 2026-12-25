# Evaluation

- Alerts: 100 synthetic alerts (seed 42)
- Model: gemini-3.5-flash-lite
- Scope: triage step only (no threat intel)
- Data: synthetic and templated; real-world performance will differ

## Results
- Accuracy: 99.0%
- Precision: 98.1%
- Recall (detection rate): 100.0%
- False positive rate: 2.1%
- Category accuracy (malicious scenarios): 52/52

## Confusion matrix
| | Predicted malicious | Predicted benign |
|---|---|---|
| **Actually malicious** | 52 | 0 |
| **Actually benign** | 1 | 47 |

## Accuracy by scenario
| Scenario | Correct | Total |
|---|---|---|
| admin_script_benign | 8 | 8 |
| background_noise | 8 | 9 |
| failed_login_benign | 11 | 11 |
| internal_lateral_scan | 4 | 4 |
| monitoring_probe | 7 | 7 |
| port_scan | 11 | 11 |
| powershell_download | 6 | 6 |
| scheduled_scan_benign | 3 | 3 |
| slow_bruteforce | 6 | 6 |
| ssh_bruteforce | 12 | 12 |
| successful_after_failures | 9 | 9 |
| suspicious_powershell | 4 | 4 |
| user_typo_burst | 10 | 10 |

## Misclassified alerts
- #76 (background_noise): expected benign, predicted malicious. `Host 203.0.113.64 attempted 1 connection to port 22 on 10.0.0.5, blocked by firewall`
