"# Hivalyze---A-Smart-Anomaly-Detection-Model-for-Threat-Intelligence" 
This project applies Isolation Forest anomaly detection to SSH honeypot logs in order to detect malicious activity. The honeypot, built with Cowrie, captures SSH traffic including session duration, login attempts, geolocation, and executed commands.

The logs are enriched into a session-level dataset and split into train, validation, and test sets. Using features such as login reuse ratios, number of usernames/passwords, and geolocation (country/city), the model learns what “normal” behavior looks like and flags anomalies as potential attacks.

A grid search is performed on the validation set to tune hyperparameters (n_estimators, contamination), with performance measured using precision, recall, F1-score, and accuracy. The best model is retrained on Train+Validation and evaluated on the untouched Test set. Confusion matrices and the Top 50 most anomalous sessions are reported for deeper inspection.

Results are integrated into a Power BI dashboard to visualize:

Attack origin (geolocation map)

Frequency and timing of malicious attempts

Drill-down into malicious sessions

A system hardening checklist for remediation

This project demonstrates how machine learning and honeypots can provide actionable insights for intrusion detection and defense.
