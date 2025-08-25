Hivalyze---A-Smart-Anomaly-Detection-Model-for-Threat-Intelligence 
This project applies Isolation Forest anomaly detection to SSH honeypot logs in order to detect malicious activity. In order to gather the SSH logs, this project uses the Cowrie Honeypot and an Amazon EC2 instance. The Cowrie honeypot will be hosted inside the EC2 instance. The honeypot captures SSH traffic including session duration, login attempts, geolocation, and executed commands.

The logs are enriched into a session-level dataset and split into train, validation, and test sets. Using features such as number of usernames/passwords, and geolocation (country/city), commands entered once a successful login, etc. The model learns what “normal” behaviour looks like and flags anomalies as potential attacks. The logs are then manually labelled as malicious (-1) or (1) which is the label for benign activity. To get the respect ML metrics. 

A grid search is performed on the validation set to tune hyperparameters (n_estimators, contamination), with performance measured using precision, recall, F1-score, and accuracy. The best model is retrained on Train+Validation and evaluated on the untouched Test set. Confusion matrices and the Top 50 most anomalous sessions are reported for deeper inspection.

The results are integrated into a Power BI dashboard. The dashboard includes 2 pages. The first page contains information about the honeypot and all the connections made to it. It also displays the Top 200 usernames and passwords entered, the ports through which connections were made, and other relevant information. The user can use the day slicer at the top of the dashboard to view day-specific or a range of days’ specific information regarding the honeypot.

The 2nd page of the Power BI dashboard is the remediation checklist for the attacks that can be performed in SSH logs. For example, a common attack is brute force, and the dashboard provides a personalised system hardening checklist for the user. The user also has the option to search by a specific session ID. By doing so, they can see exactly where the connection was made, what type of attack it was, and the respective remediation checklist for that attack.

The raw SSH logs too big to upload to GitHub.

Below are the resources needed to get started
Cowrie setup docs: https://github.com/cowrie/cowrie/blob/main/README.rst
Databse for geoIp2: https://dev.maxmind.com/geoip/geolocate-an-ip/databases/
AWS EC2 Instance: https://aws.amazon.com/

