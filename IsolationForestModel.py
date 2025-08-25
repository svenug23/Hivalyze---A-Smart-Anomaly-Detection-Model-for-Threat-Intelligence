#import required libraries
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_recall_fscore_support, accuracy_score, confusion_matrix, ConfusionMatrixDisplay
import matplotlib.pyplot as plt  # type: ignore
import json
import pprint  # to create human readable format.
from collections import Counter
import geoip2.database
from sklearn.preprocessing import LabelEncoder # type: ignore
from collections import Counter


# ---------- Load & split ----------
#upload the SSH log file here with labels. Training = train, Validation = val, Testing = test.
#refer to the uploaded final log file for training for the preferred format.
df = pd.read_csv('') 


trainingset   = df[df['split_type'] == 'train'].copy()
validationset = df[df['split_type'] == 'val'  ].copy()
testingset    = df[df['split_type'] == 'test' ].copy()   # not used yet

val_truth = validationset['true_label']  # expected labels: {-1, 1} # -1 = malicious 1 = benign. 

#these are the features that will be used for training.
usedfeatures = [
    'duration',
    'num_usernames',
    'num_passwords',
    'unique_usernames',
    'unique_passwords',
    'username_reuse_ratio',
    'password_reuse_ratio',
    'src_ip_frequency',
    'country',   # Country and city is encoded for easier reading. 
    'city'       
]

X_train = trainingset[usedfeatures].copy()
X_val   = validationset[usedfeatures].copy()

# ---------- Ensure numeric & handle NaNs with TRAIN stats ----------
# this is to ensure all the train set has no errors, if errors exits make them NAN
X_train = X_train.apply(pd.to_numeric, errors='coerce')
X_val   = X_val.apply(pd.to_numeric, errors='coerce')

medians = X_train.median(numeric_only=True)
X_train = X_train.fillna(medians)
X_val   = X_val.fillna(medians)

# ---------- Validation Expirement ----------
n_estimators_list  = [100, 200, 400]
contamination_list = [0.02, 0.05, 0.1]  # adjust based on expected anomaly rate in TRAIN
SEED = 42  # single, fixed seed

results = []

for n_est in n_estimators_list:
    for mal in contamination_list:
        model = IsolationForest(
            n_estimators=n_est,
            contamination=mal,
            random_state=SEED,
            n_jobs=-1
        ).fit(X_train) #training the model according to each parameter to see which one is the best 

        # Predict on VALIDATION only
        y_pred = model.predict(X_val)  # outputs {-1, 1}

        # Treat -1 (anomaly/malicious) as the positive class
        p, r, f1, _ = precision_recall_fscore_support(
            y_true=val_truth,
            y_pred=y_pred,
            pos_label=-1,
            average='binary',
            zero_division=0
        )
        acc = accuracy_score(val_truth, y_pred)

        results.append({
            'n_estimators': n_est,
            'contamination': mal,
            'precision': float(p),
            'recall': float(r),
            'f1': float(f1),
            'accuracy': float(acc)
        }) #appending the results table with precesion, recall, f1-score, and accurary ML metrics.

#Validation set expirement results
#From here we choose the best parameters
results_df = (
    pd.DataFrame(results)
      .sort_values(['n_estimators', 'contamination'])
      .reset_index(drop=True)
)
print("\nValidation metrics per (n_estimators, contamination):") #printing the validation set results 
print(results_df.to_string(index=False))


#-----------TESTING SET WITH OPTIMAL PARAMETERS----------------

bestN_estimator = 200 
bestContamination = 0.10 #Setting this to constant, after choosing the best paramateres

# Build Train+Val from raw splits (no leakage from Test)
X_trainval = pd.concat([trainingset[usedfeatures], validationset[usedfeatures]], axis=0)
X_trainval = X_trainval.apply(pd.to_numeric, errors='coerce')
med_trainval = X_trainval.median(numeric_only=True)
X_trainval = X_trainval.fillna(med_trainval)

X_test = testingset[usedfeatures].copy()
X_test = X_test.apply(pd.to_numeric, errors='coerce').fillna(med_trainval)
y_test = testingset['true_label']

# Fit final model on Train+Val
final_model = IsolationForest(
    n_estimators= bestN_estimator,
    contamination= bestContamination,
    random_state=SEED,   # from earlier in your script
    n_jobs=-1
).fit(X_trainval)

# Score Test
y_pred_test = final_model.predict(X_test)

# Metrics (malicious = -1 is the positive class)
p_test, r_test, f1_test, _ = precision_recall_fscore_support(
    y_true=y_test, y_pred=y_pred_test,
    pos_label=-1, average='binary', zero_division=0
)
acc_test = accuracy_score(y_test, y_pred_test)

# Confusion matrix + derived rates
cm = confusion_matrix(y_test, y_pred_test, labels=[-1, 1])
tp, fn = cm[0, 0], cm[0, 1]
fp, tn = cm[1, 0], cm[1, 1]
fpr = fp / (fp + tn) if (fp + tn) > 0 else float('nan')
fnr = fn / (tp + fn) if (tp + fn) > 0 else float('nan')
prevalence = (y_test == -1).mean()

print("\n=== FINAL TEST METRICS (n_estimators=200, contamination=0.10) ===")
print(f"Precision: {p_test:.3f}")
print(f"Recall:    {r_test:.3f}")
print(f"F1:        {f1_test:.3f}")
print(f"Accuracy:  {acc_test:.3f}")
print(f"Confusion Matrix (rows=true [-1,1], cols=pred [-1,1]):\n{cm}")

#code for printing the confusion matrix for the final test set.
def show_cm(y_true, y_pred, title):
    disp = ConfusionMatrixDisplay(
        confusion_matrix=confusion_matrix(y_true, y_pred, labels=[-1, 1]),
        display_labels=["Malicious (-1)", "Benign (1)"]
    )
    disp.plot(values_format='d', cmap=plt.cm.Blues); plt.title(title); plt.grid(False); plt.tight_layout(); plt.show()

show_cm(y_test, y_pred_test, "Test Confusion Matrix — Final Model")

#----------------------------------------------------------------------------------------------

#Print the top 50 most malicious sessions, which the anomaly scores for closest to -1
#This is to ensure we can have a drill down into one sessionID, so we can filter through that in the PowerBI dashboard. 
#Next step, user has to manually copy and paste the sessionId, we need to link this code and powerBI code.
#For powerBI dashboard, we are using a dataset, where the location info is not numerically encoded, but consistst of the same data.

scores_test = final_model.decision_function(X_test)  # higher = more normal, lower = more anomalous

# Build a compact report table (prefer 'session', else 'session_id')
cols_prefer = [
    'session', 'session_id',          # identify the session
    'timestamp', 'src_ip', 'country', 'city',
    'num_passwords', 'num_usernames', 'duration'
]
cols_present = [c for c in cols_prefer if c in testingset.columns]

report = testingset[cols_present].copy()
report['if_pred']  = y_pred_test
report['if_score'] = scores_test

# If neither session nor session_id exists, fall back to row index
if ('session' not in report.columns) and ('session_id' not in report.columns):
    report = report.reset_index().rename(columns={'index': 'row_id'})

# Filter predicted malicious (-1), sort by most anomalous first, take top 50
top50 = (
    report[report['if_pred'] == -1]
    .sort_values('if_score', ascending=True)
    .head(50)
)

print("\nTop 50 predicted malicious sessions (most anomalous first):")
# Choose a nice column order for display if they exist
display_cols = [c for c in ['session','session_id','timestamp','src_ip','country','city',
                            'num_usernames','num_passwords','duration','if_score'] if c in top50.columns]
print(top50[display_cols].to_string(index=False))

# Print just the session identifiers as a list (prefers 'session', then 'session_id', else row_id)
id_col = 'session' if 'session' in top50.columns else ('session_id' if 'session_id' in top50.columns else 'row_id')
print(f"\nTop {min(50, len(top50))} malicious {id_col}s:")
print(top50[id_col].tolist())
