import pandas as pd
import numpy as np
import math
import pickle
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, roc_auc_score
from xgboost import XGBClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.ensemble import VotingClassifier

# --- 1. Feature Engineering ---
def entropy(string):
    prob = [ float(string.count(c)) / len(string) for c in dict.fromkeys(list(string)) ]
    return - sum([ p * math.log(p) / math.log(2.0) for p in prob ])

def extract_features(url):
    return {
        'length': len(url),
        'entropy': entropy(url),
        'num_dots': url.count('.'),
        'num_hyphens': url.count('-'),
        'num_slashes': url.count('/'),
        'num_digits': sum(c.isdigit() for c in url),
        'has_https': 1 if url.startswith('https') else 0,
        'has_ip': 1 if len([c for c in url.split('.') if c.isdigit()]) == 4 else 0
    }

# --- 2. Load and Prepare Data ---
import os
if os.path.exists("dataset/url_phishing.csv"):
    print("Loading real dataset from dataset/url_phishing.csv...")
    df = pd.read_csv("dataset/url_phishing.csv")
    df.columns = df.columns.str.lower()
    # Make sure your CSV has 'url' and 'label' columns
else:
    print("WARNING: dataset/url_phishing.csv not found. Using dummy data for demonstration...")
    data = {
        'url': ['http://secure-login-paypal.com', 'https://google.com', 'http://192.168.1.1/login', 'https://github.com'],
        'label': [1, 0, 1, 0] # 1 = Phishing, 0 = Safe
    }
    df = pd.DataFrame(data)

# Extract features
features_df = df['url'].apply(lambda x: pd.Series(extract_features(x)))
X = features_df.values
y = df['label'].values

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# --- 3. Train Ensemble Model ---
print("Training XGBoost + Random Forest Ensemble...")
xgb_model = XGBClassifier(use_label_encoder=False, eval_metric='logloss', random_state=42)
rf_model = RandomForestClassifier(n_estimators=100, random_state=42)

ensemble_model = VotingClassifier(
    estimators=[('xgb', xgb_model), ('rf', rf_model)],
    voting='soft'
)

ensemble_model.fit(X_train, y_train)

# --- 4. Evaluate ---
y_pred = ensemble_model.predict(X_test)
y_prob = ensemble_model.predict_proba(X_test)[:, 1]

print("Accuracy:", accuracy_score(y_test, y_pred))
# print("AUC-ROC:", roc_auc_score(y_test, y_prob)) # Uncomment when using larger dataset
print(classification_report(y_test, y_pred))

# --- 5. Save Model ---
with open('url_ensemble_model.pkl', 'wb') as f:
    pickle.dump(ensemble_model, f)
print("Model saved to 'url_ensemble_model.pkl'")
