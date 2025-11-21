#!/usr/bin/env python3
"""
Phishing Detection Model Training Script
Trains on datasets from the datasets/ folder and saves model to backend/
"""

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score, accuracy_score
from sklearn.preprocessing import StandardScaler
import joblib
import re
from urllib.parse import urlparse
import os
from collections import Counter
import warnings
warnings.filterwarnings('ignore')

# Feature extraction function
def extract_url_features(url):
    """Extract features from a URL"""
    if not isinstance(url, str):
        return {}
    
    parsed = urlparse(url)
    hostname = parsed.hostname or parsed.netloc or ''
    path = parsed.path or ''
    
    features = {}
    
    # Basic length features
    features['url_length'] = len(url)
    features['hostname_length'] = len(hostname)
    features['path_length'] = len(path)
    
    # Character counts
    features['num_dots'] = hostname.count('.')
    features['num_hyphens'] = hostname.count('-')
    features['num_underscores'] = hostname.count('_')
    features['num_slashes'] = url.count('/')
    features['num_questionmarks'] = url.count('?')
    features['num_equals'] = url.count('=')
    features['num_ats'] = url.count('@')
    features['num_ampersands'] = url.count('&')
    features['num_digits'] = sum(c.isdigit() for c in url)
    
    # Binary features
    features['has_ip'] = 1 if bool(re.search(r'(\d{1,3}\.){3}\d{1,3}', url)) else 0
    features['is_https'] = 1 if parsed.scheme == 'https' else 0
    features['has_www'] = 1 if 'www' in hostname.lower() else 0
    
    # TLD features
    tld = hostname.split('.')[-1] if '.' in hostname else ''
    suspicious_tlds = ['xyz', 'top', 'club', 'online', 'ru', 'tk', 'ml', 'ga', 'cf', 'gq', 'cn']
    features['suspicious_tld'] = 1 if tld in suspicious_tlds else 0
    
    # Subdomain count
    features['subdomain_count'] = max(0, hostname.count('.') - 1) if hostname else 0
    
    # Entropy (randomness measure)
    if url:
        counts = Counter(url)
        length = len(url)
        entropy = -sum((count/length) * np.log2(count/length) for count in counts.values())
        features['entropy'] = entropy
    else:
        features['entropy'] = 0
    
    return features


def load_datasets(datasets_path='datasets'):
    """Load all CSV datasets from the datasets folder"""
    
    all_data = []
    
    print("Loading datasets...")
    
    # Load phishing_site_urls.csv
    try:
        df = pd.read_csv(f'{datasets_path}/phishing_site_urls.csv')
        print(f"  ✓ phishing_site_urls.csv: {len(df)} rows")
        if 'URL' in df.columns and 'Label' in df.columns:
            df = df.rename(columns={'URL': 'url', 'Label': 'label'})
            df['label'] = df['label'].map({'bad': 1, 'good': 0, 'phishing': 1, 'legitimate': 0})
        all_data.append(df[['url', 'label']].dropna())
    except Exception as e:
        print(f"  ✗ Error loading phishing_site_urls.csv: {e}")
    
    print(f"\nTotal URLs loaded: {sum(len(d) for d in all_data)}")
    return all_data


def prepare_features(data_list):
    """Prepare feature matrix from datasets"""
    
    if not data_list:
        return None
    
    # Combine all URL data
    url_df = pd.concat(data_list, ignore_index=True)
    print(f"\nExtracting features from {len(url_df)} URLs...")
    
    # Extract features
    url_features_list = []
    for idx, url in enumerate(url_df['url']):
        if idx % 50000 == 0 and idx > 0:
            print(f"  Processed {idx} URLs...")
        url_features_list.append(extract_url_features(url))
    
    url_features_df = pd.DataFrame(url_features_list)
    url_features_df['label'] = url_df['label'].values
    
    print(f"✓ Feature extraction complete!")
    return url_features_df


def train_model(features_df, output_path='backend'):
    """Train the phishing detection model"""
    
    print(f"\n{'='*60}")
    print(f"TRAINING MODEL")
    print(f"{'='*60}")
    print(f"Total samples: {len(features_df)}")
    print(f"Features: {len(features_df.columns) - 1}")
    
    # Separate features and labels
    X = features_df.drop('label', axis=1)
    y = features_df['label']
    
    phishing_count = sum(y == 1)
    legitimate_count = sum(y == 0)
    print(f"Class distribution:")
    print(f"  Phishing: {phishing_count} ({phishing_count/len(y)*100:.1f}%)")
    print(f"  Legitimate: {legitimate_count} ({legitimate_count/len(y)*100:.1f}%)")
    
    # Handle missing values
    X = X.fillna(0)
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    print(f"\nTraining set: {len(X_train)} samples")
    print(f"Test set: {len(X_test)} samples")
    
    # Scale features
    print("\nScaling features...")
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    # Train Random Forest
    print("\nTraining Random Forest Classifier...")
    rf_model = RandomForestClassifier(
        n_estimators=200,
        max_depth=20,
        min_samples_split=5,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=-1,
        verbose=1
    )
    rf_model.fit(X_train_scaled, y_train)
    
    # Evaluate
    print("\nEvaluating model...")
    y_pred = rf_model.predict(X_test_scaled)
    y_proba = rf_model.predict_proba(X_test_scaled)[:, 1]
    
    print(f"\n{'='*60}")
    print("MODEL EVALUATION RESULTS")
    print(f"{'='*60}")
    print(f"\nAccuracy: {accuracy_score(y_test, y_pred):.4f}")
    print(f"ROC-AUC Score: {roc_auc_score(y_test, y_proba):.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=['Legitimate', 'Phishing']))
    print("\nConfusion Matrix:")
    cm = confusion_matrix(y_test, y_pred)
    print(cm)
    print(f"\nTrue Negatives: {cm[0][0]} | False Positives: {cm[0][1]}")
    print(f"False Negatives: {cm[1][0]} | True Positives: {cm[1][1]}")
    
    # Feature importance
    feature_importance = pd.DataFrame({
        'feature': X.columns,
        'importance': rf_model.feature_importances_
    }).sort_values('importance', ascending=False)
    
    print("\nTop 10 Most Important Features:")
    print(feature_importance.head(10).to_string(index=False))
    
    # Save model and scaler
    print(f"\n{'='*60}")
    print("SAVING MODEL")
    print(f"{'='*60}")
    
    os.makedirs(output_path, exist_ok=True)
    
    model_path = os.path.join(output_path, 'phishing_model.pkl')
    scaler_path = os.path.join(output_path, 'scaler.pkl')
    features_path = os.path.join(output_path, 'feature_names.pkl')
    
    joblib.dump(rf_model, model_path)
    joblib.dump(scaler, scaler_path)
    joblib.dump(X.columns.tolist(), features_path)
    
    print(f"✓ Model saved to: {model_path}")
    print(f"✓ Scaler saved to: {scaler_path}")
    print(f"✓ Feature names saved to: {features_path}")
    
    return rf_model, scaler, X.columns.tolist()


if __name__ == '__main__':
    print(f"{'='*60}")
    print("PHISHING DETECTION MODEL TRAINING")
    print(f"{'='*60}\n")
    
    # Load datasets
    data_list = load_datasets('datasets')
    
    if not data_list:
        print("\n✗ Error: No datasets could be loaded!")
        exit(1)
    
    # Prepare features
    features_df = prepare_features(data_list)
    
    if features_df is None or len(features_df) == 0:
        print("\n✗ Error: No features could be extracted!")
        exit(1)
    
    # Train model and save to backend folder
    model, scaler, feature_names = train_model(features_df, output_path='backend')
    
    print(f"\n{'='*60}")
    print("✓ TRAINING COMPLETE!")
    print(f"{'='*60}")
    print("\nModel files are ready in the backend/ folder.")
    print("Restart the backend server to use the new model.")
