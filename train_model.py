#!/usr/bin/env python3
"""
Comprehensive ML Model Training Script
Trains a phishing detection model using multiple datasets
"""

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score, accuracy_score
from sklearn.preprocessing import StandardScaler
import joblib
import re
from urllib.parse import urlparse
import os
import warnings
warnings.filterwarnings('ignore')

# Feature extraction functions
def extract_url_features(url):
    """Extract features from a URL"""
    if not isinstance(url, str):
        return {}
    
    parsed = urlparse(url)
    hostname = parsed.hostname or parsed.netloc or ''
    
    features = {}
    
    # Basic features
    features['url_length'] = len(url)
    features['hostname_length'] = len(hostname)
    features['path_length'] = len(parsed.path or '')
    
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
        from collections import Counter
        counts = Counter(url)
        length = len(url)
        entropy = -sum((count/length) * np.log2(count/length) for count in counts.values())
        features['entropy'] = entropy
    else:
        features['entropy'] = 0
    
    return features


def extract_email_features(text):
    """Extract features from email text"""
    if not isinstance(text, str):
        return {}
    
    features = {}
    text_lower = text.lower()
    
    # Length features
    features['text_length'] = len(text)
    features['word_count'] = len(text.split())
    
    # Suspicious keywords
    phishing_keywords = [
        'urgent', 'verify', 'account', 'suspended', 'confirm', 'click here',
        'update', 'security', 'password', 'credit card', 'social security',
        'bank', 'paypal', 'ebay', 'amazon', 'prize', 'winner', 'congratulations',
        'act now', 'limited time', 'expire', 'validate'
    ]
    features['phishing_keywords'] = sum(1 for kw in phishing_keywords if kw in text_lower)
    
    # Character features
    features['num_urls'] = len(re.findall(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', text))
    features['has_html'] = 1 if bool(re.search(r'<[^>]+>', text)) else 0
    features['num_exclamations'] = text.count('!')
    features['num_questions'] = text.count('?')
    features['all_caps_ratio'] = sum(1 for c in text if c.isupper()) / len(text) if text else 0
    
    return features


def load_datasets(base_path='.'):
    """Load all CSV datasets and combine them"""
    
    all_data = []
    
    print("Loading datasets...")
    
    # 1. Load phishing_site_urls.csv
    try:
        df = pd.read_csv(f'{base_path}/phishing_site_urls.csv')
        print(f"  phishing_site_urls.csv: {len(df)} rows, columns: {df.columns.tolist()}")
        if 'URL' in df.columns and 'Label' in df.columns:
            df = df.rename(columns={'URL': 'url', 'Label': 'label'})
            df['label'] = df['label'].map({'bad': 1, 'good': 0, 'phishing': 1, 'legitimate': 0})
        all_data.append(df[['url', 'label']].dropna())
    except Exception as e:
        print(f"  Error loading phishing_site_urls.csv: {e}")
    
    # 2. Load email datasets (CEAS, Enron, Ling, Nazarian, phishing_email, SpamAssasin)
    email_files = ['CEAS_08.csv', 'Enron.csv', 'Ling.csv', 'Nazario.csv', 'phishing_email.csv', 'SpamAssasin.csv']
    
    for filename in email_files:
        try:
            df = pd.read_csv(f'{base_path}/{filename}', encoding='utf-8', on_bad_lines='skip')
            print(f"  {filename}: {len(df)} rows, columns: {df.columns.tolist()}")
            
            # Try to find text and label columns
            text_col = None
            label_col = None
            
            for col in df.columns:
                col_lower = col.lower()
                if 'text' in col_lower or 'body' in col_lower or 'message' in col_lower or 'email' in col_lower:
                    text_col = col
                if 'label' in col_lower or 'class' in col_lower or 'spam' in col_lower:
                    label_col = col
            
            if text_col and label_col:
                temp_df = df[[text_col, label_col]].copy()
                temp_df.columns = ['text', 'label']
                # Normalize labels to 0/1
                temp_df['label'] = temp_df['label'].apply(lambda x: 1 if x in [1, '1', 'spam', 'phishing', 'bad', True] else 0)
                all_data.append(temp_df.dropna())
            else:
                print(f"    Warning: Could not find text/label columns in {filename}")
                
        except Exception as e:
            print(f"  Error loading {filename}: {e}")
    
    return all_data


def prepare_features(data_list):
    """Prepare feature matrix from all datasets"""
    
    url_data = []
    text_data = []
    
    for df in data_list:
        if 'url' in df.columns:
            url_data.append(df)
        elif 'text' in df.columns:
            text_data.append(df)
    
    # Process URL data
    if url_data:
        url_df = pd.concat(url_data, ignore_index=True)
        print(f"\nProcessing {len(url_df)} URLs...")
        
        # Extract features
        url_features_list = []
        for url in url_df['url']:
            url_features_list.append(extract_url_features(url))
        
        url_features_df = pd.DataFrame(url_features_list)
        url_features_df['label'] = url_df['label'].values
        
        return url_features_df
    
    # Process text data
    if text_data:
        text_df = pd.concat(text_data, ignore_index=True)
        print(f"\nProcessing {len(text_df)} text samples...")
        
        # Extract features
        text_features_list = []
        for text in text_df['text']:
            text_features_list.append(extract_email_features(str(text)))
        
        text_features_df = pd.DataFrame(text_features_list)
        
        # Add TF-IDF features (top 100 words)
        print("Extracting TF-IDF features...")
        vectorizer = TfidfVectorizer(max_features=100, stop_words='english')
        tfidf_features = vectorizer.fit_transform(text_df['text'].astype(str))
        tfidf_df = pd.DataFrame(tfidf_features.toarray(), columns=[f'tfidf_{i}' for i in range(tfidf_features.shape[1])])
        
        text_features_df = pd.concat([text_features_df, tfidf_df], axis=1)
        text_features_df['label'] = text_df['label'].values
        
        # Save vectorizer
        model_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'trained_model')
        os.makedirs(model_dir, exist_ok=True)
        joblib.dump(vectorizer, os.path.join(model_dir, 'tfidf_vectorizer.pkl'))
        
        return text_features_df
    
    return None


def train_model(features_df):
    """Train the phishing detection model"""
    
    print(f"\nTraining model on {len(features_df)} samples...")
    print(f"Features: {len(features_df.columns) - 1}")
    
    # Separate features and labels
    X = features_df.drop('label', axis=1)
    y = features_df['label']
    
    print(f"Class distribution: Phishing={sum(y==1)}, Legitimate={sum(y==0)}")
    
    # Handle missing values
    X = X.fillna(0)
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    # Scale features
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    # Train Random Forest
    print("\nTraining Random Forest...")
    rf_model = RandomForestClassifier(
        n_estimators=200,
        max_depth=20,
        min_samples_split=5,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=-1
    )
    rf_model.fit(X_train_scaled, y_train)
    
    # Evaluate
    y_pred = rf_model.predict(X_test_scaled)
    y_proba = rf_model.predict_proba(X_test_scaled)[:, 1]
    
    print("\n" + "="*60)
    print("MODEL EVALUATION RESULTS")
    print("="*60)
    print(f"\nAccuracy: {accuracy_score(y_test, y_pred):.4f}")
    print(f"ROC-AUC Score: {roc_auc_score(y_test, y_proba):.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=['Legitimate', 'Phishing']))
    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, y_pred))
    
    # Feature importance
    feature_importance = pd.DataFrame({
        'feature': X.columns,
        'importance': rf_model.feature_importances_
    }).sort_values('importance', ascending=False)
    
    print("\nTop 10 Most Important Features:")
    print(feature_importance.head(10).to_string(index=False))
    
    # Save model and scaler
    print("\nSaving model...")
    model_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'trained_model')
    os.makedirs(model_dir, exist_ok=True)
    joblib.dump(rf_model, os.path.join(model_dir, 'phishing_model.pkl'))
    joblib.dump(scaler, os.path.join(model_dir, 'scaler.pkl'))
    joblib.dump(X.columns.tolist(), os.path.join(model_dir, 'feature_names.pkl'))
    
    print(f"✓ Model saved to {model_dir}/phishing_model.pkl")
    print(f"✓ Scaler saved to {model_dir}/scaler.pkl")
    print(f"✓ Feature names saved to {model_dir}/feature_names.pkl")
    
    return rf_model, scaler, X.columns.tolist()


if __name__ == '__main__':
    print("="*60)
    print("PHISHING DETECTION MODEL TRAINING")
    print("="*60)
    
    # Load all datasets
    base_path = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    data_list = load_datasets(base_path)
    
    if not data_list:
        print("\nError: No datasets could be loaded!")
        exit(1)
    
    # Prepare features
    features_df = prepare_features(data_list)
    
    if features_df is None or len(features_df) == 0:
        print("\nError: No features could be extracted!")
        exit(1)
    
    # Train model
    model, scaler, feature_names = train_model(features_df)
    
    print("\n" + "="*60)
    print("TRAINING COMPLETE!")
    print("="*60)
