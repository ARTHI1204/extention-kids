import re
import math
import os
import joblib
import gzip
import numpy as np
from .utils import extract_url_features, analyze_html_heuristics


class PhishingModel:
    """ML-based phishing detection model using trained Random Forest classifier"""
    
    def __init__(self):
        # Load the trained model from backend folder
        model_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)))
        
        try:
            # Try loading compressed files first (.pkl.gz), then fall back to .pkl
            model_file = os.path.join(model_dir, 'phishing_model.pkl.gz')
            scaler_file = os.path.join(model_dir, 'scaler.pkl.gz')
            features_file = os.path.join(model_dir, 'feature_names.pkl.gz')
            
            if os.path.exists(model_file):
                with gzip.open(model_file, 'rb') as f:
                    self.model = joblib.load(f)
                with gzip.open(scaler_file, 'rb') as f:
                    self.scaler = joblib.load(f)
                with gzip.open(features_file, 'rb') as f:
                    self.feature_names = joblib.load(f)
            else:
                # Fall back to uncompressed files
                self.model = joblib.load(os.path.join(model_dir, 'phishing_model.pkl'))
                self.scaler = joblib.load(os.path.join(model_dir, 'scaler.pkl'))
                self.feature_names = joblib.load(os.path.join(model_dir, 'feature_names.pkl'))
            
            self.use_ml = True
            print("✓ Loaded trained ML model successfully")
        except Exception as e:
            print(f"Warning: Could not load ML model ({e}), falling back to heuristics")
            self.use_ml = False
            self.heuristic_rules = [
                ('has_ip', 0.35),
                ('long_url', 0.2),
                ('suspicious_tld', 0.25),
                ('multiple_dots', 0.15),
                ('has_at', 0.2),
            ]

    def predict_url(self, url: str) -> float:
        """Predict phishing probability for a URL"""
        
        if self.use_ml:
            return self._predict_url_ml(url)
        else:
            return self._predict_url_heuristic(url)
    
    def _predict_url_ml(self, url: str) -> float:
        """ML-based prediction"""
        feats = extract_url_features(url)
        
        # Create feature vector matching training features
        feature_vector = []
        for fname in self.feature_names:
            feature_vector.append(feats.get(fname, 0))
        
        # Scale and predict
        X = np.array(feature_vector).reshape(1, -1)
        X_scaled = self.scaler.transform(X)
        
        # Get probability of phishing class
        proba = self.model.predict_proba(X_scaled)[0][1]
        
        print(f"URL: {url}")
        print(f"ML Model prediction: {proba:.3f}")
        
        return float(proba)
    
    def _predict_url_heuristic(self, url: str) -> float:
        """Fallback heuristic-based prediction"""
        feats = extract_url_features(url)
        score = 0.0
        
        print(f"URL: {url}")
        print(f"Features: {feats}")
        
        if feats.get('has_ip'):
            score += 0.35
            print("  + IP address detected: +0.35")
        
        if feats.get('url_length', 0) > 60:
            score += 0.2
            print(f"  + Long URL (len={feats.get('url_length')}): +0.2")
        
        if feats.get('suspicious_tld'):
            score += 0.25
            print(f"  + Suspicious TLD: +0.25")
        
        if feats.get('subdomain_count', 0) > 3:
            score += 0.15
            print(f"  + Many subdomains: +0.15")
        
        if feats.get('has_at'):
            score += 0.2
            print("  + @ symbol in URL: +0.2")
        
        if not feats.get('is_https'):
            score += 0.15
            print("  + Non-HTTPS: +0.15")
        
        if feats.get('has_dash'):
            score += 0.05
            print("  + Has dash in domain: +0.05")
        
        print(f"Final score: {score}")
        return min(1.0, score)

    def predict_html(self, html: str) -> float:
        heur = analyze_html_heuristics(html)
        score = 0.0
        # combine heuristics
        if heur.get('has_login_form'):
            score += 0.25
        if heur.get('many_external_links'):
            score += 0.2
        if heur.get('iframes'):
            score += 0.15
        if heur.get('suspicious_javascript'):
            score += 0.2
        if heur.get('short_text'):
            score += 0.15

        return min(1.0, score)
