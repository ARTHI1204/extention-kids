import re
import numpy as np
from urllib.parse import urlparse
from collections import Counter


def extract_url_features(url: str) -> dict:
    """Extract features from a URL - matches training script features"""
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
    
    # Additional helper features for backwards compatibility
    features['length'] = features['url_length']
    features['has_at'] = features['num_ats'] > 0
    features['has_dash'] = features['num_hyphens'] > 0
    features['dots'] = features['num_dots']
    
    return features


def analyze_html_heuristics(html: str) -> dict:
    out = {}
    # naive checks
    out['has_login_form'] = bool(re.search(r"<form[^>]+(login|password|email)[^>]*>", html, re.I))
    out['iframes'] = bool(re.search(r"<iframe", html, re.I))
    out['suspicious_javascript'] = bool(re.search(r"eval\(|document\.write\(|unescape\(|atob\(", html, re.I))
    # count external links
    links = re.findall(r'href=["\']?([^"\' >]+)', html, re.I)
    ext_links = [l for l in links if l.startswith('http')]
    out['many_external_links'] = len(ext_links) > 10
    # short visible text (very small pages often phishing clones)
    text = re.sub(r'<[^>]+>', '', html)
    out['short_text'] = len(text) < 200
    return out
