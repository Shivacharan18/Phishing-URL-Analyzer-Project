import pandas as pd
import os
from urllib.parse import urlparse
import re 
from math import log
import joblib
import numpy as np
from flask import Flask, request, jsonify
from flask_cors import CORS
import warnings # <-- This is the only warning import you need

# --- CONFIGURATION ---
# Suppress the harmless UserWarning from scikit-learn
warnings.filterwarnings("ignore", category=UserWarning)
# Suppress the noisy error messages from the whois library
import logging
logging.getLogger('whois').setLevel(logging.CRITICAL)


# --- START: HELPER FUNCTIONS ---

def calculate_entropy(text):
    if not text: return 0
    import math
    prob = [float(text.count(c)) / len(text) for c in dict.fromkeys(list(text))]
    return -sum([p * math.log(p) / math.log(2.0) for p in prob])

def extract_features_instant(url):
    """
    An INSTANTANEOUS feature extractor for the API.
    It removes all network calls AND the slow tldextract library.
    """
    features = {}
    if not re.match(r'^https?:\/\/', url):
        url = "http://" + url
    
    try:
        parsed_url = urlparse(url)
        hostname = parsed_url.hostname if parsed_url.hostname else ''
    except:
        hostname = ''

    # --- SPEED FIX: Replace slow tldextract with a fast regex ---
    try:
        # This regex finds the last dot and the TLD
        tld_match = re.search(r'\.([a-zA-Z0-9-]{2,})$', hostname)
        tld = tld_match.group(1) if tld_match else ''
    except:
        tld = ''

    # --- FOCUSED & POWERFUL *LOCAL* FEATURE SET ---
    suspicious_tlds = {
        'top', 'xyz', 'club', 'buzz', 'vip', 'loan', 'work', 'gq', 'ga', 'ml', 'cf', 'tk',
        'online', 'site', 'live', 'info', 'icu', 'cn', 'ru', 'fit', 'support', 'stream'
    }
    features['is_suspicious_tld'] = 1 if tld in suspicious_tlds else 0
    features['url_length'] = len(url)
    features['hostname_entropy'] = calculate_entropy(hostname)
    features['use_of_ip'] = 1 if re.match(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', hostname or '') else 0
    
    # --- We intentionally SKIP the slow network features ---
    features['domain_age'] = np.nan
    features['has_login_form'] = np.nan
        
    return features
# --- END: HELPER FUNCTIONS ---


# --- API SETUP ---
app = Flask(__name__)
CORS(app) 

PIPELINE_FILE = 'phishing_detector_pipeline.joblib'
FEATURES_FILE = 'feature_columns.joblib'

try:
    pipeline = joblib.load(PIPELINE_FILE)
    feature_columns = joblib.load(FEATURES_FILE)
    print("--- Model and features loaded successfully. API is ready. ---")
except FileNotFoundError:
    print("--- FATAL ERROR: Model or feature file not found. ---")
    print("--- Please run the main training script first. ---")
    pipeline = None

@app.route('/predict', methods=['POST'])
def predict():
    if not pipeline:
        return jsonify({"error": "Model is not loaded"}), 500

    try:
        data = request.json
        if not data or 'url' not in data:
            return jsonify({"error": "No URL provided"}), 400

        url_to_check = data['url']
        
        # --- USE THE NEW *INSTANT* EXTRACTOR ---
        features_dict = extract_features_instant(url_to_check)
        features_df = pd.DataFrame([features_dict])[feature_columns]
        
        prediction = pipeline.predict(features_df)[0]
        probability = pipeline.predict_proba(features_df)[0]
        confidence = probability[prediction]
        result_text = "Phishing URL ⚠️" if prediction == 1 else "Legitimate URL ✅"
        is_phishing = bool(prediction == 1)

        return jsonify({
            "prediction_text": result_text,
            "confidence": f"{confidence:.2%}",
            "is_phishing": is_phishing
        })
        
    except Exception as e:
        print(f"Error during prediction: {e}")
        return jsonify({"error": "An error occurred during analysis."}), 500

if __name__ == '__main__':
    print("--- Starting Phishing Analyzer API server (INSTANT DEMO MODE) at http://127.0.0.1:5000 ---")
    app.run(host='127.0.0.1', port=5000)