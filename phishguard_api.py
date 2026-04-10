"""
PhishGuard AI — Production Flask API
======================================
Uses your trained .pkl files + rule engine to fix edge cases.

HOW TO RUN (on your laptop):
  1. pip install flask flask-cors scikit-learn==1.6.1
  2. Put this file in same folder as your .pkl files
  3. python phishguard_api.py
  4. Open index.html in browser

IMPORTANT: Use scikit-learn==1.6.1 (same version you trained on)
  pip install scikit-learn==1.6.1
"""

from flask import Flask, request, jsonify, make_response, send_from_directory
from flask_cors import CORS
import pickle, re, os, warnings
warnings.filterwarnings('ignore')

app = Flask(__name__)
app.config['SEND_FILE_MAX_AGE_DEFAULT'] = 0
app.config['TEMPLATES_AUTO_RELOAD'] = True
CORS(app)

# ── LOAD MODEL ────────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PUBLIC_DIR = os.path.join(BASE_DIR, 'public')

def load_model():
    # Try multiple filename patterns (handles renamed files)
    model_names = [
        'phishguard_model.pkl',
        '1775829603798_phishguard_model.pkl',
        'model.pkl'
    ]
    vec_names = [
        'vectorizer.pkl',
        '1775829603799_vectorizer.pkl',
        'vec.pkl'
    ]
    model, vec = None, None
    for name in model_names:
        path = os.path.join(BASE_DIR, name)
        if os.path.exists(path):
            with open(path, 'rb') as f:
                model = pickle.load(f)
            print(f"[OK] Model loaded: {name}")
            break
    for name in vec_names:
        path = os.path.join(BASE_DIR, name)
        if os.path.exists(path):
            with open(path, 'rb') as f:
                vec = pickle.load(f)
            print(f"[OK] Vectorizer loaded: {name}")
            break
    if model is None:
        raise FileNotFoundError("Model pkl not found! Put phishguard_model.pkl in same folder.")
    return model, vec

model, vec = load_model()

# ── TEXT PREPROCESSOR ─────────────────────────────────────────────────────────
def preprocess(text):
    """Same preprocessing used during training — MUST match exactly."""
    text = str(text).lower()
    text = re.sub(r'http[s]?://\S+', ' URLTOKEN ', text)
    text = re.sub(r'bit\.ly/\S+|tinyurl\S+', ' URLTOKEN ', text)
    text = re.sub(r'\b[6-9]\d{9}\b', ' PHONETOKEN ', text)
    text = re.sub(r'rs\.?\s*[\d,]+', ' AMOUNTTOKEN ', text, flags=re.IGNORECASE)
    text = re.sub(r'[^a-z0-9\s]', ' ', text)
    return re.sub(r'\s+', ' ', text).strip()

# ── RULE ENGINE ───────────────────────────────────────────────────────────────
# Each rule: (pattern, weight, reason, is_safe_signal)
# is_safe_signal=True means it REDUCES score (legit SMS indicator)

RULES = [
    # ── HIGH CONFIDENCE PHISHING (weight 50+) ──
    {
        'name': 'suspicious_url',
        'pattern': r'http[s]?://(?!.*(?:sbi\.co\.in|hdfcbank\.com|icicibank\.com|'
                   r'amazon\.in|flipkart\.com|google\.com|irctc\.co\.in|'
                   r'swiggy\.com|zomato\.com|paytm\.com|yesbank\.in|'
                   r'axisbank\.com|makemytrip\.com|indigo\.in|bescom\.org|'
                   r'passportindia\.gov\.in|cybercrime\.gov\.in))\S+',
        'weight': 60,
        'reason': 'Contains a suspicious or unrecognized URL',
        'safe': False
    },
    {
        'name': 'url_shortener',
        'pattern': r'bit\.ly|tinyurl|goo\.gl|short\.link|tiny\.cc',
        'weight': 50,
        'reason': 'Uses a URL shortener to hide the real destination',
        'safe': False
    },
    {
        'name': 'suspicious_tld',
        'pattern': r'\.xyz[\s/"\'\.]|\.xyz$|\.online[\s/"\']|\.online$|'
                   r'\.club[\s/"\']|\.club$|\.tk[\s/"\']|\.ml[\s/"\']',
        'weight': 45,
        'reason': 'Uses a suspicious website domain extension (.xyz, .online, .club)',
        'safe': False
    },
    {
        'name': 'otp_share_request',
        # Only fires when ASKING to share OTP — NOT when warning "do not share"
        'pattern': r'\b(share your otp|send (the |your |)otp|provide (the |your |)otp'
                   r'|otp.*send|reply.*otp|give.*otp|enter.*otp.*here'
                   r'|confirm.*otp.*to)\b',
        'weight': 80,
        'reason': 'Asks you to share your OTP — no real bank ever requests this',
        'safe': False
    },
    {
        'name': 'sensitive_info_request',
        'pattern': r'\b(share.*aadhaar|send.*aadhaar|provide.*account.*(number|no)|'
                   r'confirm.*pin|enter.*password|share.*pan|cvv|card.*number.*verify)\b',
        'weight': 65,
        'reason': 'Requests sensitive personal or financial information',
        'safe': False
    },
    {
        'name': 'prize_lottery',
        'pattern': r'\b(you (have |)won|congratulations.*won|won.*lottery|'
                   r'kbc.*lottery|lottery.*winner|lucky draw.*won|'
                   r'won.*lucky draw|claim.*prize.*call|selected.*lucky.*winner)\b',
        'weight': 65,
        'reason': 'Fake prize or lottery claim — a classic fraud tactic',
        'safe': False
    },
    {
        'name': 'bank_impersonation_with_action',
        'pattern': r'\b(sbi|hdfc|icici|axis|pnb|kotak|yes bank|idbi|paytm)\b'
                   r'.*\b(suspend|block|kyc.*update|verify.*account|click|http|expire)\b',
        'weight': 45,
        'reason': 'Impersonates a bank to steal your credentials',
        'safe': False
    },
    {
        'name': 'govt_impersonation',
        'pattern': r'\b(income.?tax.*refund.*http|epfo.*withdraw.*http|'
                   r'aadhaar.*expir|pm.*relief.*fund|police.*warrant.*pay|'
                   r'gst.*notice.*http|echallan.*pay.*http)\b',
        'weight': 50,
        'reason': 'Impersonates a government authority to create fear',
        'safe': False
    },
    {
        'name': 'urgency_with_link',
        'pattern': r'\b(urgent|immediately|suspend|block|expire|deactivat|within \d+ hour|'
                   r'act now|today only|last chance|verify now)\b.*'
                   r'(http|call \d{10}|whatsapp \d{10})',
        'weight': 35,
        'reason': 'Combines urgency with a suspicious link or number',
        'safe': False
    },
    {
        'name': 'financial_bait',
        'pattern': r'\b(earn rs|rs.*free.*click|free.*rs.*http|double your money|'
                   r'guaranteed return|invest.*earn.*daily|work from home.*rs.*per|'
                   r'per day.*rs|rs.*per hour)\b',
        'weight': 40,
        'reason': 'Promises unrealistic financial returns',
        'safe': False
    },

    # ── SAFE SIGNALS (reduce score) ──
    {
        'name': 'otp_do_not_share',
        # Legitimate OTP messages always say "do not share"
        'pattern': r'\b(do not share|never share|don\'?t share).{0,30}otp\b|'
                   r'\botp.{0,30}(do not share|never share|don\'?t share)\b',
        'weight': -35,
        'reason': 'Legitimate OTP warning (do not share)',
        'safe': True
    },
    {
        'name': 'legit_bank_format',
        # Real bank SMS: has account masking (XX1234), balance, and bank name at end
        'pattern': r'\b(a/c|a\/c|account).{0,10}(xx|XX)\d{3,6}.{0,50}'
                   r'(balance|bal).{0,20}(rs|inr).{0,20}-\s*(sbi|hdfc|icici|axis|kotak|pnb)',
        'weight': -40,
        'reason': 'Matches legitimate bank transaction SMS format',
        'safe': True
    },
    {
        'name': 'delivery_confirmation',
        # Real delivery: has order number, estimated time, known brand
        'pattern': r'\b(order.{0,15}#|order.{0,15}no|booking.{0,10}id).{0,30}'
                   r'(deliver|dispatch|confirm|ship)',
        'weight': -20,
        'reason': 'Matches legitimate order/delivery confirmation format',
        'safe': True
    },
    {
        'name': 'salary_credit',
        'pattern': r'\bsalary\b.{0,30}\bcredit',
        'weight': -25,
        'reason': 'Matches legitimate salary credit notification',
        'safe': True
    },
]

def run_rules(message):
    """Run all rules, return total adjustment and triggered rules."""
    total = 0
    triggered = []
    for rule in RULES:
        if re.search(rule['pattern'], message, re.IGNORECASE | re.DOTALL):
            total += rule['weight']
            triggered.append({
                'name': rule['name'],
                'weight': rule['weight'],
                'reason': rule['reason'],
                'safe': rule['safe']
            })
    return total, triggered

# ── RISKY WORD EXTRACTOR ──────────────────────────────────────────────────────
def get_risky_words(message, top_n=5):
    """Find which words contributed most to the spam prediction."""
    try:
        # Get vectorizer from pipeline or standalone
        if hasattr(model, 'named_steps'):
            tfidf = model.named_steps['tfidf']
            clf = model.named_steps['clf']
        else:
            tfidf = vec
            clf = model

        feature_names = tfidf.get_feature_names_out()
        spam_coefs = clf.coef_[0]
        clean = preprocess(message)
        msg_vec = tfidf.transform([clean])
        active = msg_vec.nonzero()[1]

        word_scores = []
        for idx in active:
            word = feature_names[idx]
            if len(word) < 2:
                continue
            score = float(msg_vec[0, idx] * spam_coefs[idx])
            if score > 0:
                word_scores.append((word, score))

        word_scores.sort(key=lambda x: x[1], reverse=True)
        return [w for w, s in word_scores[:top_n]]
    except Exception:
        return []

# ── PLAIN ENGLISH EXPLANATION ─────────────────────────────────────────────────
def generate_explanation(label, score, triggered_rules, risky_words, message):
    phishing_reasons = [r['reason'] for r in triggered_rules if not r['safe']]
    word_str = ', '.join(f'"{w}"' for w in risky_words[:3]) if risky_words else None

    if label == 'PHISHING':
        reason_part = f"It {phishing_reasons[0].lower()}" if phishing_reasons else \
                      "It uses multiple patterns common in phishing attacks"
        word_part = f" Suspicious patterns like {word_str} are strong fraud indicators." \
                    if word_str else ""
        return (f"This message is very likely a scam (risk score: {score}/100). "
                f"{reason_part}.{word_part} "
                f"Do NOT click any links, share any OTP, or provide personal information.")

    elif label == 'SUSPICIOUS':
        reason_part = f"{phishing_reasons[0]}" if phishing_reasons else \
                      "Some unusual language patterns were detected"
        return (f"This message has some suspicious elements (risk score: {score}/100). "
                f"{reason_part}. It may be harmless, but proceed with caution. "
                f"Verify through official channels before taking any action.")
    else:
        return (f"This message appears to be safe (risk score: {score}/100). "
                f"No major phishing patterns were detected. "
                f"As always, never share OTPs, passwords, or personal info with anyone.")

def get_action(label):
    return {
        'PHISHING':   'Delete this message immediately. Do NOT click any links or call numbers in it. Report the scam at cybercrime.gov.in',
        'SUSPICIOUS': 'Do not click any links. Call the organization directly on their official number to verify.',
        'SAFE':       'This message appears safe. Stay alert — always verify before acting on any financial request.',
    }[label]

# ── CORE PREDICTOR ────────────────────────────────────────────────────────────
def predict(message):
    # Step 1: ML model score
    clean = preprocess(message)
    if hasattr(model, 'named_steps'):
        ml_prob = model.predict_proba([clean])[0][1]
    else:
        ml_prob = model.predict_proba(vec.transform([clean]))[0][1]
    ml_score = round(ml_prob * 100)

    # Step 2: Rule engine adjustment
    rule_adjustment, triggered = run_rules(message)
    rule_adjustment = max(-60, min(rule_adjustment, 100))  # cap adjustment

    # Step 3: Combine
    # Positive rules = phishing signals → boost score
    # Negative rules = safe signals → reduce score
    phishing_boost = max(0, rule_adjustment)
    safe_reduction = abs(min(0, rule_adjustment))

    if phishing_boost >= 60:
        # Very strong explicit signal (OTP request, multiple URL flags) — rule dominates hard
        combined = round(ml_score * 0.20 + phishing_boost * 0.80)
    elif phishing_boost >= 50:
        # Strong explicit phishing signal — rule dominates
        combined = round(ml_score * 0.30 + phishing_boost * 0.70)
    elif phishing_boost >= 30 and ml_score >= 50:
        # ML and rules both agree suspicious
        combined = round(ml_score * 0.45 + phishing_boost * 0.55)
    elif phishing_boost >= 30:
        # Rules say suspicious, ML unsure
        combined = round(ml_score * 0.55 + phishing_boost * 0.45)
    else:
        # No strong phishing rules — trust ML
        combined = round(ml_score * 0.90 + phishing_boost * 0.10)

    # Apply safe signal reduction
    combined = max(0, combined - safe_reduction)
    combined = min(combined, 99)

    # Step 4: Classify
    label = 'PHISHING' if combined >= 70 else 'SUSPICIOUS' if combined >= 40 else 'SAFE'
    color = 'red' if label == 'PHISHING' else 'amber' if label == 'SUSPICIOUS' else 'green'

    # Step 5: Risky words
    risky_words = get_risky_words(message)

    # Step 6: Explanation and action
    explanation = generate_explanation(label, combined, triggered, risky_words, message)
    action = get_action(label)

    return {
        'label':           label,
        'score':           combined,
        'color':           color,
        'ml_score':        ml_score,
        'rule_adjustment': rule_adjustment,
        'risky_words':     risky_words,
        'reasons':         [r['reason'] for r in triggered if not r['safe']],
        'triggered_rules': [r['name'] for r in triggered],
        'explanation':     explanation,
        'action':          action,
    }

# ── ROUTES ────────────────────────────────────────────────────────────────────
@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'ok', 'model': 'PhishGuard v1.0', 'engine': 'ML + Rules'})

def serve_index():
    index_path = os.path.join(PUBLIC_DIR, 'index.html')
    with open(index_path, 'r', encoding='utf-8') as f:
        html = f.read()

    response = make_response(html)
    response.headers['Content-Type'] = 'text/html; charset=utf-8'
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '0'
    return response

def serve_asset(filename, directory=PUBLIC_DIR, mimetype=None):
    response = send_from_directory(directory, filename, mimetype=mimetype, conditional=False)
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '0'
    return response

@app.route('/', methods=['GET'])
@app.route('/index.html', methods=['GET'])
def home():
    return serve_index()

@app.route('/manifest.webmanifest', methods=['GET'])
def manifest():
    return serve_asset('manifest.webmanifest', mimetype='application/manifest+json')

@app.route('/sw.js', methods=['GET'])
def service_worker():
    response = serve_asset('sw.js', mimetype='application/javascript')
    response.headers['Service-Worker-Allowed'] = '/'
    return response

@app.route('/favicon.svg', methods=['GET'])
def favicon():
    icon_dir = os.path.join(PUBLIC_DIR, 'icons')
    return serve_asset('favicon.svg', directory=icon_dir, mimetype='image/svg+xml')

@app.route('/icons/<path:filename>', methods=['GET'])
def icons(filename):
    icon_dir = os.path.join(PUBLIC_DIR, 'icons')
    return serve_asset(filename, directory=icon_dir)

@app.route('/predict', methods=['POST'])
def predict_route():
    try:
        data = request.get_json()
        if not data or 'message' not in data:
            return jsonify({'error': "Missing 'message' field"}), 400
        message = str(data['message']).strip()
        if len(message) < 3:
            return jsonify({'error': 'Message too short'}), 400
        if len(message) > 5000:
            return jsonify({'error': 'Message too long (max 5000 chars)'}), 400
        return jsonify(predict(message)), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/demo-cases', methods=['GET'])
def demo_cases():
    cases = [
        {'title': 'Bank Phishing',    'message': 'URGENT: Your SBI account has been suspended due to suspicious activity. Verify immediately at http://sbi-secure.xyz or your account will be permanently blocked within 24 hours.'},
        {'title': 'Lottery Scam',     'message': 'Congratulations! You have been selected as the lucky winner of Rs.25 Lakh in KBC Lottery 2024. Call 9988776655 or WhatsApp to claim your prize. Ref: KBC-2024-WIN'},
        {'title': 'Legit Bank SMS',   'message': 'HDFC Bank: Rs.2,500.00 debited from your a/c XX1234 on 15-Jan-24 at Amazon. Available bal: Rs.18,450.00. If not done by you, call 1800-XXX-XXXX. -HDFC Bank'},
        {'title': 'OTP Fraud',        'message': 'Dear Customer, your Paytm wallet will be blocked. To avoid disruption, share your OTP with our verification team. Our executive will call you shortly. Do not ignore.'},
        {'title': 'Delivery Scam',    'message': 'Your Amazon package could not be delivered. Reschedule and pay Rs.29 handling fee at: http://amzn-delivery-rescheduled.xyz. Valid for 24 hours only.'},
        {'title': 'Normal SMS',       'message': 'Hey, are you coming to college tomorrow for the AI presentation? Let me know so I can save a seat for you.'},
    ]
    return jsonify(cases), 200

# ── START ─────────────────────────────────────────────────────────────────────
if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    print('\n' + '='*50)
    print('  PHISHGUARD API - READY')
    print('='*50)
    print(f'  http://localhost:{port}/health')
    print(f'  http://localhost:{port}/predict  [POST]')
    print('  Ctrl+C to stop')
    print('='*50 + '\n')
    app.run(debug=False, host='0.0.0.0', port=port)
