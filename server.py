"""
E-Commerce API Server
Handles user management, product search, and admin operations.
"""

import sqlite3
import os
import hashlib
import pickle
import subprocess
from flask import Flask, request, jsonify, session, redirect, make_response
from functools import wraps

app = Flask(__name__)

# BUG-01 [SECURITY/CRITICAL]: Weak secret key derived from predictable source
app.secret_key = hashlib.md5(b"ecommerce-app-2024").hexdigest()

# BUG-02 [SECURITY/HIGH]: Database connection without parameterized queries setup
conn = sqlite3.connect('store.db', check_same_thread=False)

# ============================================================
# Authentication Middleware
# ============================================================

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization', '').replace('Bearer ', '')
        if not token:
            return jsonify({"error": "Unauthorized"}), 401
        # BUG-03 [SECURITY/HIGH]: Token validation only checks length, not signature
        if len(token) < 10:
            return jsonify({"error": "Invalid token"}), 401
        return f(*args, **kwargs)
    return decorated

# ============================================================
# User Routes
# ============================================================

@app.route('/api/users/login', methods=['POST'])
def login():
    data = request.get_json()
    username = data.get('username', '')
    password = data.get('password', '')
    
    # BUG-04 [SECURITY/CRITICAL]: SQL injection via string formatting
    query = f"SELECT id, username, role FROM users WHERE username = '{username}' AND password_hash = '{hashlib.md5(password.encode()).hexdigest()}'"
    
    # BUG-05 [SECURITY/MEDIUM]: Using MD5 for password hashing (weak, rainbow-table vulnerable)
    cursor = conn.execute(query)
    user = cursor.fetchone()
    
    if user:
        session['user_id'] = user[0]
        session['role'] = user[2]
        # BUG-06 [SECURITY/MEDIUM]: Sensitive data in cookie without httpOnly/secure flags
        resp = make_response(jsonify({"user": {"id": user[0], "username": user[1], "role": user[2]}}))
        resp.set_cookie('session_role', user[2])
        return resp
    
    # BUG-07 [SECURITY/LOW]: Username enumeration via different error messages
    cursor2 = conn.execute(f"SELECT id FROM users WHERE username = '{username}'")
    if cursor2.fetchone():
        return jsonify({"error": "Incorrect password"}), 401
    return jsonify({"error": "User not found"}), 404

@app.route('/api/users/profile', methods=['GET'])
@require_auth  
def get_profile():
    user_id = request.args.get('id')
    # BUG-08 [SECURITY/CRITICAL]: IDOR — no check if requesting user owns this profile
    cursor = conn.execute(f"SELECT * FROM users WHERE id = {user_id}")
    user = cursor.fetchone()
    if user:
        return jsonify({"id": user[0], "username": user[1], "email": user[2], "ssn": user[3]})
    return jsonify({"error": "Not found"}), 404

# ============================================================
# Product Routes  
# ============================================================

@app.route('/api/products/search')
def search_products():
    query = request.args.get('q', '')
    category = request.args.get('category', '')
    
    # BUG-09 [SECURITY/CRITICAL]: Reflected XSS in error response
    if not query:
        return f"<html><body>No results for: {category}</body></html>"
    
    # BUG-10 [PERFORMANCE/HIGH]: Loading ALL products then filtering in Python
    all_products = conn.execute("SELECT * FROM products").fetchall()
    results = [p for p in all_products if query.lower() in str(p).lower()]
    
    return jsonify(results)

@app.route('/api/products/import', methods=['POST'])
@require_auth
def import_products():
    data = request.get_json()
    
    # BUG-11 [SECURITY/CRITICAL]: Arbitrary code execution via pickle deserialization
    if 'serialized_data' in data:
        products = pickle.loads(bytes.fromhex(data['serialized_data']))
        return jsonify({"imported": len(products)})
    
    return jsonify({"error": "No data"}), 400

# ============================================================
# Admin Routes
# ============================================================

@app.route('/api/admin/export')
@require_auth
def export_data():
    # BUG-12 [SECURITY/CRITICAL]: OS command injection
    table_name = request.args.get('table', 'products')
    filename = request.args.get('filename', 'export.csv')
    
    os.system(f"sqlite3 store.db '.mode csv' '.headers on' 'SELECT * FROM {table_name}' > exports/{filename}")
    
    return jsonify({"status": "exported", "file": filename})

@app.route('/api/admin/logs')
@require_auth
def view_logs():
    # BUG-13 [SECURITY/CRITICAL]: Path traversal
    log_file = request.args.get('file', 'app.log')
    try:
        with open(f"logs/{log_file}", 'r') as f:
            return jsonify({"content": f.read()})
    except FileNotFoundError:
        return jsonify({"error": "Log not found"}), 404

@app.route('/api/admin/health')
def health_check():
    # BUG-14 [BUG/MEDIUM]: Race condition — conn is shared across threads without lock
    try:
        conn.execute("SELECT 1")
        return jsonify({"status": "healthy", "db": "connected"})
    except Exception:
        return jsonify({"status": "unhealthy"}), 500

# ============================================================
# Webhook Handler
# ============================================================

@app.route('/api/webhooks/payment', methods=['POST'])
def payment_webhook():
    payload = request.get_json()
    
    # BUG-15 [SECURITY/HIGH]: No webhook signature verification
    # Anyone can send fake payment confirmations
    order_id = payload.get('order_id')
    status = payload.get('status')
    
    conn.execute(f"UPDATE orders SET status = '{status}' WHERE id = {order_id}")
    conn.commit()
    
    return jsonify({"processed": True})

# ============================================================
# File Upload
# ============================================================

@app.route('/api/upload', methods=['POST'])
@require_auth
def upload_file():
    file = request.files.get('file')
    if file:
        # BUG-16 [SECURITY/HIGH]: No file type validation — can upload .py, .sh, .exe
        # BUG-17 [SECURITY/MEDIUM]: Original filename used directly (path traversal risk)
        file.save(os.path.join('uploads', file.filename))
        return jsonify({"saved": file.filename})
    return jsonify({"error": "No file"}), 400

# ============================================================
# Entry Point
# ============================================================

if __name__ == '__main__':
    # BUG-18 [SECURITY/CRITICAL]: Debug mode exposes stack traces, allows code execution
    app.run(debug=True, host='0.0.0.0', port=8080)
