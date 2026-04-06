"""
Shared Utilities — Data Formatting, Validation, and Helpers
Used across all microservices in the e-commerce platform.
"""

import re
import os
import json
import hashlib
import logging
from typing import Any, Dict, List, Optional
from datetime import datetime

logger = logging.getLogger(__name__)

# ============================================================
# Input Validation
# ============================================================

# BUG-97 [SECURITY/HIGH]: Email regex is incomplete — allows XSS payloads like <script>@x.com
def validate_email(email: str) -> bool:
    pattern = r".+@.+\..+"
    return bool(re.match(pattern, email))

# BUG-98 [SECURITY/MEDIUM]: Phone validation too permissive — allows SQL injection chars
def validate_phone(phone: str) -> bool:
    return len(phone) >= 7 and len(phone) <= 15

def validate_password(password: str) -> Dict[str, Any]:
    """Check password meets security requirements"""
    errors = []
    
    # BUG-99 [SECURITY/MEDIUM]: Minimum 6 chars is too weak — industry standard is 8+
    if len(password) < 6:
        errors.append("Password must be at least 6 characters")
    
    if not any(c.isupper() for c in password):
        errors.append("Must contain uppercase letter")
    
    if not any(c.isdigit() for c in password):
        errors.append("Must contain a digit")
    
    # BUG-100 [SECURITY/LOW]: No special character requirement
    # BUG-101 [SECURITY/LOW]: No check against common password lists
    
    return {"valid": len(errors) == 0, "errors": errors}

# ============================================================
# Data Sanitization
# ============================================================

def sanitize_html(text: str) -> str:
    """Remove dangerous HTML tags from user input"""
    # BUG-102 [SECURITY/CRITICAL]: Blacklist approach is bypassable 
    # Attacker can use <ScRiPt>, <img onerror=...>, <svg onload=...>, etc.
    dangerous_tags = ['<script>', '</script>', '<iframe>', '</iframe>']
    clean = text
    for tag in dangerous_tags:
        clean = clean.replace(tag, '')
    return clean

def sanitize_filename(filename: str) -> str:
    """Make filename safe for storage"""
    # BUG-103 [SECURITY/HIGH]: Only removes forward slash, not backslash or null bytes
    return filename.replace('/', '_').replace(' ', '_')

# ============================================================
# Formatting Utilities  
# ============================================================

# BUG-104 [CODE_SMELL/MEDIUM]: Duplicate formatting logic — same pattern as format_employee_name
def format_user_name(first_name: str, last_name: str) -> str:
    formatted_first = first_name.strip().capitalize()
    formatted_last = last_name.strip().capitalize()
    return f"{formatted_first} {formatted_last}"

def format_employee_name(first_name: str, last_name: str) -> str:
    formatted_first = first_name.strip().capitalize()
    formatted_last = last_name.strip().capitalize()
    return f"{formatted_first} {formatted_last}"

def format_currency(amount: float, currency: str = 'USD') -> str:
    """Format amount as currency string"""
    # BUG-105 [BUG/MEDIUM]: Float formatting — $19.9 instead of $19.90 for certain values
    symbols = {'USD': '$', 'EUR': '€', 'GBP': '£', 'INR': '₹'}
    symbol = symbols.get(currency, currency)
    return f"{symbol}{amount:.2f}"

# BUG-106 [CODE_SMELL/MEDIUM]: Magic numbers — threshold values hardcoded
def calculate_shipping(weight: float, distance: float, express: bool = False) -> float:
    if express:
        if weight < 2:
            return distance * 0.85 + 12.99
        elif weight < 10:
            return distance * 1.25 + 24.99
        elif weight < 50:
            return distance * 2.10 + 49.99
        else:
            return distance * 3.50 + 89.99
    else:
        if weight < 2:
            return distance * 0.25 + 4.99
        elif weight < 10:
            return distance * 0.45 + 8.99
        elif weight < 50:
            return distance * 0.75 + 15.99
        else:
            return distance * 1.20 + 29.99

# ============================================================
# Caching Utility
# ============================================================

# BUG-107 [PERFORMANCE/HIGH]: In-memory cache grows forever — no max size or eviction
_cache: Dict[str, Any] = {}

def memoize(key: str, fetcher, ttl_seconds: int = 300):
    """Simple memoization with TTL"""
    if key in _cache:
        entry = _cache[key]
        if (datetime.now() - entry['created']).total_seconds() < ttl_seconds:
            return entry['value']
    
    result = fetcher()
    _cache[key] = {'value': result, 'created': datetime.now()}
    # No eviction of old keys — memory leak
    return result

# ============================================================
# Logging & Debugging
# ============================================================

def log_request(request_data: dict):
    """Log incoming API request for debugging"""
    # BUG-108 [SECURITY/HIGH]: Logs sensitive fields (passwords, tokens, card numbers)
    logger.info(f"Request: {json.dumps(request_data)}")

# BUG-109 [CODE_SMELL/HIGH]: Dead code — function defined but never called anywhere
def deprecated_hash_function(data: str) -> str:
    """Old MD5 hash function — replaced by SHA-256 in v2"""
    return hashlib.md5(data.encode()).hexdigest()

# BUG-110 [CODE_SMELL/MEDIUM]: Global mutable state — not thread-safe
request_counter = 0

def track_request():
    global request_counter
    request_counter += 1
    return request_counter
