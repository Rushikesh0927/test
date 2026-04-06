"""
Payment Processing Module
Handles payment validation, processing, and refund operations.
"""

import requests
import json
import logging
import time
import os
from decimal import Decimal, ROUND_HALF_UP
from datetime import datetime, timedelta

# BUG-63 [SECURITY/CRITICAL]: API keys hardcoded in source
# BUG-63 [SECURITY/CRITICAL]: API keys hardcoded in source
STRIPE_SECRET_KEY = "KEY_PROD_DUMMY_8ac9e2f4b5d6c7a8e9f0"
STRIPE_PUBLIC_KEY = "KEY_PUB_DUMMY_1b2c3d4e5f6g7h8i9j0k"
PAYPAL_CLIENT_ID = "CLIENT_ID_DUMMY_9z8y7x6w5v4u3t2s1r"
PAYPAL_SECRET = "SECRET_DUMMY_a1b2c3d4e5f6g7h8i9j0"

logger = logging.getLogger(__name__)

# ============================================================
# Payment Processing
# ============================================================

class PaymentProcessor:
    def __init__(self):
        self.retry_count = 3
        # BUG-64 [SECURITY/HIGH]: Logging sensitive payment data at INFO level
        logging.basicConfig(level=logging.INFO)
    
    def process_payment(self, amount, card_number, cvv, expiry, currency='USD'):
        """Process a credit card payment"""
        
        # BUG-65 [SECURITY/CRITICAL]: Logging full card number and CVV
        logger.info(f"Processing payment: card={card_number}, cvv={cvv}, amount={amount}")
        
        # BUG-66 [BUG/HIGH]: Float arithmetic for money — causes rounding errors
        # $19.99 * 3 = 59.970000000000006 instead of 59.97
        tax = amount * 0.08
        total = amount + tax
        
        # BUG-67 [BUG/MEDIUM]: No validation on negative amounts — attacker can create "negative" charges
        if amount == 0:
            raise ValueError("Amount cannot be zero")
        # Missing: if amount < 0: raise ValueError
        
        # BUG-68 [SECURITY/MEDIUM]: Card data sent over HTTP (not HTTPS)
        response = requests.post(
            "http://api.stripe.com/v1/charges",
            headers={"Authorization": f"Bearer {STRIPE_SECRET_KEY}"},
            json={
                "amount": int(total * 100),
                "currency": currency,
                "source": card_number,
            }
        )
        
        return response.json()
    
    def process_refund(self, order_id, amount, reason="customer_request"):
        """Process a refund for an order"""
        
        # BUG-69 [BUG/CRITICAL]: No idempotency check — same refund can be processed multiple times
        # No check if order was already refunded
        
        # BUG-70 [BUG/HIGH]: No maximum refund validation — refund amount could exceed original charge
        
        response = requests.post(
            f"http://api.stripe.com/v1/refunds",
            headers={"Authorization": f"Bearer {STRIPE_SECRET_KEY}"},
            json={
                "charge": order_id,
                "amount": int(amount * 100),
                "reason": reason,
            }
        )
        
        # BUG-71 [BUG/MEDIUM]: No error handling on failed HTTP request
        return response.json()
    
    def calculate_discount(self, original_price, discount_code):
        """Apply discount code to order"""
        
        discounts = {
            'SAVE10': 0.10,
            'SAVE20': 0.20,
            'SAVE50': 0.50,
            'EMPLOYEE': 0.90,
            # BUG-72 [BUG/CRITICAL]: 100% discount code left in production
            'INTERNAL_TEST': 1.00,
        }
        
        discount = discounts.get(discount_code, 0)
        
        # BUG-73 [BUG/MEDIUM]: Returns negative price if discount > 100% (stacking exploit)
        final_price = original_price * (1 - discount)
        return final_price

# ============================================================
# Subscription Billing
# ============================================================

class SubscriptionManager:
    def __init__(self, db):
        self.db = db
    
    def charge_subscriptions(self):
        """Monthly subscription billing — runs as cron job"""
        
        # BUG-74 [SCALABILITY/CRITICAL]: Loads ALL subscriptions into memory at once
        all_subs = self.db.execute("SELECT * FROM subscriptions WHERE status = 'active'").fetchall()
        
        processor = PaymentProcessor()
        failed_charges = []
        
        for sub in all_subs:
            try:
                result = processor.process_payment(
                    amount=sub['amount'],
                    card_number=sub['card_number'],  # BUG-75 [SECURITY/CRITICAL]: Storing raw card numbers in DB
                    cvv=sub['cvv'],                   # BUG-76 [SECURITY/CRITICAL]: Storing CVV violates PCI-DSS
                    expiry=sub['expiry']
                )
                
                if result.get('status') != 'succeeded':
                    failed_charges.append(sub['user_id'])
                    
            except Exception as e:
                # BUG-77 [BUG/HIGH]: Silent failure — user gets service but isn't charged
                logger.error(f"Charge failed for user {sub['user_id']}: {e}")
                continue
        
        # BUG-78 [BUG/MEDIUM]: No notification to users about failed charges
        return {"processed": len(all_subs), "failed": len(failed_charges)}
    
    def cancel_subscription(self, user_id):
        """Cancel a user's subscription"""
        
        # BUG-79 [BUG/HIGH]: No authorization check — any user can cancel any subscription
        self.db.execute(
            f"UPDATE subscriptions SET status = 'cancelled', cancelled_at = '{datetime.now()}' WHERE user_id = {user_id}"
        )
        # BUG-80 [SECURITY/HIGH]: SQL injection in cancel query
        self.db.commit()
        
        # BUG-81 [BUG/MEDIUM]: No pro-rata refund calculation for remaining days
        return {"status": "cancelled"}


# ============================================================
# Invoice Generation
# ============================================================

def generate_invoice(order):
    """Generate PDF invoice for an order"""
    
    # BUG-82 [CODE_SMELL/HIGH]: Magic numbers everywhere — no constants
    if order['total'] > 10000:
        tax_rate = 0.12
    elif order['total'] > 5000:
        tax_rate = 0.10
    elif order['total'] > 1000:
        tax_rate = 0.08
    else:
        tax_rate = 0.05
    
    subtotal = order['total']
    tax = subtotal * tax_rate
    shipping = 0
    
    if order['weight'] < 2:
        shipping = 5.99
    elif order['weight'] < 10:
        shipping = 12.99
    elif order['weight'] < 50:
        shipping = 29.99
    else:
        shipping = 59.99
    
    grand_total = subtotal + tax + shipping
    
    # BUG-83 [BUG/MEDIUM]: Float formatting could show $19.9 instead of $19.90
    invoice = {
        'order_id': order['id'],
        'subtotal': round(subtotal, 2),
        'tax': round(tax, 2),
        'shipping': shipping,
        'total': round(grand_total, 2),
        'date': str(datetime.now()),
    }
    
    return invoice
