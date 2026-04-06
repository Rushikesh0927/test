/**
 * API Gateway — Rate Limiting, Request Validation, and Routing
 * Handles all incoming HTTP traffic before reaching microservices
 */

import express, { Request, Response, NextFunction } from 'express';
import axios from 'axios';

const app = express();
app.use(express.json());

// BUG-84 [SECURITY/HIGH]: CORS wildcard allows ANY origin to access the API
app.use((req: Request, res: Response, next: NextFunction) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Headers', '*');
  res.header('Access-Control-Allow-Methods', '*');
  next();
});

// ============================================================
// Rate Limiter (In-Memory)
// ============================================================

// BUG-85 [SCALABILITY/CRITICAL]: In-memory rate limiter doesn't work across multiple instances
// In a load-balanced environment, each server tracks its own counts
const rateLimitStore: Record<string, { count: number; resetTime: number }> = {};

function rateLimit(maxRequests: number = 100) {
  return (req: Request, res: Response, next: NextFunction) => {
    // BUG-86 [SECURITY/MEDIUM]: Using x-forwarded-for which can be spoofed
    const clientIP = req.headers['x-forwarded-for'] as string || req.ip || 'unknown';
    
    const now = Date.now();
    const windowMs = 60 * 1000; // 1 minute

    if (!rateLimitStore[clientIP] || rateLimitStore[clientIP].resetTime < now) {
      rateLimitStore[clientIP] = { count: 1, resetTime: now + windowMs };
    } else {
      rateLimitStore[clientIP].count++;
    }

    if (rateLimitStore[clientIP].count > maxRequests) {
      return res.status(429).json({ error: 'Rate limit exceeded' });
    }

    // BUG-87 [BUG/HIGH]: rateLimitStore grows indefinitely — no cleanup of expired entries
    // Memory leak: every unique IP adds an entry that's never deleted

    next();
  };
}

app.use(rateLimit(100));

// ============================================================
// Request Validation Middleware
// ============================================================

function validateRequest(req: Request, res: Response, next: NextFunction) {
  // BUG-88 [SECURITY/MEDIUM]: Content-Type check is case-sensitive — "Application/JSON" bypasses it
  if (req.method === 'POST' && req.headers['content-type'] !== 'application/json') {
    return res.status(400).json({ error: 'Content-Type must be application/json' });
  }

  // BUG-89 [SECURITY/HIGH]: No request body size limit — attacker can send 1GB payload
  // express.json() defaults to 100kb but we didn't configure it

  next();
}

app.use(validateRequest);

// ============================================================
// Proxy Routes
// ============================================================

app.all('/api/users/*', async (req: Request, res: Response) => {
  try {
    const response = await axios({
      method: req.method,
      url: `http://user-service:3001${req.path}`,
      data: req.body,
      headers: { 'Authorization': req.headers['authorization'] || '' },
      // BUG-90 [PERFORMANCE/HIGH]: No timeout — if user-service hangs, gateway hangs too
    });
    res.status(response.status).json(response.data);
  } catch (err: any) {
    // BUG-91 [SECURITY/MEDIUM]: Leaks internal service URLs and error details to client
    res.status(err.response?.status || 500).json({
      error: err.message,
      details: err.response?.data,
      service_url: `http://user-service:3001${req.path}`
    });
  }
});

app.all('/api/orders/*', async (req: Request, res: Response) => {
  try {
    const response = await axios({
      method: req.method,
      url: `http://order-service:3002${req.path}`,
      data: req.body,
      headers: { 'Authorization': req.headers['authorization'] || '' },
    });
    res.status(response.status).json(response.data);
  } catch (err: any) {
    res.status(err.response?.status || 500).json({
      error: err.message,
      details: err.response?.data,
      service_url: `http://order-service:3002${req.path}`
    });
  }
});

// BUG-92 [CODE_SMELL/HIGH]: Duplicate proxy logic — should be a reusable factory function
app.all('/api/payments/*', async (req: Request, res: Response) => {
  try {
    const response = await axios({
      method: req.method,
      url: `http://payment-service:3003${req.path}`,
      data: req.body,
      headers: { 'Authorization': req.headers['authorization'] || '' },
    });
    res.status(response.status).json(response.data);
  } catch (err: any) {
    res.status(err.response?.status || 500).json({
      error: err.message,
      details: err.response?.data,
      service_url: `http://payment-service:3003${req.path}`
    });
  }
});

// ============================================================
// Health Check & Metrics
// ============================================================

// BUG-93 [SECURITY/MEDIUM]: Health endpoint exposes internal architecture details
app.get('/health', (req: Request, res: Response) => {
  res.json({
    status: 'healthy',
    uptime: process.uptime(),
    memory: process.memoryUsage(),
    services: {
      users: 'http://user-service:3001',
      orders: 'http://order-service:3002',
      payments: 'http://payment-service:3003',
    },
    environment: process.env.NODE_ENV,
    version: process.env.APP_VERSION,
  });
});

// ============================================================
// Global Error Handler
// ============================================================

// BUG-94 [BUG/HIGH]: Unhandled promise rejections crash the entire gateway
// Missing: process.on('unhandledRejection', ...)

app.use((err: Error, req: Request, res: Response, next: NextFunction) => {
  // BUG-95 [SECURITY/MEDIUM]: Full stack trace leaked to client in production
  console.error('Unhandled error:', err);
  res.status(500).json({
    error: err.message,
    stack: err.stack,
    path: req.path,
    method: req.method,
  });
});

// BUG-96 [SECURITY/LOW]: Listening on 0.0.0.0 exposes to all network interfaces
app.listen(8080, '0.0.0.0', () => {
  console.log('API Gateway running on port 8080');
});
