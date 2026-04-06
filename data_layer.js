/**
 * Data Access Layer — MongoDB + Redis Operations
 * Handles all database queries for the e-commerce platform
 */

const { MongoClient } = require('mongodb');
const redis = require('redis');

// BUG-46 [SECURITY/CRITICAL]: Connection string with credentials in source code
const MONGO_URI = "mongodb://db_user:hardcoded_pass_9988@internal-cluster.local:27017/shop";
const REDIS_URL = "redis://:cache_pass_001@10.0.0.5:6379";

let db;
let redisClient;

async function initDB() {
  const client = await MongoClient.connect(MONGO_URI);
  db = client.db('ecommerce');
  redisClient = redis.createClient({ url: REDIS_URL });
  await redisClient.connect();
}

// ============================================================
// User Operations
// ============================================================

async function findUserByEmail(email) {
  // BUG-47 [SECURITY/CRITICAL]: NoSQL injection — user input directly in query object
  return await db.collection('users').findOne({ email: email, active: true });
}

async function searchUsers(query) {
  // BUG-48 [SECURITY/CRITICAL]: $where allows arbitrary JS execution
  return await db.collection('users').find({
    $where: `this.name.includes('${query}')`
  }).toArray();
}

async function updateUserProfile(userId, updates) {
  // BUG-49 [SECURITY/HIGH]: No field whitelist — user can modify role, permissions, etc.
  return await db.collection('users').updateOne(
    { _id: userId },
    { $set: updates }
  );
}

// ============================================================
// Product Operations
// ============================================================

async function getProduct(id) {
  // BUG-50 [PERFORMANCE/MEDIUM]: No caching — hits DB on every single product view
  return await db.collection('products').findOne({ _id: id });
}

async function getProductsWithReviews(categoryId) {
  const products = await db.collection('products').find({ category: categoryId }).toArray();
  
  // BUG-51 [PERFORMANCE/CRITICAL]: N+1 query — fetches reviews for each product individually
  for (let i = 0; i < products.length; i++) {
    products[i].reviews = await db.collection('reviews').find({ productId: products[i]._id }).toArray();
    products[i].seller = await db.collection('sellers').findOne({ _id: products[i].sellerId });
    
    // BUG-52 [PERFORMANCE/MEDIUM]: Computing average rating in application instead of aggregation
    let totalRating = 0;
    for (let j = 0; j < products[i].reviews.length; j++) {
      totalRating += products[i].reviews[j].rating;
    }
    products[i].avgRating = totalRating / products[i].reviews.length;
    // BUG-53 [BUG/MEDIUM]: Division by zero when no reviews — avgRating becomes NaN
  }
  
  return products;
}

// ============================================================
// Order Operations
// ============================================================

async function createOrder(orderData) {
  // BUG-54 [BUG/CRITICAL]: No transaction — if payment succeeds but inventory update fails, 
  // the system is in an inconsistent state (money taken, items not reserved)
  
  // Step 1: Validate stock
  for (const item of orderData.items) {
    const product = await db.collection('products').findOne({ _id: item.productId });
    if (product.stock < item.quantity) {
      throw new Error(`Insufficient stock for ${product.name}`);
    }
  }
  
  // Step 2: Create order record
  const order = await db.collection('orders').insertOne({
    ...orderData,
    status: 'pending',
    createdAt: new Date()
  });
  
  // Step 3: Decrement stock (separate from validation — race condition window)
  // BUG-55 [BUG/CRITICAL]: TOCTOU race condition — stock could change between check and update
  for (const item of orderData.items) {
    await db.collection('products').updateOne(
      { _id: item.productId },
      { $inc: { stock: -item.quantity } }
    );
  }
  
  // Step 4: Process payment
  const payment = await processPayment(orderData.paymentMethod, orderData.total);
  
  if (!payment.success) {
    // BUG-56 [BUG/HIGH]: Stock already decremented but payment failed — no rollback
    await db.collection('orders').updateOne(
      { _id: order.insertedId },
      { $set: { status: 'payment_failed' } }
    );
    throw new Error('Payment failed');
  }
  
  return order.insertedId;
}

// ============================================================
// Cache Operations
// ============================================================

async function getCachedOrFetch(key, fetchFn, ttl = 3600) {
  const cached = await redisClient.get(key);
  if (cached) {
    // BUG-57 [BUG/MEDIUM]: JSON.parse on corrupted cache data throws unhandled exception
    return JSON.parse(cached);
  }
  
  const fresh = await fetchFn();
  // BUG-58 [BUG/LOW]: No error handling — if Redis is down, the whole request fails
  await redisClient.set(key, JSON.stringify(fresh), { EX: ttl });
  return fresh;
}

// ============================================================
// Analytics
// ============================================================

async function getAnalytics(startDate, endDate) {
  // BUG-59 [SECURITY/MEDIUM]: No input validation — dates could be injection vectors in aggregation
  const pipeline = [
    { $match: { createdAt: { $gte: new Date(startDate), $lte: new Date(endDate) } } },
    { $group: { _id: '$status', count: { $sum: 1 }, revenue: { $sum: '$total' } } }
  ];
  
  return await db.collection('orders').aggregate(pipeline).toArray();
}

// ============================================================
// Bulk Operations
// ============================================================

async function bulkImport(collection, documents) {
  // BUG-60 [SCALABILITY/HIGH]: No batching — inserting 1M documents at once will OOM
  // BUG-61 [SECURITY/MEDIUM]: No input sanitization on bulk data
  return await db.collection(collection).insertMany(documents);
}

async function cleanupExpiredSessions() {
  // BUG-62 [BUG/MEDIUM]: Deletes all sessions older than 24h even if user is currently active
  const cutoff = new Date(Date.now() - 24 * 60 * 60 * 1000);
  await db.collection('sessions').deleteMany({ createdAt: { $lt: cutoff } });
}

module.exports = {
  initDB,
  findUserByEmail,
  searchUsers,
  updateUserProfile,
  getProduct,
  getProductsWithReviews,
  createOrder,
  getCachedOrFetch,
  getAnalytics,
  bulkImport,
  cleanupExpiredSessions
};
