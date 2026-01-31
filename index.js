// server.js
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import compression from 'compression';
import rateLimit from 'express-rate-limit';
import slowDown from 'express-slow-down';
import pino from 'pino';
import { randomBytes } from 'crypto';
import { Readable } from 'stream';

// Bun-native environment handling (no dotenv needed)
const PORT = parseInt(Bun.env.PORT || '3000');
const NODE_ENV = Bun.env.NODE_ENV || 'production';
const CORS_ORIGIN = Bun.env.CORS_ORIGIN || '*';
const TRUST_PROXY = Bun.env.TRUST_PROXY === 'true' || false;
const RATE_LIMIT_WINDOW_MS = parseInt(Bun.env.RATE_LIMIT_WINDOW_MS || '900000'); // 15min
const RATE_LIMIT_MAX = parseInt(Bun.env.RATE_LIMIT_MAX || '100');
const DOWNLOAD_MAX_SIZE_MB = parseInt(Bun.env.DOWNLOAD_MAX_SIZE_MB || '100');
const UPLOAD_MAX_SIZE_MB = parseInt(Bun.env.UPLOAD_MAX_SIZE_MB || '100');

// Structured logging
const logger = pino({
  level: Bun.env.LOG_LEVEL || 'info',
  transport: NODE_ENV === 'development' ? { target: 'pino-pretty' } : undefined,
  base: { pid: process.pid },
});

const app = express();

// Trust proxy if behind reverse proxy (nginx, cloudflare)
if (TRUST_PROXY) app.set('trust proxy', 1);

// Security headers
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
      },
    },
    crossOriginResourcePolicy: { policy: 'cross-origin' }, // Allow download/upload cross-origin
  }),
);

// Compression for JSON responses (skip for binary download)
app.use(
  compression({
    filter: (req, res) => {
      if (req.path === '/api/download') return false;
      return compression.filter(req, res);
    },
  }),
);

// CORS configuration
const corsOptions = {
  origin: CORS_ORIGIN === '*' ? '*' : CORS_ORIGIN.split(','),
  methods: ['GET', 'POST'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  credentials: CORS_ORIGIN !== '*',
  maxAge: 86400,
};
app.use(cors(corsOptions));

// Rate limiting for general API abuse
const generalLimiter = rateLimit({
  windowMs: RATE_LIMIT_WINDOW_MS,
  max: RATE_LIMIT_MAX,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests, please try again later' },
  handler: (req, res, next, options) => {
    logger.warn({ ip: req.ip, path: req.path }, 'Rate limit exceeded');
    res.status(429).json(options.message);
  },
});
app.use(generalLimiter);

// Stricter rate limiting for resource-intensive endpoints (download/upload)
const speedLimiter = slowDown({
  windowMs: 60000, // 1 minute
  delayAfter: 10,
  delayMs: (hits) => hits * 500,
  maxDelayMs: 10000,
  skip: (req) => req.ip === '127.0.0.1', // Skip for local testing
});

// Request logging middleware
app.use((req, res, next) => {
  const start = Date.now();
  const id = randomBytes(4).toString('hex');
  req.id = id;

  res.on('finish', () => {
    logger.info({
      req: {
        id,
        method: req.method,
        url: req.url,
        ip: req.ip,
        userAgent: req.get('user-agent'),
      },
      res: {
        statusCode: res.statusCode,
        duration: Date.now() - start,
      },
    });
  });
  next();
});

// Body parsing for upload endpoint with strict limits
app.use(
  express.raw({
    type: '*/*',
    limit: `${UPLOAD_MAX_SIZE_MB}mb`,
    verify: (req, res, buf) => {
      if (buf.length > UPLOAD_MAX_SIZE_MB * 1024 * 1024) {
        throw new Error(`Payload too large. Max ${UPLOAD_MAX_SIZE_MB}MB`);
      }
    },
  }),
);

// Health check endpoint (for load balancers)
app.get('/health', (req, res) => {
  res.status(200).json({
    status: 'healthy',
    timestamp: Date.now(),
    uptime: process.uptime(),
    memory: process.memoryUsage(),
  });
});

// Ping endpoint
app.get('/api/ping', (req, res) => {
  res.json({
    timestamp: Date.now(),
    server_time: new Date().toISOString(),
  });
});

// Download endpoint with optimizations
app.get('/api/download', speedLimiter, (req, res) => {
  const requestedSize = parseInt(req.query.size) || 25;

  // Validate size
  if (requestedSize <= 0 || requestedSize > DOWNLOAD_MAX_SIZE_MB) {
    return res.status(400).json({
      error: `Invalid size. Must be between 1 and ${DOWNLOAD_MAX_SIZE_MB}MB`,
    });
  }

  const bytes = requestedSize * 1024 * 1024;
  const chunkSize = 65536; // 64KB chunks
  const totalChunks = Math.ceil(bytes / chunkSize);

  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Content-Length', bytes);
  res.setHeader(
    'Cache-Control',
    'private, no-store, no-cache, must-revalidate',
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader(
    'Content-Disposition',
    `attachment; filename="speedtest-${requestedSize}mb.bin"`,
  );

  let sent = 0;
  let chunkCount = 0;

  // Pre-allocate buffer pool for better memory efficiency
  const bufferPool = Buffer.alloc(chunkSize);

  const stream = new Readable({
    read() {
      if (chunkCount >= totalChunks) {
        this.push(null);
        return;
      }

      const remaining = bytes - sent;
      const toSend = remaining < chunkSize ? remaining : chunkSize;

      // Reuse buffer slice to avoid memory churn
      const chunk =
        toSend === chunkSize ? bufferPool : bufferPool.slice(0, toSend);

      sent += toSend;
      chunkCount++;
      this.push(chunk);
    },
  });

  // Handle client disconnects gracefully
  req.on('close', () => {
    if (!req.complete) {
      stream.destroy();
      logger.info({ reqId: req.id }, 'Download aborted by client');
    }
  });

  stream.on('error', (err) => {
    logger.error({ err, reqId: req.id }, 'Stream error');
    if (!res.headersSent) res.status(500).end();
  });

  stream.pipe(res);
});

// Upload endpoint with timeout protection
app.post('/api/upload', speedLimiter, (req, res) => {
  const startTime = Date.now();

  // Handle raw body already parsed by express.raw()
  const received = req.body?.length || 0;

  // Validate upload size (double-check)
  if (received > UPLOAD_MAX_SIZE_MB * 1024 * 1024) {
    return res.status(413).json({ error: 'Payload too large' });
  }

  const duration = Date.now() - startTime;

  res.json({
    bytes_received: received,
    duration_ms: duration,
    speed_mbps: ((received * 8) / (duration / 1000) / 1000000).toFixed(2),
  });
});

// Error handling middleware
app.use((err, req, res, next) => {
  logger.error(
    {
      err,
      reqId: req.id,
      path: req.path,
      method: req.method,
    },
    'Unhandled error',
  );

  if (err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Payload too large' });
  }

  if (err.message?.includes('Payload too large')) {
    return res.status(413).json({ error: err.message });
  }

  res.status(500).json({
    error: NODE_ENV === 'production' ? 'Internal server error' : err.message,
  });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({ error: 'Not found' });
});

// Graceful shutdown handling
const server = app.listen(PORT, () => {
  logger.info(
    `Server running on port ${PORT} in ${NODE_ENV} mode (Bun ${Bun.version})`,
  );
});

// Graceful shutdown
const gracefulShutdown = (signal) => {
  logger.info({ signal }, 'Received signal, starting graceful shutdown');

  server.close(() => {
    logger.info('HTTP server closed');
    process.exit(0);
  });

  // Force shutdown after 30s
  setTimeout(() => {
    logger.error('Forced shutdown due to timeout');
    process.exit(1);
  }, 30000);
};

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));

// Handle uncaught exceptions
process.on('uncaughtException', (err) => {
  logger.fatal({ err }, 'Uncaught exception');
  process.exit(1);
});

process.on('unhandledRejection', (reason, promise) => {
  logger.error({ reason }, 'Unhandled rejection');
});
