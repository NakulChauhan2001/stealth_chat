const http = require('http');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 8765;

const users = new Map();
const tokens = new Map();
const clients = new Map();

function hashPassword(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 10000, 64, 'sha512').toString('hex');
}

function generateToken() {
  return crypto.randomBytes(32).toString('hex');
}

function parseBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => body += chunk);
    req.on('end', () => {
      try { resolve(JSON.parse(body)); }
      catch { reject(new Error('Invalid JSON')); }
    });
    req.on('error', reject);
  });
}

function jsonResponse(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type'
  });
  res.end(JSON.stringify(data));
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') {
    jsonResponse(res, 200, {});
    return;
  }

  if (req.method === 'POST' && req.url === '/api/signup') {
    try {
      const { email, password, displayName } = await parseBody(req);

      if (!email || !password) {
        return jsonResponse(res, 400, { error: 'Email and password are required' });
      }
      if (password.length < 6) {
        return jsonResponse(res, 400, { error: 'Password must be at least 6 characters' });
      }

      const normalizedEmail = email.toLowerCase().trim();
      if (users.has(normalizedEmail)) {
        return jsonResponse(res, 409, { error: 'An account with this email already exists' });
      }

      const salt = crypto.randomBytes(16).toString('hex');
      const hash = hashPassword(password, salt);
      const userId = crypto.randomUUID();
      const name = (displayName || email.split('@')[0]).trim();

      users.set(normalizedEmail, { userId, email: normalizedEmail, displayName: name, salt, hash });

      const token = generateToken();
      tokens.set(token, { userId, email: normalizedEmail, displayName: name });

      jsonResponse(res, 201, { token, userId, displayName: name, email: normalizedEmail });
    } catch (e) {
      jsonResponse(res, 400, { error: 'Invalid request body' });
    }
    return;
  }

  if (req.method === 'POST' && req.url === '/api/signin') {
    try {
      const { email, password } = await parseBody(req);

      if (!email || !password) {
        return jsonResponse(res, 400, { error: 'Email and password are required' });
      }

      const normalizedEmail = email.toLowerCase().trim();
      const user = users.get(normalizedEmail);
      if (!user) {
        return jsonResponse(res, 401, { error: 'Invalid email or password' });
      }

      const hash = hashPassword(password, user.salt);
      if (hash !== user.hash) {
        return jsonResponse(res, 401, { error: 'Invalid email or password' });
      }

      const token = generateToken();
      tokens.set(token, { userId: user.userId, email: user.email, displayName: user.displayName });

      jsonResponse(res, 200, { token, userId: user.userId, displayName: user.displayName, email: user.email });
    } catch (e) {
      jsonResponse(res, 400, { error: 'Invalid request body' });
    }
    return;
  }

  jsonResponse(res, 404, { error: 'Not found' });
});

const wss = new WebSocketServer({ server });

function broadcast(payload, exclude = null) {
  const data = JSON.stringify(payload);
  for (const [client] of clients) {
    if (client !== exclude && client.readyState === 1) {
      client.send(data);
    }
  }
}

wss.on('connection', (ws, req) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const token = url.searchParams.get('token');

  const session = token ? tokens.get(token) : null;
  const userId = session?.userId || crypto.randomUUID();
  const displayName = session?.displayName || 'Anonymous';

  clients.set(ws, { id: userId, name: displayName });

  ws.on('message', (raw) => {
    try {
      const msg = JSON.parse(raw);

      if (msg.type === 'join') {
        clients.get(ws).name = msg.senderName;
        broadcast({
          type: 'system',
          text: `${msg.senderName} joined the chat`,
          onlineCount: clients.size,
          timestamp: Date.now()
        });
      }

      if (msg.type === 'chat') {
        broadcast(msg);
      }

      if (msg.type === 'nameChange') {
        const old = clients.get(ws).name;
        clients.get(ws).name = msg.senderName;
        broadcast({
          type: 'system',
          text: `${old} is now known as ${msg.senderName}`,
          onlineCount: clients.size,
          timestamp: Date.now()
        });
      }
    } catch (e) {
      console.error('Bad message:', e);
    }
  });

  ws.on('close', () => {
    const user = clients.get(ws);
    clients.delete(ws);
    if (user) {
      broadcast({
        type: 'system',
        text: `${user.name} left the chat`,
        onlineCount: clients.size,
        timestamp: Date.now()
      });
    }
  });
});

server.listen(PORT, () => {
  console.log(`StealthChat server running on http://localhost:${PORT}`);
  console.log(`  HTTP auth:  POST /api/signup, POST /api/signin`);
  console.log(`  WebSocket:  ws://localhost:${PORT}?token=<auth_token>`);
});
