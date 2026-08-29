const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const jwt = require('jsonwebtoken');
const geoip = require('geoip-lite');
const multer = require('multer');

const app = express();
const SECRET_KEY = 'super_secret_key_spammy';

const storage = multer.memoryStorage();
const upload = multer({ storage });

app.use(express.json());
app.use(express.static('public'));

const db = new sqlite3.Database('spammy.db');

db.serialize(() => {
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT,
        role TEXT,
        last_active TEXT
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS spammers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        phone1 TEXT UNIQUE,
        name TEXT,
        landline TEXT,
        link TEXT,
        search_count INTEGER DEFAULT 0
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS search_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        searched_term TEXT,
        found_spammer_id INTEGER,
        ip_address TEXT,
        location TEXT,
        timestamp TEXT
    )`);

    db.get(`SELECT * FROM users WHERE username = 'savyallmount'`, (err, row) => {
        if (!row) {
            db.run(`INSERT INTO users (username, password, role, last_active) VALUES ('savyallmount', 'neverEyourE@adeleonsnow', 'admin', datetime('now'))`);
        }
    });
});

function authenticate(req, res, next) {
    const token = req.headers['authorization']?.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Unauthorized: No token provided' });

    jwt.verify(token, SECRET_KEY, (err, decoded) => {
        if (err) return res.status(403).json({ error: 'Forbidden: Invalid token' });
        req.user = decoded;
        
        const nowIso = new Date().toISOString();
        db.run(`UPDATE users SET last_active = ? WHERE username = ?`, [nowIso, decoded.username]);
        
        next();
    });
}

function isAdmin(req, res, next) {
    if (req.user && req.user.role === 'admin') {
        next();
    } else {
        res.status(403).json({ error: 'Access denied: Admins only' });
    }
}

app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    if (!username || !username.trim() || !password || !password.trim()) {
        return res.status(400).json({ error: 'Username and Password are required' });
    }

    db.get(`SELECT * FROM users WHERE username = ? AND password = ?`, [username.trim(), password.trim()], (err, user) => {
        if (user) {
            const token = jwt.sign({ username: user.username, role: user.role }, SECRET_KEY);
            const nowIso = new Date().toISOString();
            db.run(`UPDATE users SET last_active = ? WHERE id = ?`, [nowIso, user.id]);
            res.json({ token, role: user.role, username: user.username });
        } else {
            res.status(400).json({ error: 'Invalid username or password' });
        }
    });
});

app.post('/api/search', authenticate, (req, res) => {
    const { query } = req.body;
    if (!query || !query.trim()) {
        return res.status(400).json({ error: "Search value is empty" });
    }

    const cleanQuery = query.trim();
    let clientIp = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '';
    if (clientIp.includes('::1') || clientIp.includes('127.0.0.1')) {
        clientIp = '197.39.0.1';
    } else {
        clientIp = clientIp.split(',')[0].trim();
    }

    const geo = geoip.lookup(clientIp);
    const location = geo ? `${geo.city || 'Unknown'}, ${geo.country}` : 'Local Network / Unknown';
    const localTime = new Date().toLocaleString('en-US', { timeZone: 'Africa/Cairo' })

    const sql = `SELECT * FROM spammers WHERE phone1 = ? OR landline = ? OR name LIKE ? OR link LIKE ?`;
    const params = [cleanQuery, cleanQuery, `%${cleanQuery}%`, `%${cleanQuery}%`];

    db.get(sql, params, (err, row) => {
        if (err) return res.status(500).json({ error: "Database search error" });

        const foundId = row ? row.id : null;
        if (row) {
            db.run(`UPDATE spammers SET search_count = search_count + 1 WHERE id = ?`, [row.id]);
        }

        db.run(
            `INSERT INTO search_logs (username, searched_term, found_spammer_id, ip_address, location, timestamp) VALUES (?, ?, ?, ?, ?, ?)`,
            [req.user.username, cleanQuery, foundId, clientIp, location, localTime]
        );

        if (row) {
            res.json({ isSpam: true, data: row });
        } else {
            res.json({ isSpam: false });
        }
    });
});

app.post('/api/add', authenticate, (req, res) => {
    const phone1 = req.body.phone1 ? req.body.phone1.trim() : '';
    const name = req.body.name ? req.body.name.trim() : '';

    if (!phone1) {
        return res.status(400).json({ error: 'Phone number is required' });
    }

    db.run(`INSERT INTO spammers (phone1, name) VALUES (?, ?)`, [phone1, name], function(err) {
        if (err) return res.status(400).json({ error: 'Spammer already exists' });
        res.json({ message: 'Spammer added successfully' });
    });
});

app.delete('/api/admin/spammer/:id', authenticate, isAdmin, (req, res) => {
    const id = req.params.id;
    db.run(`DELETE FROM spammers WHERE id = ?`, [id], function(err) {
        if (err) return res.status(500).json({ error: 'Error deleting spammer' });
        res.json({ message: 'Spammer deleted successfully' });
    });
});

app.post('/api/admin/users', authenticate, isAdmin, (req, res) => {
    const username = req.body.username ? req.body.username.trim() : '';
    const password = req.body.password ? req.body.password.trim() : '';
    const role = req.body.role || 'user';

    if (!username || !password) {
        return res.status(400).json({ error: 'Username and Password cant be empty' });
    }

    db.run(`INSERT INTO users (username, password, role, last_active) VALUES (?, ?, ?, datetime('now'))`, [username, password, role], (err) => {
        if (err) return res.status(400).json({ error: 'Username already exists' });
        res.json({ message: 'User created successfully' });
    });
});

app.get('/api/admin/users', authenticate, isAdmin, (req, res) => {
    const sql = `
        SELECT u.id, u.username, u.password, u.role, u.last_active,
               (SELECT location FROM search_logs WHERE username = u.username ORDER BY id DESC LIMIT 1) as last_location
        FROM users u
    `;
    db.all(sql, [], (err, rows) => {
        if (err) return res.status(500).json({ error: 'Database error' });
        res.json(rows || []);
    });
});

app.put('/api/admin/users/:id', authenticate, isAdmin, (req, res) => {
    const { username, password } = req.body;
    const id = req.params.id;

    if (!username.trim() || !password.trim()) {
        return res.status(400).json({ error: 'Fields cant be empty' });
    }

    db.run(`UPDATE users SET username = ?, password = ? WHERE id = ?`, [username.trim(), password.trim(), id], function(err) {
        if (err) return res.status(400).json({ error: 'Username might be taken' });
        res.json({ message: 'User updated successfully' });
    });
});

app.post('/api/admin/upload', authenticate, isAdmin, upload.single('file'), (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'No file uploaded' });

    const content = req.file.buffer.toString('utf-8');
    const blocks = content.split(/\r?\n\s*\r?\n/);
    const spammers = [];

    const isMobile = (str) => /^(010|011|012|015)\d{8}$/.test(str);
    const isLandline = (str) => /^(02|03|040|045|047|048|050|055|057|082|084|086|088|093|095|096|097)\d{6,8}$/.test(str);
    const isLink = (str) => /^(http:\/\/|https:\/\/|www\.)/i.test(str);

    blocks.forEach(block => {
        const lines = block.split(/\r?\n/).map(l => l.trim()).filter(l => l.length > 0);
        if (lines.length === 0) return;

        let person = { phone1: null, name: null, landline: null, link: null };
        lines.forEach(line => {
            if (isMobile(line)) { if (!person.phone1) person.phone1 = line; }
            else if (isLandline(line)) { if (!person.landline) person.landline = line; }
            else if (isLink(line)) { if (!person.link) person.link = line; }
            else { if (!person.name) person.name = line; }
        });

        if (person.phone1 || person.landline || person.name || person.link) {
            spammers.push(person);
        }
    });

    if (spammers.length === 0) return res.status(400).json({ error: 'No valid data found in file' });

    const stmt = db.prepare(`
        INSERT INTO spammers (phone1, name, landline, link) VALUES (?, ?, ?, ?)
        ON CONFLICT(phone1) DO UPDATE SET
            name = COALESCE(EXCLUDED.name, spammers.name),
            landline = COALESCE(EXCLUDED.landline, spammers.landline),
            link = COALESCE(EXCLUDED.link, spammers.link)
    `);

    spammers.forEach(s => stmt.run([s.phone1, s.name, s.landline, s.link]));
    stmt.finalize();

    res.json({ message: `Successfully imported ${spammers.length} spammers!` });
});

app.get('/api/admin/spammers', authenticate, isAdmin, (req, res) => {
    db.all(`SELECT * FROM spammers ORDER BY id DESC`, [], (err, rows) => res.json(rows || []));
});

app.get('/api/admin/logs', authenticate, isAdmin, (req, res) => {
    const sql = `SELECT search_logs.*, spammers.name as spammer_name FROM search_logs LEFT JOIN spammers ON search_logs.found_spammer_id = spammers.id ORDER BY search_logs.id DESC`;
    db.all(sql, [], (err, rows) => res.json(rows || []));
});

app.post('/api/admin/add-block', authenticate, isAdmin, (req, res) => {
    const { blockText } = req.body;

    if (!blockText || !blockText.trim()) {
        return res.status(400).json({ error: 'Text block cant be empty' });
    }

    const blocks = blockText.split(/\r?\n\s*\r?\n/);
    const spammers = [];

    const isMobile = (str) => /^(010|011|012|015)\d{8}$/.test(str);
    const isLandline = (str) => /^(02|03|040|045|047|048|050|055|057|082|084|086|088|093|095|096|097)\d{6,8}$/.test(str);
    const isLink = (str) => /^(http:\/\/|https:\/\/|www\.)/i.test(str);

    blocks.forEach(block => {
        const lines = block.split(/\r?\n/).map(l => l.trim()).filter(l => l.length > 0);
        if (lines.length === 0) return;

        let person = { phone1: null, name: null, landline: null, link: null };

        lines.forEach(line => {
            if (isMobile(line)) {
                if (!person.phone1) person.phone1 = line;
            } else if (isLandline(line)) {
                if (!person.landline) person.landline = line;
            } else if (isLink(line)) {
                if (!person.link) person.link = line;
            } else {
                if (!person.name) person.name = line;
            }
        });

        if (person.phone1 || person.landline || person.name || person.link) {
            spammers.push(person);
        }
    });

    if (spammers.length === 0) {
        return res.status(400).json({ error: 'No valid data recognized in the block' });
    }

    const stmt = db.prepare(`
        INSERT INTO spammers (phone1, name, landline, link) 
        VALUES (?, ?, ?, ?)
        ON CONFLICT(phone1) DO UPDATE SET
            name = COALESCE(EXCLUDED.name, spammers.name),
            landline = COALESCE(EXCLUDED.landline, spammers.landline),
            link = COALESCE(EXCLUDED.link, spammers.link)
    `);

    spammers.forEach(s => stmt.run([s.phone1, s.name, s.landline, s.link]));
    stmt.finalize();

    res.json({ message: `Successfully added/updated ${spammers.length} spammers!` });
});

app.listen(3000, () => console.log('Server running on http://localhost:3000'));