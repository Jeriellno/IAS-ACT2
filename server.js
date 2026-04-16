const express = require('express');
const mysql = require('mysql2');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const multer = require('multer');
const { execFile } = require('child_process');
const axios = require('axios');
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
require('dotenv').config();

const app = express();
const port = process.env.PORT || 3000;

// --- Security: Use helmet for secure HTTP headers ---
app.use(helmet());

// --- Security: Restrict CORS to configured origin instead of wildcard ---
const allowedOrigins = process.env.CORS_ORIGIN
    ? process.env.CORS_ORIGIN.split(',')
    : [`http://localhost:${port}`];

app.use(cors({
    origin: function (origin, callback) {
        if (!origin || allowedOrigins.includes(origin)) {
            callback(null, true);
        } else {
            callback(new Error('Not allowed by CORS'));
        }
    },
    credentials: true
}));

app.use(cookieParser());

// --- Security: Secure session configuration ---
const sessionSecret = process.env.SESSION_SECRET;
if (!sessionSecret) {
    console.error('FATAL: SESSION_SECRET environment variable is not set. Exiting.');
    process.exit(1);
}

app.use(session({
    secret: sessionSecret,
    resave: false,
    saveUninitialized: false,
    cookie: {
        secure: process.env.NODE_ENV === 'production',
        httpOnly: true,
        sameSite: 'lax',
        maxAge: 30 * 60 * 1000 // 30 minutes
    }
}));

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

// --- Security: Restrict file uploads by type and size ---
const ALLOWED_EXTENSIONS = ['.pdf', '.doc', '.docx', '.txt', '.png', '.jpg', '.jpeg'];
const MAX_FILE_SIZE = 5 * 1024 * 1024; // 5 MB

const upload = multer({
    dest: 'public/uploads/',
    limits: { fileSize: MAX_FILE_SIZE },
    fileFilter: (req, file, cb) => {
        const ext = path.extname(file.originalname).toLowerCase();
        if (ALLOWED_EXTENSIONS.includes(ext)) {
            cb(null, true);
        } else {
            cb(new Error(`File type not allowed. Allowed: ${ALLOWED_EXTENSIONS.join(', ')}`));
        }
    }
});

// Database Connection
const db = mysql.createPool({
    host: process.env.DB_HOST || '127.0.0.1',
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'infosec_grading'
});

// --- Security: Authentication middleware ---
function requireAuth(req, res, next) {
    if (!req.session.user) {
        return res.status(401).json({ error: 'Authentication required' });
    }
    next();
}

function requireRole(role) {
    return (req, res, next) => {
        if (!req.session.user) {
            return res.status(401).json({ error: 'Authentication required' });
        }
        if (req.session.user.role !== role) {
            return res.status(403).json({ error: 'Insufficient permissions' });
        }
        next();
    };
}

// --- Security: HTML escaping helper to prevent XSS ---
function escapeHtml(str) {
    if (typeof str !== 'string') return '';
    return str
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}

app.use((req, res, next) => {
    res.locals.user = req.session.user || null;
    next();
});

// --- Security: Rate limit login attempts to prevent brute force ---
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 10,
    message: { success: false, message: 'Too many login attempts. Please try again later.' },
    standardHeaders: true,
    legacyHeaders: false
});

// ----------------------------------------------------------------------
// ENDPOINTS
// ----------------------------------------------------------------------

// --- Fix: Parameterized query, bcrypt password comparison ---
app.post('/api/login', loginLimiter, (req, res) => {
    const { username, password } = req.body;

    if (!username || !password) {
        return res.status(400).json({ success: false, message: 'Username and password are required' });
    }

    const query = 'SELECT * FROM users WHERE username = ?';

    db.query(query, [username], (err, results) => {
        if (err) {
            console.error('Login DB error:', err.message);
            return res.status(500).json({ success: false, message: 'An internal error occurred' });
        }

        if (results.length === 0) {
            return res.status(401).json({ success: false, message: 'Invalid credentials' });
        }

        const user = results[0];

        bcrypt.compare(password, user.password, (bcryptErr, isMatch) => {
            if (bcryptErr) {
                console.error('Bcrypt error:', bcryptErr.message);
                return res.status(500).json({ success: false, message: 'An internal error occurred' });
            }

            if (!isMatch) {
                return res.status(401).json({ success: false, message: 'Invalid credentials' });
            }

            req.session.user = {
                id: user.id,
                username: user.username,
                role: user.role
            };
            res.json({ success: true, message: 'Logged in successfully', role: user.role });
        });
    });
});

app.post('/api/logout', (req, res) => {
    req.session.destroy();
    res.json({ success: true });
});

// --- Fix: Parameterized query, escaped HTML output ---
app.get('/api/courses/search', requireAuth, (req, res) => {
    const searchQuery = req.query.q;

    if (!searchQuery) {
        return res.status(400).json({ error: 'Search query is required' });
    }

    const sql = 'SELECT DISTINCT course_name FROM grades WHERE course_name LIKE ?';

    db.query(sql, [`%${searchQuery}%`], (err, results) => {
        if (err) {
            console.error('Course search error:', err.message);
            return res.status(500).json({ error: 'An internal error occurred' });
        }

        if (req.headers.accept && req.headers.accept.includes('text/html')) {
            const escaped = escapeHtml(searchQuery);
            const items = results.map(r => `<li>${escapeHtml(r.course_name)}</li>`).join('');
            return res.send(`<h3>Search Results for Course: ${escaped}</h3><ul>${items}</ul>`);
        }

        res.json({ query: searchQuery, results });
    });
});

// --- Fix: Parameterized query, only allow users to see their own transcript (no IDOR) ---
app.get('/api/transcript', requireAuth, (req, res) => {
    const studentId = req.session.user.id;

    db.query('SELECT course_name, grade, comments FROM grades WHERE student_id = ?', [studentId], (err, results) => {
        if (err) {
            console.error('Transcript error:', err.message);
            return res.status(500).json({ error: 'An internal error occurred' });
        }
        res.json(results);
    });
});

// --- Fix: Parameterized query, removed mass assignment of role ---
app.post('/api/profile/update', requireAuth, (req, res) => {
    const userId = req.session.user.id;
    const { profile_bio } = req.body;

    if (typeof profile_bio !== 'string') {
        return res.status(400).json({ error: 'Invalid profile bio' });
    }

    const sql = 'UPDATE users SET profile_bio = ? WHERE id = ?';

    db.query(sql, [profile_bio, userId], (err, result) => {
        if (err) {
            console.error('Profile update error:', err.message);
            return res.status(500).json({ error: 'An internal error occurred' });
        }
        res.json({ success: true, message: 'Profile updated successfully' });
    });
});

// --- Fix: Parameterized query ---
app.post('/api/feedback', requireAuth, (req, res) => {
    const username = req.session.user.username;
    const { course_name, comment } = req.body;

    if (!course_name || !comment) {
        return res.status(400).json({ error: 'Course name and comment are required' });
    }

    const sql = 'INSERT INTO feedback (username, course_name, comment) VALUES (?, ?, ?)';

    db.query(sql, [username, course_name, comment], (err) => {
        if (err) {
            console.error('Feedback insert error:', err.message);
            return res.status(500).json({ error: 'An internal error occurred' });
        }
        res.json({ success: true, message: 'Feedback submitted!' });
    });
});

app.get('/api/feedback', requireAuth, (req, res) => {
    db.query('SELECT id, username, course_name, comment, created_at FROM feedback ORDER BY created_at DESC', (err, results) => {
        if (err) {
            console.error('Feedback fetch error:', err.message);
            return res.status(500).json({ error: 'An internal error occurred' });
        }
        res.json(results);
    });
});

// --- Fix: Validate host input, use execFile instead of exec, require admin role ---
app.post('/api/system/diagnostics', requireRole('professor'), (req, res) => {
    const host = req.body.host;

    // Whitelist: only allow IPs and hostnames (no shell metacharacters)
    const hostRegex = /^[a-zA-Z0-9][a-zA-Z0-9.\-]{0,253}[a-zA-Z0-9]$/;
    if (!host || !hostRegex.test(host)) {
        return res.status(400).json({ success: false, output: 'Invalid host. Only alphanumeric hostnames and IPs are allowed.' });
    }

    execFile('ping', ['-c', '1', '-W', '3', host], { timeout: 10000 }, (error, stdout, stderr) => {
        if (error) {
            return res.json({ success: false, output: 'Ping failed or host unreachable.' });
        }
        res.json({ success: true, output: stdout });
    });
});

// --- Fix: Auth required, sanitize filename to prevent path traversal ---
app.post('/api/upload-submission', requireAuth, upload.single('document'), (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'No file uploaded' });

    // Use a random filename to prevent overwrites and path traversal
    const ext = path.extname(req.file.originalname).toLowerCase();
    const safeName = crypto.randomBytes(16).toString('hex') + ext;
    const newPath = path.join(__dirname, 'public/uploads', safeName);
    fs.renameSync(req.file.path, newPath);

    res.json({ success: true, message: 'Submission uploaded successfully.', path: `/uploads/${safeName}` });
});

// --- Fix: Auth required, sanitize filename to prevent path traversal ---
app.get('/api/download-syllabus', requireAuth, (req, res) => {
    const filename = req.query.file;

    if (!filename) {
        return res.status(400).json({ error: 'Filename is required' });
    }

    // Prevent path traversal by stripping directory components
    const safeName = path.basename(filename);
    const filePath = path.join(__dirname, 'public/uploads', safeName);

    // Verify the resolved path is within the uploads directory
    const uploadsDir = path.resolve(__dirname, 'public/uploads');
    if (!path.resolve(filePath).startsWith(uploadsDir)) {
        return res.status(403).json({ error: 'Access denied' });
    }

    res.download(filePath, (err) => {
        if (err) {
            console.error('Download error:', err.message);
            res.status(404).json({ error: 'File not found' });
        }
    });
});

// --- Fix: Auth required, restrict SSRF by validating URL scheme and blocking internal IPs ---
app.post('/api/curriculum/fetch', requireAuth, async (req, res) => {
    const targetUrl = req.body.url;

    if (!targetUrl) {
        return res.status(400).json({ error: 'URL is required' });
    }

    try {
        const parsed = new URL(targetUrl);

        // Only allow http/https
        if (!['http:', 'https:'].includes(parsed.protocol)) {
            return res.status(400).json({ error: 'Only HTTP/HTTPS URLs are allowed' });
        }

        // Block internal/private IP ranges
        const blockedHosts = ['localhost', '127.0.0.1', '0.0.0.0', '::1', '169.254.169.254'];
        if (blockedHosts.includes(parsed.hostname) || parsed.hostname.startsWith('10.') ||
            parsed.hostname.startsWith('192.168.') || parsed.hostname.match(/^172\.(1[6-9]|2\d|3[01])\./)) {
            return res.status(403).json({ error: 'Access to internal resources is not allowed' });
        }

        const response = await axios.get(targetUrl, { timeout: 5000, maxRedirects: 2 });
        res.send(response.data);
    } catch (error) {
        console.error('Curriculum fetch error:', error.message);
        res.status(500).json({ error: 'Error fetching remote curriculum' });
    }
});

// --- Fix: Validate redirect URL to prevent open redirect ---
app.get('/api/redirect', (req, res) => {
    const targetUrl = req.query.continue;

    if (!targetUrl) {
        return res.status(400).json({ error: 'Redirect target is required' });
    }

    // Only allow relative paths (no protocol-based redirects to external sites)
    if (targetUrl.startsWith('/') && !targetUrl.startsWith('//')) {
        return res.redirect(targetUrl);
    }

    return res.status(400).json({ error: 'Invalid redirect target. Only relative paths are allowed.' });
});

// --- Fix: Exclude sensitive fields (password, profile_bio), require auth ---
app.get('/api/users/directory', requireRole('professor'), (req, res) => {
    db.query('SELECT id, username, role, fullname, created_at FROM users', (err, results) => {
        if (err) {
            console.error('User directory error:', err.message);
            return res.status(500).json({ error: 'An internal error occurred' });
        }
        res.json(results);
    });
});

app.listen(port, () => {
    console.log(`Grading Management System running on http://localhost:${port}`);
});
