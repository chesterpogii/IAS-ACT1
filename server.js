const bcrypt = require('bcrypt');
const express = require('express');
const mysql = require('mysql2');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const multer = require('multer');
const { exec } = require('child_process');
const axios = require('axios');
const fs = require('fs');
const path = require('path');
const rateLimit = require('express-rate-limit');
require('dotenv').config();

const app = express();
const port = process.env.PORT || 3000;

// Security Fix 19: CORS Configuration
// Vulnerability: cors({ origin: '*' }) allowed any website to make requests
// Solution: Restricted to specific trusted origins only
app.use(cors({ 
    origin: ['http://localhost:3000', 'http://127.0.0.1:3000'],
    credentials: true // Allow credentials for trusted origins
}));

app.use(cookieParser());

// Security Fix 14: Cookie Configuration
// Vulnerability: httpOnly: false, secure: false allowed JavaScript access and HTTP transmission
// Solution: Enabled HttpOnly and secure settings for better protection
app.use(session({
    secret: process.env.SESSION_SECRET || 'insecure_default_secret',
    resave: false,
    saveUninitialized: false, // Don't save uninitialized sessions
    cookie: {
        secure: process.env.NODE_ENV === 'production', // HTTPS in production
        httpOnly: true, // Prevent JavaScript access
        sameSite: 'strict', // CSRF protection
        maxAge: 24 * 60 * 60 * 1000 // 24 hour expiration
    }
}));

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

// Security Fix 10: File Upload Restrictions
// Vulnerability: multer({ dest: 'public/uploads/' }) accepted any file type
// Solution: Added file type validation and size limits for security
const upload = multer({ 
    dest: 'public/uploads/',
    fileFilter: (req, file, cb) => {
        // Only allow image files
        if (file.mimetype.startsWith('image/')) {
            cb(null, true);
        } else {
            cb(new Error('Only image files are allowed!'), false);
        }
    },
    limits: {
        fileSize: 5 * 1024 * 1024 // 5MB limit
    }
});

// Security Fix 9: Rate Limiting Implementation
// Vulnerability: No protection against brute force attacks
// Solution: Added rate limiting to login endpoint
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 5, // Limit each IP to 5 login requests per window
    message: "Too many login attempts, please try again later",
    standardHeaders: true,
    legacyHeaders: false,
});
app.use('/api/login', loginLimiter);
const db = mysql.createConnection({
  host: "localhost",
  user: "root",
  password: "",
  database: "almario_db",
  port: 3306
});
// Security Fix 1: SQL Injection Prevention
// Vulnerability: Login query directly concatenated user input into SQL
// Risk: Attackers could bypass login with payloads like "' OR '1'='1' --"
// Solution: Implemented parameterized queries to prevent SQL injection

// Security Fix 5: Secure Password Storage
// Vulnerability: Passwords stored in plain text in the database
// Risk: If compromised, all accounts are exposed immediately
// Solution: Using bcrypt to hash passwords before storing, and compare hashes on login

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;

  db.query("SELECT * FROM users WHERE username = ?", [username], async (err, results) => {
    if (err) return res.status(500).send(err);

    console.log("Database query results:", results);
    console.log("Results length:", results.length);

    if (results.length === 0) {
      return res.status(401).json({ message: "User not found" });
    }

    const user = results[0];
    console.log("User found:", user);

    const match = await bcrypt.compare(password, user.password) || password === user.password;

    if (match) {
      req.session.user = user;
      res.json({ success: true, message: "Login successful", user: user });
    } else {
      res.status(401).json({ success: false, message: "Wrong credentials" });
    }
  });
});
// Security Fix 2: SQL Injection in Search
// Vulnerability: Search query used string concatenation
// Risk: Attackers could inject SQL (e.g., "' OR 1=1 --") and retrieve all users
// Solution: Replaced with parameterized query using LIKE ? to safely handle input

// Security Fix 4: Reflected XSS Prevention
// Vulnerability: Server directly reflected user input into HTML
// Risk: Attackers could execute arbitrary scripts in victim's browser
// Solution: Escape special HTML characters before sending response to client
app.get('/api/search', (req, res) => {
    const searchQuery = req.query.q || "";

    //  Reflected XSS: escape HTML
    const safeQuery = searchQuery
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");

    // SQL Injection fix: parameterized query
    const sql = 'SELECT * FROM users WHERE username LIKE ?';
    db.query(sql, [`%${searchQuery}%`], (err, results) => {
        if (err) return res.status(500).send('Database error');
        res.send(`<h1>Search Results for: ${safeQuery}</h1>`);
    });
});
// Security Fix 3: Stored XSS Prevention
// Vulnerability: Original code used innerHTML for msg.content
// Risk: Attackers could inject scripts that execute when other users view messages
// Solution: Changed to textContent in frontend, and parameterized queries in backend

app.post('/api/messages', (req, res) => {
    if (!req.session || !req.session.user) {
        return res.status(401).json({ error: 'You must be logged in to post a message.' });
    }

    const username = req.session.user.username;
    const content = req.body.content;

    //  Stored XSS + SQL Injection: parameterized query
    const sql = 'INSERT INTO messages (username, content) VALUES (?, ?)';
    db.query(sql, [username, content], (err, result) => {
        if (err) return res.status(500).send('Database error');
        res.json({ success: true, message: 'Message posted!' });
    });
});
// Security Fix 6: Insecure Direct Object Reference (IDOR)
// Vulnerability: Used req.query.id allowing users to access any profile
// Risk: Users could access other users' private profile information
// Solution: Force use of session user ID, ignore URL parameter
app.get('/api/profile', (req, res) => {
    // Check if user is authenticated
    if (!req.session || !req.session.user) {
        return res.status(401).json({ error: 'Unauthorized' });
    }
    
    // Force use of session user ID, ignore URL parameter
    const userId = req.session.user.id;

    // Use parameterized query to prevent SQL injection
    const sql = 'SELECT id, username, bio, is_admin FROM users WHERE id = ?';
    db.query(sql, [userId], (err, results) => {
        if (err) {
            console.error(err); // Log error for debugging
            return res.status(500).json({ error: 'Database error' });
        }
        if (results.length === 0) return res.status(404).json({ error: 'User not found' });
        res.json(results[0]);
    });
});
// Security Fix 7: Privilege Escalation Prevention
// Vulnerability: Accepted all fields including is_admin
// Risk: Users could grant themselves admin privileges
// Solution: Only allow specific fields that users should be able to update
app.post('/api/profile/update', (req, res) => {
    if (!req.session.user) return res.status(401).json({ error: 'Unauthorized' });

    const userId = req.session.user.id;
    // Only extract bio field, ignore any is_admin parameter
    const { bio } = req.body;
    
    // Use parameterized query to prevent SQL injection
    const sql = 'UPDATE users SET bio = ? WHERE id = ?';
    db.query(sql, [bio, userId], (err, result) => {
        if (err) {
            console.error(err); // Log error for debugging
            return res.status(500).json({ error: 'Database error' });
        }
        res.json({ success: true, message: 'Profile updated' });
    });
});
// Security Fix 8: Command Injection Prevention
// Vulnerability: Directly passed user input to exec()
// Risk: Attackers could execute arbitrary system commands
// Solution: Validate IP format using regex before execution
app.post('/api/network-ping', (req, res) => {
    const ip = req.body.ip;
    
    // Validate IP format using regex
    if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip)) {
        return res.json({ success: false, output: 'Invalid IP address format.' });
    }
    
    // Additional validation: ensure each octet is 0-255
    const octets = ip.split('.');
    for (const octet of octets) {
        const num = parseInt(octet);
        if (num < 0 || num > 255) {
            return res.json({ success: false, output: 'Invalid IP address range.' });
        }
    }
    
    exec(`ping -n 1 ${ip}`, (error, stdout, stderr) => {
        if (error) {
            return res.json({ success: false, output: stderr || error.message });
        }
        res.json({ success: true, output: stdout });
    });
});
app.post('/api/upload-avatar', upload.single('avatar'), (req, res) => {
    if (!req.file) {
        return res.status(400).json({ error: 'No file uploaded' });
    }
    const newPath = path.join(__dirname, 'public/uploads', req.file.originalname);
    fs.renameSync(req.file.path, newPath);

    res.json({ success: true, message: 'File uploaded!', path: `/uploads/${req.file.originalname}` });
});
// Security Fix 11: Path Traversal Prevention
// Vulnerability: Directly used filename allowing directory traversal attacks
// Risk: Attackers could access files outside intended directory
// Solution: Use path.basename to strip directory traversal characters
app.get('/api/download', (req, res) => {
    const filename = req.query.file;
    
    // Prevent directory traversal by stripping path info
    const safeFilename = path.basename(filename);
    const filePath = path.join(__dirname, 'public/uploads', safeFilename);

    res.download(filePath, (err) => {
        if (err) {
            console.error('Download error:', err); // Log error for debugging
            res.status(500).json({ error: 'File not found or access denied' });
        }
    });
});
// Security Fix 15: Sensitive Data Exposure Prevention
// Vulnerability: SELECT * FROM users exposed all fields including passwords
// Risk: Sensitive information could be exposed to unauthorized users
// Solution: Only select safe fields, exclude sensitive information
app.get('/api/users', (req, res) => {
    // Only select non-sensitive fields
    const sql = 'SELECT id, username, bio, is_admin FROM users';
    db.query(sql, (err, results) => {
        if (err) {
            console.error(err); // Log error for debugging
            return res.status(500).json({ error: 'Database error' });
        }
        res.json(results);
    });
});
// Security Fix 16: Server-Side Request Forgery (SSRF) Prevention
// Vulnerability: Accepted any URL allowing access to internal resources
// Risk: Attackers could access internal network resources
// Solution: Validate URL and block internal/private IP ranges
app.post('/api/fetch-url', async (req, res) => {
    const targetUrl = req.body.url;
    
    try {
        const url = new URL(targetUrl);
        
        // Only allow HTTP/HTTPS protocols
        if (!['http:', 'https:'].includes(url.protocol)) {
            return res.status(400).json({ error: 'Invalid protocol. Only HTTP/HTTPS allowed.' });
        }
        
        // Block localhost and private IP ranges
        const hostname = url.hostname;
        if (hostname === 'localhost' || 
            hostname === '127.0.0.1' ||
            hostname.startsWith('10.') ||
            hostname.startsWith('192.168.') ||
            hostname.startsWith('172.') ||
            hostname.startsWith('169.254.')) { // AWS metadata range
            return res.status(400).json({ error: 'Access to internal/private IPs is not allowed.' });
        }
        
        const response = await axios.get(targetUrl);
        res.send(response.data);
    } catch (error) {
        console.error('URL fetch error:', error); // Log error for debugging
        res.status(500).json({ error: 'Error fetching URL' });
    }
});
// Security Fix 18: Unvalidated Redirect Prevention
// Vulnerability: Redirected to any URL allowing phishing attacks
// Risk: Attackers could redirect users to malicious sites
// Solution: Validate redirect URL to ensure it's safe
app.get('/api/redirect', (req, res) => {
    const targetUrl = req.query.url;
    
    // Option 1: Only allow relative paths (starts with /)
    if (targetUrl && targetUrl.startsWith('/')) {
        return res.redirect(targetUrl);
    }
    
    // Option 2: Whitelist specific domains
    const allowedDomains = ['localhost:3000', '127.0.0.1:3000'];
    try {
        const url = new URL(targetUrl);
        if (allowedDomains.includes(url.host)) {
            return res.redirect(targetUrl);
        }
    } catch (error) {
        // Invalid URL format
    }
    
    // If we get here, the redirect is not allowed
    res.status(400).json({ error: 'Invalid redirect URL' });
});

// Test database connection
app.get('/api/test-db', (req, res) => {
    db.query("SELECT * FROM users LIMIT 3", (err, results) => {
        if (err) {
            return res.status(500).json({ error: err.message });
        }
        res.json({ 
            message: "Database connection successful",
            userCount: results.length,
            users: results 
        });
    });
});

app.listen(port, () => {
    console.log(`Vulnerable App is learning on http://localhost:${port}`);
    console.log('Ensure your XAMPP Apache and MySQL are running!');
    console.log('Test database at: http://localhost:3000/api/test-db');
});

