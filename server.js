const express = require('express');
const cors = require('cors');
const dotenv = require('dotenv');
const mysql = require('mysql2/promise');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const WebSocket = require('ws');

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors({
    origin: process.env.FRONTEND_URL || 'http://localhost:8080'
}));
app.use(express.json());

// Database Connection Pool
const pool = mysql.createPool({
    host: process.env.DB_HOST || 'localhost',
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME || 'idle_mu',
    port: process.env.DB_PORT || 3306,
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

// Test database connection
pool.getConnection()
    .then(connection => {
        console.log('✓ Database connected successfully');
        connection.release();
    })
    .catch(err => {
        console.error('✗ Database connection failed:', err.message);
    });

// JWT Middleware
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ error: 'Access token required' });
    }

    jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
        if (err) {
            return res.status(403).json({ error: 'Invalid token' });
        }
        req.user = user;
        next();
    });
};

// ===== ROUTES =====

// Health Check
app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', message: 'Idle-Mu API is running' });
});

// Register
app.post('/api/auth/register', async (req, res) => {
    try {
        const { username, email, password } = req.body;

        // Validation
        if (!username || !email || !password) {
            return res.status(400).json({ error: 'All fields are required' });
        }

        if (password.length < 6) {
            return res.status(400).json({ error: 'Password must be at least 6 characters' });
        }

        // Check if user exists
        const [existingUsers] = await pool.query(
            'SELECT id FROM users WHERE username = ? OR email = ?',
            [username, email]
        );

        if (existingUsers.length > 0) {
            return res.status(400).json({ error: 'Username or email already exists' });
        }

        // Hash password
        const passwordHash = await bcrypt.hash(password, 10);

        // Create user
        const [result] = await pool.query(
            'INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)',
            [username, email, passwordHash]
        );

        res.status(201).json({
            message: 'User registered successfully',
            userId: result.insertId
        });
    } catch (error) {
        console.error('Register error:', error);
        res.status(500).json({ error: 'Registration failed' });
    }
});

// Login
app.post('/api/auth/login', async (req, res) => {
    try {
        const { username, password } = req.body;

        if (!username || !password) {
            return res.status(400).json({ error: 'Username and password are required' });
        }

        // Get user
        const [users] = await pool.query(
            'SELECT id, username, email, password_hash FROM users WHERE username = ? AND is_active = TRUE',
            [username]
        );

        if (users.length === 0) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        const user = users[0];

        // Verify password
        const validPassword = await bcrypt.compare(password, user.password_hash);
        if (!validPassword) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        // Update last login
        await pool.query(
            'UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?',
            [user.id]
        );

        // Generate JWT
        const token = jwt.sign(
            { userId: user.id, username: user.username },
            process.env.JWT_SECRET,
            { expiresIn: '7d' }
        );

        res.json({
            message: 'Login successful',
            token,
            user: {
                id: user.id,
                username: user.username,
                email: user.email
            }
        });
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ error: 'Login failed' });
    }
});

// Get User's Characters
app.get('/api/characters', authenticateToken, async (req, res) => {
    try {
        const [characters] = await pool.query(
            'SELECT * FROM characters WHERE user_id = ?',
            [req.user.userId]
        );

        res.json({ characters });
    } catch (error) {
        console.error('Get characters error:', error);
        res.status(500).json({ error: 'Failed to fetch characters' });
    }
});

// Create Character
app.post('/api/characters', authenticateToken, async (req, res) => {
    try {
        const { name, characterClass } = req.body;

        if (!name || !characterClass) {
            return res.status(400).json({ error: 'Name and class are required' });
        }

        // Check if name is taken
        const [existing] = await pool.query(
            'SELECT id FROM characters WHERE name = ?',
            [name]
        );

        if (existing.length > 0) {
            return res.status(400).json({ error: 'Character name already taken' });
        }

        // Base stats by class
        const baseStats = {
            'Dark Knight': { strength: 28, agility: 20, vitality: 25, energy: 10 },
            'Dark Wizard': { strength: 18, agility: 18, vitality: 15, energy: 30 },
            'Fairy Elf': { strength: 22, agility: 25, vitality: 20, energy: 15 },
            'Magic Gladiator': { strength: 26, agility: 20, vitality: 20, energy: 16 },
            'Dark Lord': { strength: 26, agility: 20, vitality: 25, energy: 15 }
        };

        const stats = baseStats[characterClass] || baseStats['Dark Knight'];

        const [result] = await pool.query(
            `INSERT INTO characters 
            (user_id, name, class, strength, agility, vitality, energy, current_hp, current_mana) 
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [
                req.user.userId,
                name,
                characterClass,
                stats.strength,
                stats.agility,
                stats.vitality,
                stats.energy,
                stats.vitality * 10,
                stats.energy * 10
            ]
        );

        res.status(201).json({
            message: 'Character created successfully',
            characterId: result.insertId
        });
    } catch (error) {
        console.error('Create character error:', error);
        res.status(500).json({ error: 'Failed to create character' });
    }
});

// Get Leaderboard
app.get('/api/leaderboard', async (req, res) => {
    try {
        const [leaderboard] = await pool.query('SELECT * FROM leaderboard');
        res.json({ leaderboard });
    } catch (error) {
        console.error('Leaderboard error:', error);
        res.status(500).json({ error: 'Failed to fetch leaderboard' });
    }
});

// Start Server
const server = app.listen(PORT, () => {
    console.log(`🚀 Idle-Mu API running on port ${PORT}`);
});

// WebSocket Server
const wss = new WebSocket.Server({ server });

wss.on('connection', (ws) => {
    console.log('Client connected via WebSocket');

    ws.on('message', (message) => {
        console.log('Received:', message.toString());
        // Handle real-time game events
    });

    ws.on('close', () => {
        console.log('Client disconnected');
    });
});

// Graceful shutdown
process.on('SIGINT', async () => {
    console.log('\nShutting down gracefully...');
    await pool.end();
    server.close(() => {
        console.log('Server closed');
        process.exit(0);
    });
});
