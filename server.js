const express = require('express');
const http = require('http');
const socketIo = require('socket.io');
const Docker = require('dockerode');
const pty = require('node-pty');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

// UUID function using built-in crypto
const uuidv4 = () => crypto.randomUUID();

const app = express();
const server = http.createServer(app);
const io = socketIo(server, {
    cors: {
        origin: "*",
        methods: ["GET", "POST"]
    }
});

const docker = new Docker();
const JWT_SECRET = 'your-super-secret-jwt-key-change-this-in-production';
const PORT = process.env.PORT || 3000;

// Middleware
app.use(express.json());
app.use(express.static('public'));

// In-memory storage (use database in production)
let users = [
    { 
        id: '1',
        email: 'admin@gmail.com', 
        password: bcrypt.hashSync('admin', 10), 
        role: 'admin', 
        created: new Date().toISOString() 
    },
    { 
        id: '2',
        email: 'user@test.com', 
        password: bcrypt.hashSync('password', 10), 
        role: 'user', 
        created: new Date().toISOString() 
    }
];

let containers = [];
let terminals = new Map();

// Authentication middleware
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.sendStatus(401);
    }

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.sendStatus(403);
        req.user = user;
        next();
    });
};

// Routes
app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        
        const user = users.find(u => u.email === email);
        if (!user || !bcrypt.compareSync(password, user.password)) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        const token = jwt.sign({ 
            id: user.id, 
            email: user.email, 
            role: user.role 
        }, JWT_SECRET);
        
        res.json({ 
            token, 
            user: { 
                id: user.id, 
                email: user.email, 
                role: user.role 
            } 
        });
    } catch (error) {
        res.status(500).json({ error: 'Login failed' });
    }
});

app.get('/api/containers', authenticateToken, (req, res) => {
    try {
        const userContainers = req.user.role === 'admin' 
            ? containers 
            : containers.filter(c => c.owner === req.user.email);
        
        res.json(userContainers);
    } catch (error) {
        res.status(500).json({ error: 'Failed to fetch containers' });
    }
});

app.post('/api/containers', authenticateToken, async (req, res) => {
    try {
        const { name, image, cpu, memory } = req.body;
        
        // Check user limits
        const userContainers = containers.filter(c => c.owner === req.user.email);
        if (req.user.role === 'user' && userContainers.length >= 1) {
            return res.status(400).json({ error: 'User limit reached (1 container max)' });
        }

        // Validate inputs
        if (!name || !image) {
            return res.status(400).json({ error: 'Name and image are required' });
        }

        console.log(`Creating container: ${name} with image: ${image}`);

        // Create Docker container
        const container = await docker.createContainer({
            Image: image,
            name: `vps-${name}-${Date.now()}`,
            Cmd: ['/bin/bash'],
            Tty: true,
            OpenStdin: true,
            AttachStdin: true,
            AttachStdout: true,
            AttachStderr: true,
            Memory: parseInt(memory.replace('g', '')) * 1024 * 1024 * 1024, // Convert GB to bytes
            CpuShares: parseInt(cpu) * 1024,
            WorkingDir: '/root',
            Env: ['TERM=xterm-256color'],
            HostConfig: {
                Memory: parseInt(memory.replace('g', '')) * 1024 * 1024 * 1024,
                CpuShares: parseInt(cpu) * 1024
            }
        });

        await container.start();
        
        const containerInfo = await container.inspect();
        
        const newContainer = {
            id: uuidv4(),
            dockerId: container.id,
            name,
            image,
            cpu,
            memory,
            status: 'running',
            owner: req.user.email,
            created: new Date().toISOString(),
            ipAddress: containerInfo.NetworkSettings.IPAddress || 'N/A'
        };

        containers.push(newContainer);
        console.log(`Container created successfully: ${newContainer.id}`);
        res.json(newContainer);
        
    } catch (error) {
        console.error('Container creation error:', error);
        res.status(500).json({ error: 'Failed to create container: ' + error.message });
    }
});

app.post('/api/containers/:id/start', authenticateToken, async (req, res) => {
    try {
        const containerData = containers.find(c => c.id === req.params.id);
        if (!containerData) {
            return res.status(404).json({ error: 'Container not found' });
        }

        // Check ownership
        if (req.user.role !== 'admin' && containerData.owner !== req.user.email) {
            return res.status(403).json({ error: 'Access denied' });
        }

        const container = docker.getContainer(containerData.dockerId);
        await container.start();
        
        containerData.status = 'running';
        res.json({ message: 'Container started successfully' });
        
    } catch (error) {
        console.error('Start container error:', error);
        res.status(500).json({ error: 'Failed to start container: ' + error.message });
    }
});

app.post('/api/containers/:id/stop', authenticateToken, async (req, res) => {
    try {
        const containerData = containers.find(c => c.id === req.params.id);
        if (!containerData) {
            return res.status(404).json({ error: 'Container not found' });
        }

        // Check ownership
        if (req.user.role !== 'admin' && containerData.owner !== req.user.email) {
            return res.status(403).json({ error: 'Access denied' });
        }

        const container = docker.getContainer(containerData.dockerId);
        await container.stop();
        
        containerData.status = 'stopped';
        res.json({ message: 'Container stopped successfully' });
        
    } catch (error) {
        console.error('Stop container error:', error);
        res.status(500).json({ error: 'Failed to stop container: ' + error.message });
    }
});

app.delete('/api/containers/:id', authenticateToken, async (req, res) => {
    try {
        const containerIndex = containers.findIndex(c => c.id === req.params.id);
        if (containerIndex === -1) {
            return res.status(404).json({ error: 'Container not found' });
        }

        const containerData = containers[containerIndex];
        
        // Check ownership
        if (req.user.role !== 'admin' && containerData.owner !== req.user.email) {
            return res.status(403).json({ error: 'Access denied' });
        }

        const container = docker.getContainer(containerData.dockerId);
        
        try {
            await container.stop();
        } catch (e) {
            // Container might already be stopped
            console.log('Container already stopped or not running');
        }
        
        await container.remove();
        containers.splice(containerIndex, 1);
        
        res.json({ message: 'Container deleted successfully' });
        
    } catch (error) {
        console.error('Delete container error:', error);
        res.status(500).json({ error: 'Failed to delete container: ' + error.message });
    }
});

// Socket.IO for real-time terminal
io.on('connection', (socket) => {
    console.log('Client connected:', socket.id);

    socket.on('start-terminal', async (data) => {
        try {
            const { containerId, token } = data;
            
            // Verify JWT token
            const decoded = jwt.verify(token, JWT_SECRET);
            
            const containerData = containers.find(c => c.id === containerId);
            if (!containerData) {
                socket.emit('terminal-error', 'Container not found');
                return;
            }

            // Check ownership
            if (decoded.role !== 'admin' && containerData.owner !== decoded.email) {
                socket.emit('terminal-error', 'Access denied');
                return;
            }

            // Create terminal session
            const terminal = pty.spawn('docker', [
                'exec', '-it', containerData.dockerId, '/bin/bash'
            ], {
                name: 'xterm-color',
                cols: 80,
                rows: 30,
                cwd: process.env.HOME,
                env: process.env
            });

            terminals.set(socket.id, terminal);

            terminal.on('data', (data) => {
                socket.emit('terminal-output', data);
            });

            terminal.on('exit', () => {
                socket.emit('terminal-exit');
                terminals.delete(socket.id);
            });

            socket.emit('terminal-ready');

        } catch (error) {
            console.error('Terminal error:', error);
            socket.emit('terminal-error', 'Authentication failed');
        }
    });

    socket.on('terminal-input', (data) => {
        const terminal = terminals.get(socket.id);
        if (terminal) {
            terminal.write(data);
        }
    });

    socket.on('disconnect', () => {
        const terminal = terminals.get(socket.id);
        if (terminal) {
            terminal.kill();
            terminals.delete(socket.id);
        }
        console.log('Client disconnected:', socket.id);
    });
});

// Serve frontend
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Health check endpoint
app.get('/api/health', (req, res) => {
    res.json({ 
        status: 'OK', 
        timestamp: new Date().toISOString(),
        containers: containers.length,
        users: users.length 
    });
});

// Start server
server.listen(PORT, '0.0.0.0', () => {
    console.log(`🚀 VPS Panel Server Started!`);
    console.log(`📱 Local: http://localhost:${PORT}`);
    console.log(`🌐 Network: http://0.0.0.0:${PORT}`);
    console.log(`📊 Health: http://localhost:${PORT}/api/health`);
    console.log(`🐳 Docker Status: ${docker ? 'Connected' : 'Disconnected'}`);
});

// Graceful shutdown
process.on('SIGTERM', () => {
    console.log('SIGTERM received, shutting down gracefully');
    server.close(() => {
        console.log('Server closed');
        process.exit(0);
    });
});