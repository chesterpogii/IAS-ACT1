# Bash Commands for Security Vulnerability Fixes

## Quick Setup Commands

### 1. Navigate to Project Directory
```bash
cd "c:\Users\kalei don\IAS-security-vulnerabilities"
```

### 2. Install Dependencies
```bash
npm install
```

### 3. Install Security Packages
```bash
npm install express-rate-limit bcrypt cors multer mysql2 express-session cookie-parser axios
```

### 4. Start Application
```bash
npm start
```

## Development Commands

### Start Server with Auto-Restart
```bash
npm run dev
```

### View Server Logs
```bash
node server.js
```

### Check Node Version
```bash
node --version
```

### Check NPM Version
```bash
npm --version
```

## Database Commands

### Reset Database (via XAMPP)
1. Open phpMyAdmin: http://localhost/phpmyadmin
2. Drop `cvu_database` if exists
3. Create new `cvu_database`
4. Import `schema.sql`

### Test Database Connection
```bash
# Create test script
echo "const mysql = require('mysql2'); const db = mysql.createConnection({ host: 'localhost', user: 'root', password: '', database: 'cvu_database' }); db.connect(err => { if(err) console.error('Connection failed:', err); else console.log('Database connected successfully!'); db.end(); });" > test-db.js
node test-db.js
del test-db.js
```

## Port Management

### Kill Process on Port 3000
```bash
netstat -ano | findstr :3000
taskkill /PID <PID> /F
```

### Find Available Ports
```bash
netstat -an | findstr LISTEN
```

### Test Port Availability
```bash
telnet localhost 3000
```

## File Management

### Create Uploads Directory
```bash
mkdir public\uploads
```

### Check File Permissions
```bash
icacls public\uploads
```

### Clean Upload Directory
```bash
del /Q public\uploads\*
```

## Security Testing Commands

### Test SQL Injection
```bash
curl -X POST http://localhost:3000/api/login -H "Content-Type: application/json" -d "{\"username\": \"' OR '1'='1' -- \", \"password\": \"anything\"}"
```

### Test XSS
```bash
curl -X GET "http://localhost:3000/api/search?q=<script>alert('XSS')</script>"
```

### Test File Upload
```bash
curl -X POST -F "avatar=@test.txt" http://localhost:3000/api/upload-avatar
```

### Test Rate Limiting
```bash
for /L %i in (1,1,10) do curl -X POST http://localhost:3000/api/login -H "Content-Type: application/json" -d "{\"username\": \"test\", \"password\": \"test\"}"
```

## Debugging Commands

### Check Running Services
```bash
tasklist | findstr node
tasklist | findstr mysql
tasklist | findstr apache
```

### Restart Services
```bash
# Restart Node.js
taskkill /F /IM node.exe
npm start

# Restart MySQL (via XAMPP Control Panel)
# Restart Apache (via XAMPP Control Panel)
```

### Clear NPM Cache
```bash
npm cache clean --force
```

### Reinstall Dependencies
```bash
rmdir /s node_modules
del package-lock.json
npm install
```

## Environment Setup

### Set Environment Variables
```bash
set NODE_ENV=production
set SESSION_SECRET=your_secure_secret_here
```

### Create .env File
```bash
echo PORT=3000 > .env
echo SESSION_SECRET=your_secure_session_secret_here_change_this_in_production >> .env
echo NODE_ENV=development >> .env
```

## Monitoring Commands

### Monitor Server Logs
```bash
node server.js > server.log 2>&1
type server.log
```

### Real-time Log Monitoring
```bash
tail -f server.log
```

### Check Network Connections
```bash
netstat -an | findstr :3000
```

## Cleanup Commands

### Clean Temporary Files
```bash
del /Q /S *.tmp
del /Q /S *.log
```

### Reset Everything
```bash
# Stop all processes
taskkill /F /IM node.exe

# Clean and reinstall
rmdir /s node_modules
del package-lock.json
npm cache clean --force
npm install

# Restart
npm start
```

## XAMPP Commands

### Start XAMPP Services (Command Line)
```bash
cd C:\xampp
xampp_start.exe
```

### Check XAMPP Status
```bash
xampp_cli.exe status
```

### Start Specific Services
```bash
xampp_cli.exe start apache
xampp_cli.exe start mysql
```

## Security Hardening Commands

### Check File Permissions
```bash
icacls . /grant Users:(OI)(CI)F
```

### Set Secure Permissions
```bash
icacls public\uploads /remove Users
icacls public\uploads /grant IIS_IUSRS:(OI)(CI)F
```

## Package Management

### Update All Packages
```bash
npm update
```

### Check for Security Vulnerabilities
```bash
npm audit
```

### Fix Security Issues
```bash
npm audit fix
```

### List Installed Packages
```bash
npm list
```

## Performance Commands

### Monitor Memory Usage
```bash
wmic process where name="node.exe" get ProcessId,PageFileUsage,WorkingSetSize
```

### Monitor CPU Usage
```bash
wmic path win32_perfrawdata_perfproc_process get Name,PercentProcessorTime
```

## Backup Commands

### Backup Database
```bash
mysqldump -u root -p cvu_database > backup.sql
```

### Restore Database
```bash
mysql -u root -p cvu_database < backup.sql
```

### Backup Project Files
```bash
xcopy /E /I . ..\backup\%date:~-4,4%%date:~-10,2%%date:~-7,2%
```

## Quick Reference

### Essential Commands (Copy-Paste Ready)
```bash
# Complete Setup
cd "c:\Users\kalei don\IAS-security-vulnerabilities"
npm install express-rate-limit
npm start

# Reset Everything
taskkill /F /IM node.exe
rmdir /s node_modules
del package-lock.json
npm cache clean --force
npm install
npm start

# Test Vulnerabilities
curl -X POST http://localhost:3000/api/login -H "Content-Type: application/json" -d "{\"username\": \"' OR '1'='1' -- \", \"password\": \"anything\"}"
curl -X GET "http://localhost:3000/api/search?q=<script>alert('XSS')</script>"
```

## Common Error Solutions

### "Port already in use"
```bash
netstat -ano | findstr :3000
taskkill /PID <PID> /F
```

### "Cannot connect to database"
```bash
# Check XAMPP MySQL service
# Verify database exists in phpMyAdmin
# Test connection with test-db.js script above
```

### "Module not found"
```bash
npm install <module-name>
```

### "Permission denied"
```bash
# Run Command Prompt as Administrator
# Check file/folder permissions
```

## Development Workflow

### Daily Development Setup
```bash
cd "c:\Users\kalei don\IAS-security-vulnerabilities"
npm start
# Open another terminal for testing
```

### Testing Workflow
```bash
# Test each vulnerability fix
# 1. SQL Injection test
# 2. XSS test  
# 3. File upload test
# 4. Rate limiting test
# 5. Authentication test
```

### Production Deployment
```bash
set NODE_ENV=production
npm start
```

These commands provide a comprehensive toolkit for managing, testing, and troubleshooting the security vulnerability application.
