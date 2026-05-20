const express = require('express');
const session = require('express-session');
const bodyParser = require('body-parser');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const path = require('path');

const app = express();
const PORT = 3000;

// Middleware
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(express.static('public'));
app.use(session({
    secret: 'lending-system-secret-key-2024',
    resave: false,
    saveUninitialized: false,
    cookie: { maxAge: 24 * 60 * 60 * 1000 }
}));

// Database setup
const db = new sqlite3.Database('./lending.db');

// Create all tables
db.serialize(() => {
    // Users table with loan limit
    db.run(`
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            fullname TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT,
            balance REAL DEFAULT 0,
            loan_limit REAL DEFAULT 0,
            total_borrowed REAL DEFAULT 0,
            is_admin INTEGER DEFAULT 0,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    `);
    
    // Transactions table
    db.run(`
        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            amount REAL,
            type TEXT,
            description TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    `);
    
    // Loans table with 25% interest
    db.run(`
        CREATE TABLE IF NOT EXISTS loans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            principal REAL NOT NULL,
            interest_rate REAL DEFAULT 25,
            interest_amount REAL DEFAULT 0,
            total_due REAL NOT NULL,
            remaining_balance REAL NOT NULL,
            due_date DATE NOT NULL,
            status TEXT DEFAULT 'active',
            late_fee_charged REAL DEFAULT 0,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    `);
    
    // Repayments table
    db.run(`
        CREATE TABLE IF NOT EXISTS repayments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            amount REAL,
            phone_number TEXT,
            provider TEXT,
            transaction_id TEXT UNIQUE,
            status TEXT DEFAULT 'pending',
            description TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            processed_at DATETIME,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    `);
    
    // Late fees table
    db.run(`
        CREATE TABLE IF NOT EXISTS late_fees (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            loan_id INTEGER,
            user_id INTEGER,
            amount REAL,
            days_late INTEGER,
            paid INTEGER DEFAULT 0,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(loan_id) REFERENCES loans(id),
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    `);
    
    // Create default admin
    db.get("SELECT * FROM users WHERE username = 'admin'", async (err, row) => {
        if (!row) {
            const hashedPassword = await bcrypt.hash('admin123', 10);
            db.run("INSERT INTO users (username, password, fullname, email, phone, is_admin, balance, loan_limit) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                ['admin', hashedPassword, 'System Admin', 'admin@lendflow.com', '0700000000', 1, 0, 0]);
            console.log('✅ Default admin created - Username: admin, Password: admin123');
        }
    });
});

// ============ MIDDLEWARE ============
function requireAuth(req, res, next) {
    if (!req.session.userId) {
        return res.status(401).json({ error: 'Please login first' });
    }
    next();
}

function requireAdmin(req, res, next) {
    if (!req.session.userId || !req.session.isAdmin) {
        return res.status(403).json({ error: 'Admin access required' });
    }
    next();
}

// ============ AUTH ROUTES ============
app.post('/api/register', async (req, res) => {
    const { username, password, fullname, email, phone } = req.body;
    
    if (!username || !password || !fullname || !email) {
        return res.status(400).json({ error: 'All fields required' });
    }
    
    const hashedPassword = await bcrypt.hash(password, 10);
    
    db.run("INSERT INTO users (username, password, fullname, email, phone, balance, loan_limit, total_borrowed) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [username, hashedPassword, fullname, email, phone || '', 0, 0, 0],
        function(err) {
            if (err) {
                return res.status(400).json({ error: 'Username already exists' });
            }
            res.json({ success: true, message: 'Registration successful! Please login.' });
        });
});

app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    
    db.get("SELECT * FROM users WHERE username = ?", [username], async (err, user) => {
        if (err || !user) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }
        
        const validPassword = await bcrypt.compare(password, user.password);
        if (!validPassword) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }
        
        req.session.userId = user.id;
        req.session.username = user.username;
        req.session.isAdmin = user.is_admin === 1;
        
        res.json({ 
            success: true, 
            isAdmin: user.is_admin === 1,
            message: 'Login successful'
        });
    });
});

app.get('/api/me', requireAuth, (req, res) => {
    db.get("SELECT id, username, fullname, email, phone, balance, loan_limit, total_borrowed, is_admin FROM users WHERE id = ?",
        [req.session.userId],
        (err, user) => {
            if (err) {
                return res.status(500).json({ error: 'Database error' });
            }
            res.json(user);
        });
});

app.get('/api/transactions', requireAuth, (req, res) => {
    db.all("SELECT * FROM transactions WHERE user_id = ? ORDER BY created_at DESC LIMIT 50",
        [req.session.userId],
        (err, transactions) => {
            if (err) {
                return res.status(500).json({ error: 'Database error' });
            }
            res.json(transactions);
        });
});

app.post('/api/logout', (req, res) => {
    req.session.destroy();
    res.json({ success: true });
});

// ============ LOAN ROUTES (25% Interest + Loan Limits) ============
app.post('/api/admin/create-loan', requireAdmin, (req, res) => {
    const { userId, amount, dueDate } = req.body;
    const interestRate = 25; // 25% interest
    const interestAmount = amount * (interestRate / 100);
    const totalDue = amount + interestAmount;
    
    if (!userId || !amount || !dueDate) {
        return res.status(400).json({ error: 'User ID, amount, and due date required' });
    }
    
    if (amount <= 0) {
        return res.status(400).json({ error: 'Amount must be positive' });
    }
    
    db.get("SELECT * FROM users WHERE id = ?", [userId], (err, user) => {
        if (err || !user) {
            return res.status(404).json({ error: 'User not found' });
        }
        
        // Check loan limit
        const newTotalBorrowed = (user.total_borrowed || 0) + amount;
        if (newTotalBorrowed > user.loan_limit && user.loan_limit > 0) {
            return res.status(400).json({ 
                error: `Loan limit exceeded! Limit: UGX ${user.loan_limit.toLocaleString()}, Already borrowed: UGX ${(user.total_borrowed || 0).toLocaleString()}, Requested: UGX ${amount.toLocaleString()}` 
            });
        }
        
        // Create loan record with 25% interest
        db.run(`INSERT INTO loans (user_id, principal, interest_rate, interest_amount, total_due, remaining_balance, due_date, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'active')`,
            [userId, amount, interestRate, interestAmount, totalDue, totalDue, dueDate],
            function(err) {
                if (err) {
                    console.error(err);
                    return res.status(500).json({ error: 'Failed to create loan' });
                }
                
                // Update user balance and total borrowed
                db.run("UPDATE users SET balance = balance + ?, total_borrowed = total_borrowed + ? WHERE id = ?", 
                    [amount, amount, userId]);
                
                // Log transaction
                db.run(`INSERT INTO transactions (user_id, amount, type, description) 
                        VALUES (?, ?, ?, ?)`,
                    [userId, amount, 'credit', `💰 Loan disbursed: UGX ${amount.toLocaleString()} (25% interest, due: ${dueDate})`]);
                
                res.json({ success: true, loanId: this.lastID, message: `Loan of UGX ${amount.toLocaleString()} created with 25% interest. Total due: UGX ${totalDue.toLocaleString()}` });
            });
    });
});

// ADMIN: Set or update user loan limit
app.post('/api/admin/set-loan-limit', requireAdmin, (req, res) => {
    const { userId, loanLimit } = req.body;
    
    if (!userId || loanLimit === undefined) {
        return res.status(400).json({ error: 'User ID and loan limit required' });
    }
    
    if (loanLimit < 0) {
        return res.status(400).json({ error: 'Loan limit cannot be negative' });
    }
    
    db.run("UPDATE users SET loan_limit = ? WHERE id = ?", [loanLimit, userId], function(err) {
        if (err) {
            return res.status(500).json({ error: 'Failed to update loan limit' });
        }
        
        db.get("SELECT username, fullname, loan_limit FROM users WHERE id = ?", [userId], (err, user) => {
            res.json({ success: true, message: `Loan limit for ${user.fullname} set to UGX ${loanLimit.toLocaleString()}` });
        });
    });
});

app.get('/api/admin/loans', requireAdmin, (req, res) => {
    db.all(`
        SELECT l.*, u.username, u.fullname, u.balance as user_balance, u.loan_limit, u.total_borrowed
        FROM loans l
        JOIN users u ON l.user_id = u.id
        ORDER BY l.due_date ASC
    `, (err, loans) => {
        if (err) {
            return res.status(500).json({ error: 'Database error' });
        }
        res.json(loans);
    });
});

app.get('/api/my-loans', requireAuth, (req, res) => {
    const userId = req.session.userId;
    
    db.all(`
        SELECT * FROM loans 
        WHERE user_id = ? AND status = 'active'
        ORDER BY due_date ASC
    `, [userId], (err, loans) => {
        if (err) {
            return res.status(500).json({ error: 'Database error' });
        }
        
        const today = new Date().toISOString().split('T')[0];
        loans.forEach(loan => {
            loan.is_overdue = loan.due_date < today;
            loan.days_overdue = loan.due_date < today ? 
                Math.floor((new Date(today) - new Date(loan.due_date)) / (1000 * 60 * 60 * 24)) : 0;
        });
        
        res.json(loans);
    });
});

// ============ REPAYMENT ROUTES ============
app.post('/api/repay', requireAuth, (req, res) => {
    const { amount, phoneNumber, provider, transactionId } = req.body;
    const userId = req.session.userId;
    
    if (!amount || !phoneNumber || !provider || !transactionId) {
        return res.status(400).json({ error: 'All fields required' });
    }
    
    if (amount <= 0) {
        return res.status(400).json({ error: 'Amount must be positive' });
    }
    
    db.get("SELECT id FROM repayments WHERE transaction_id = ?", [transactionId], (err, existing) => {
        if (existing) {
            return res.status(400).json({ error: 'Transaction ID already submitted' });
        }
        
        db.run(`INSERT INTO repayments (user_id, amount, phone_number, provider, transaction_id, status)
                VALUES (?, ?, ?, ?, ?, 'pending')`,
            [userId, amount, phoneNumber, provider, transactionId],
            function(err) {
                if (err) {
                    return res.status(500).json({ error: 'Submission failed' });
                }
                res.json({ success: true, message: 'Repayment request submitted! Awaiting admin approval.' });
            });
    });
});

app.get('/api/my-repayments', requireAuth, (req, res) => {
    db.all("SELECT * FROM repayments WHERE user_id = ? ORDER BY created_at DESC",
        [req.session.userId],
        (err, repayments) => {
            if (err) {
                return res.status(500).json({ error: 'Database error' });
            }
            res.json(repayments);
        });
});

// ============ ADMIN ROUTES ============
app.get('/api/admin/users', requireAdmin, (req, res) => {
    db.all("SELECT id, username, fullname, email, phone, balance, loan_limit, total_borrowed, is_admin, created_at FROM users ORDER BY id",
        (err, users) => {
            if (err) {
                return res.status(500).json({ error: 'Database error' });
            }
            res.json(users);
        });
});

app.post('/api/admin/update-balance', requireAdmin, (req, res) => {
    const { userId, amount, description } = req.body;
    
    if (!userId || amount === undefined) {
        return res.status(400).json({ error: 'User ID and amount required' });
    }
    
    db.run("UPDATE users SET balance = balance + ? WHERE id = ?", [amount, userId], function(err) {
        if (err) {
            return res.status(500).json({ error: 'Update failed' });
        }
        
        db.run("INSERT INTO transactions (user_id, amount, type, description) VALUES (?, ?, ?, ?)",
            [userId, amount, amount >= 0 ? 'credit' : 'debit', description || (amount >= 0 ? 'Admin credit' : 'Admin debit')]);
        
        db.get("SELECT balance FROM users WHERE id = ?", [userId], (err, user) => {
            res.json({ success: true, newBalance: user.balance });
        });
    });
});

app.post('/api/admin/delete-user', requireAdmin, (req, res) => {
    const { userId } = req.body;
    
    if (userId === req.session.userId) {
        return res.status(400).json({ error: 'Cannot delete yourself' });
    }
    
    db.run("DELETE FROM users WHERE id = ?", [userId], (err) => {
        if (err) {
            return res.status(500).json({ error: 'Delete failed' });
        }
        res.json({ success: true });
    });
});

// ============ REPAYMENT APPROVAL ============
app.get('/api/admin/pending-repayments', requireAdmin, (req, res) => {
    db.all(`
        SELECT r.*, u.username, u.fullname 
        FROM repayments r
        JOIN users u ON r.user_id = u.id
        WHERE r.status = 'pending'
        ORDER BY r.created_at ASC
    `, (err, repayments) => {
        if (err) {
            return res.status(500).json({ error: 'Database error' });
        }
        res.json(repayments);
    });
});

app.get('/api/admin/all-repayments', requireAdmin, (req, res) => {
    db.all(`
        SELECT r.*, u.username, u.fullname 
        FROM repayments r
        JOIN users u ON r.user_id = u.id
        ORDER BY r.created_at DESC
        LIMIT 100
    `, (err, repayments) => {
        if (err) {
            return res.status(500).json({ error: 'Database error' });
        }
        res.json(repayments);
    });
});

app.post('/api/admin/approve-repayment', requireAdmin, (req, res) => {
    const { repaymentId } = req.body;
    
    db.get("SELECT * FROM repayments WHERE id = ? AND status = 'pending'", [repaymentId], (err, repayment) => {
        if (err || !repayment) {
            return res.status(404).json({ error: 'Repayment not found or already processed' });
        }
        
        db.run("UPDATE users SET balance = balance - ?, total_borrowed = total_borrowed - ? WHERE id = ?", 
            [repayment.amount, repayment.amount, repayment.user_id], function(err) {
            if (err) {
                return res.status(500).json({ error: 'Balance update failed' });
            }
            
            // Update loan remaining balance
            db.get("SELECT * FROM loans WHERE user_id = ? AND status = 'active' ORDER BY due_date ASC", [repayment.user_id], (err, loan) => {
                if (loan && !err) {
                    const newRemaining = Math.max(0, loan.remaining_balance - repayment.amount);
                    db.run("UPDATE loans SET remaining_balance = ? WHERE id = ?", [newRemaining, loan.id]);
                    
                    if (newRemaining <= 0) {
                        db.run("UPDATE loans SET status = 'paid' WHERE id = ?", [loan.id]);
                    }
                }
            });
            
            db.run(`UPDATE repayments SET status = 'approved', processed_at = CURRENT_TIMESTAMP WHERE id = ?`, [repaymentId]);
            
            db.run(`INSERT INTO transactions (user_id, amount, type, description) VALUES (?, ?, ?, ?)`,
                [repayment.user_id, -repayment.amount, 'debit', `✅ Repayment via ${repayment.provider} - TXN: ${repayment.transaction_id}`]);
            
            res.json({ success: true, message: 'Repayment approved! Balance updated.' });
        });
    });
});

app.post('/api/admin/reject-repayment', requireAdmin, (req, res) => {
    const { repaymentId } = req.body;
    
    db.run(`UPDATE repayments SET status = 'rejected', processed_at = CURRENT_TIMESTAMP WHERE id = ?`, [repaymentId], function(err) {
        if (err) {
            return res.status(500).json({ error: 'Rejection failed' });
        }
        res.json({ success: true, message: 'Repayment rejected.' });
    });
});

// ============ LATE FEES (5% per day) ============
app.post('/api/calculate-late-fees', requireAdmin, (req, res) => {
    const today = new Date().toISOString().split('T')[0];
    const lateFeeRate = 0.05; // 5% of remaining balance per day
    
    db.all(`SELECT * FROM loans WHERE status = 'active' AND due_date < ?`, [today], (err, overdueLoans) => {
        if (err) {
            return res.status(500).json({ error: 'Query failed' });
        }
        
        let feesApplied = 0;
        let processed = 0;
        
        if (overdueLoans.length === 0) {
            return res.json({ success: true, message: 'No overdue loans found' });
        }
        
        overdueLoans.forEach(loan => {
            const daysLate = Math.floor((new Date(today) - new Date(loan.due_date)) / (1000 * 60 * 60 * 24));
            const lateFee = loan.remaining_balance * lateFeeRate;
            
            if (lateFee > 0) {
                db.get(`SELECT * FROM late_fees WHERE loan_id = ? AND DATE(created_at) = ?`,
                    [loan.id, today], (err, existing) => {
                    if (!existing && lateFee > 0) {
                        db.run(`INSERT INTO late_fees (loan_id, user_id, amount, days_late, paid)
                                VALUES (?, ?, ?, ?, 0)`,
                            [loan.id, loan.user_id, lateFee, daysLate]);
                        
                        db.run("UPDATE users SET balance = balance + ? WHERE id = ?", [lateFee, loan.user_id]);
                        
                        db.run(`INSERT INTO transactions (user_id, amount, type, description) VALUES (?, ?, ?, ?)`,
                            [loan.user_id, lateFee, 'debit', `⚠️ Late fee - ${daysLate} days overdue on loan #${loan.id}`]);
                        
                        feesApplied++;
                    }
                    processed++;
                    if (processed === overdueLoans.length) {
                        res.json({ success: true, message: `${feesApplied} late fees applied (5% each)` });
                    }
                });
            } else {
                processed++;
                if (processed === overdueLoans.length) {
                    res.json({ success: true, message: `${feesApplied} late fees applied` });
                }
            }
        });
    });
});

app.get('/api/late-fees-summary', requireAuth, (req, res) => {
    const userId = req.session.userId;
    
    db.all(`
        SELECT lf.*, l.principal, l.due_date
        FROM late_fees lf
        JOIN loans l ON lf.loan_id = l.id
        WHERE lf.user_id = ? AND lf.paid = 0
        ORDER BY lf.created_at DESC
    `, [userId], (err, fees) => {
        if (err) {
            return res.status(500).json({ error: 'Database error' });
        }
        
        const totalLateFees = fees.reduce((sum, fee) => sum + fee.amount, 0);
        res.json({ fees, totalLateFees });
    });
});

app.post('/api/admin/waive-late-fee', requireAdmin, (req, res) => {
    const { feeId } = req.body;
    
    db.get("SELECT * FROM late_fees WHERE id = ? AND paid = 0", [feeId], (err, fee) => {
        if (err || !fee) {
            return res.status(404).json({ error: 'Late fee not found' });
        }
        
        db.run("UPDATE users SET balance = balance - ? WHERE id = ?", [fee.amount, fee.user_id]);
        db.run("UPDATE late_fees SET paid = 1 WHERE id = ?", [feeId]);
        db.run(`INSERT INTO transactions (user_id, amount, type, description) VALUES (?, ?, ?, ?)`,
            [fee.user_id, -fee.amount, 'credit', `✅ Late fee waived by admin`]);
        
        res.json({ success: true, message: 'Late fee waived' });
    });
});

// Serve frontend
app.get('*', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
    console.log(`
    ╔═══════════════════════════════════════════════════════════╗
    ║     🇺🇬 LEND FLOW UGX - COMPLETE LENDING SYSTEM          ║
    ╠═══════════════════════════════════════════════════════════╣
    ║   Server: http://localhost:${PORT}                           ║
    ║   Admin: admin / admin123                                 ║
    ╠═══════════════════════════════════════════════════════════╣
    ║   ✅ Currency: UGX (Uganda Shillings)                     ║
    ║   ✅ Interest Rate: 25% per loan                          ║
    ║   ✅ Late Fee: 5% per day on overdue balance              ║
    ║   ✅ Admin sets loan limits per user                      ║
    ║   ✅ MTN & Airtel repayment tracking                      ║
    ╚═══════════════════════════════════════════════════════════╝
    `);
});
