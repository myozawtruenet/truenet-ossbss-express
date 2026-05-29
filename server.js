const express = require('express');
const mysql = require('mysql2/promise');
const cors = require('cors');
const path = require('path');
const session = require('express-session');
const { OAuth2Client } = require('google-auth-library');
const fs = require('fs');
const bcrypt = require('bcryptjs');

// MULTI-ISP-CRM-CONFIG-20260524 — all ISP-specific values come from ./isp-config
// (non-secret defaults baked in; secrets read from .env). Edit isp-config.js / .env,
// not the literals below.
const cfg = require('./isp-config');

const GOOGLE_CLIENT_ID = cfg.google.clientId;
const googleClient = new OAuth2Client(GOOGLE_CLIENT_ID);
const PORT = cfg.server.port;

// ============ GUARDRAILS ============
// Set to true ONLY after disabling corresponding Laravel crons on 10.0.10.74
const ENABLE_SMS_REMINDERS = cfg.features.smsReminders;      // SMS expiry reminders (daily 9 AM)
const ENABLE_EMAIL_REMINDERS = cfg.features.emailReminders;    // Email expiry reminders
const ENABLE_DAILY_REPORT = cfg.features.dailyReport;       // Telegram daily billing report (11:30 PM)
const ENABLE_BANK_EMAIL_PROCESSOR = cfg.features.bankEmailProcessor; // Bank email auto-processing (every 3 min)
const ENABLE_TELEGRAM_WEBHOOK = cfg.features.telegramWebhook;   // Telegram payment webhook processing

const app = express();
app.use(cors({ origin: true, credentials: true }));
app.use(express.json());
app.use(session({
    secret: cfg.server.sessionSecret,
    resave: false,
    saveUninitialized: false,
    cookie: { maxAge: 7 * 24 * 60 * 60 * 1000, httpOnly: true, sameSite: 'lax' }
}));

app.use(express.static(path.join(__dirname, 'public')));

// Serve stored invoice/receipt PDFs and voucher images
app.use('/storage', express.static(path.join(__dirname, 'storage')));

// Serve HTML pages without .html extension
app.get('/login', (req, res) => res.sendFile(path.join(__dirname, 'public', 'login.html')));
app.get('/customers', (req, res) => res.sendFile(path.join(__dirname, 'public', 'customers.html')));
app.get('/customer-detail', (req, res) => res.sendFile(path.join(__dirname, 'public', 'customer-detail.html')));

const pool = mysql.createPool(cfg.database.billing);

// ============ AUTH ROUTES ============

app.post('/api/auth/google', async (req, res) => {
    try {
        const { credential } = req.body;
        const ticket = await googleClient.verifyIdToken({ idToken: credential, audience: GOOGLE_CLIENT_ID });
        const payload = ticket.getPayload();
        const email = payload.email;
        const name = payload.name;

        const [users] = await pool.execute('SELECT * FROM ossbss_users WHERE email = ? AND is_active = 1', [email]);
        if (users.length === 0) {
            return res.status(403).json({ error: 'Access denied. Your email is not authorized.' });
        }

        const user = users[0];
        await pool.execute('UPDATE ossbss_users SET name = ?, last_login = NOW() WHERE id = ?', [name, user.id]);
        req.session.user = { id: user.id, email: user.email, name: name, role: user.role, finance_access: user.finance_access ? 1 : 0 };

        const ip = req.headers['x-real-ip'] || req.headers['x-forwarded-for'] || req.ip;
        pool.execute('INSERT INTO ossbss_activity_log (user_email, user_name, action, method, path, ip_address) VALUES (?,?,?,?,?,?)',
            [user.email, name, 'login', 'POST', '/api/auth/google', ip]).catch(() => {});

        res.json({ message: 'Login successful', user: req.session.user });
    } catch (err) {
        console.error('Auth error:', err);
        res.status(401).json({ error: 'Authentication failed' });
    }
});

// Email/password login (Laravel users.password hash, ossbss_users whitelist)
app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body || {};
        if (!email || !password) return res.status(400).json({ error: 'Email and password required' });

        // Look up Laravel password hash + name (single source of truth on .74-side users table)
        const [laravelRows] = await pool.execute(
            'SELECT id, name, email, password, disabled FROM users WHERE email = ? LIMIT 1',
            [email]
        );
        if (laravelRows.length === 0) return res.status(401).json({ error: 'Invalid email or password' });
        const lUser = laravelRows[0];
        if (lUser.disabled) return res.status(403).json({ error: 'Account disabled' });
        if (!lUser.password) return res.status(401).json({ error: 'Invalid email or password' });

        // Laravel uses $2y$; bcryptjs only verifies $2a$/$2b$ — swap prefix
        const hash = lUser.password.startsWith('$2y$') ? '$2a$' + lUser.password.slice(4) : lUser.password;
        const ok = await bcrypt.compare(password, hash);
        if (!ok) return res.status(401).json({ error: 'Invalid email or password' });

        // Whitelist check (ossbss_users) — matches Google flow
        const [whitelist] = await pool.execute(
            'SELECT * FROM ossbss_users WHERE email = ? AND is_active = 1',
            [email]
        );
        if (whitelist.length === 0) {
            return res.status(403).json({ error: 'Access denied. Your email is not authorized for this portal.' });
        }

        const user = whitelist[0];
        await pool.execute(
            'UPDATE ossbss_users SET name = ?, last_login = NOW() WHERE id = ?',
            [lUser.name, user.id]
        );
        req.session.user = { id: user.id, email: user.email, name: lUser.name, role: user.role, finance_access: user.finance_access ? 1 : 0 };

        const ip = req.headers['x-real-ip'] || req.headers['x-forwarded-for'] || req.ip;
        pool.execute(
            'INSERT INTO ossbss_activity_log (user_email, user_name, action, method, path, ip_address) VALUES (?,?,?,?,?,?)',
            [user.email, lUser.name, 'login', 'POST', '/api/auth/login', ip]
        ).catch(() => {});

        res.json({ message: 'Login successful', user: req.session.user });
    } catch (err) {
        console.error('Password auth error:', err);
        res.status(500).json({ error: 'Authentication failed' });
    }
});

app.get('/api/auth/me', (req, res) => {
    if (!req.session.user) return res.status(401).json({ error: 'Not authenticated' });
    res.json(req.session.user);
});

app.post('/api/auth/logout', (req, res) => {
    if (req.session.user) {
        const ip = req.headers['x-real-ip'] || req.headers['x-forwarded-for'] || req.ip;
        pool.execute('INSERT INTO ossbss_activity_log (user_email, user_name, action, method, path, ip_address) VALUES (?,?,?,?,?,?)',
            [req.session.user.email, req.session.user.name, 'logout', 'POST', '/api/auth/logout', ip]).catch(() => {});
    }
    req.session.destroy();
    res.json({ message: 'Logged out' });
});

// Auth middleware
function requireAuth(req, res, next) {
    if (req.path.startsWith('/api/auth/')) return next();
    // Allow FOC bot relay with API key (no session needed)
    if (req.path === '/radius/set-expiry' && req.headers['x-api-key']) return next();
    if (!req.session.user) return res.status(401).json({ error: 'Not authenticated' });
    next();
}
app.use('/api', requireAuth);

// Activity logging middleware
app.use('/api', (req, res, next) => {
    if (req.path.startsWith('/api/auth/me')) return next();
    if (!req.session.user) return next();
    const action = req.method === 'GET' ? 'view' : req.method === 'POST' ? 'create' : req.method === 'PUT' ? 'update' : req.method;
    const ip = req.headers['x-real-ip'] || req.headers['x-forwarded-for'] || req.ip;
    pool.execute('INSERT INTO ossbss_activity_log (user_email, user_name, action, method, path, ip_address) VALUES (?,?,?,?,?,?)',
        [req.session.user.email, req.session.user.name, action, req.method, req.path, ip]).catch(() => {});
    next();
});

// ============ DASHBOARD ROUTES ============

app.get('/api/dashboard/summary', async (req, res) => {
    try {
        const [statusCounts] = await pool.execute(
            'SELECT s.id, s.name, COUNT(c.id) as cnt FROM status s LEFT JOIN customers c ON c.status_id = s.id GROUP BY s.id, s.name ORDER BY s.id'
        );
        const counts = {};
        let total = 0;
        statusCounts.forEach(r => { counts[r.name.toLowerCase()] = parseInt(r.cnt); total += parseInt(r.cnt); });

        const [todayRev] = await pool.execute(
            'SELECT COALESCE(SUM(CAST(collected_amount AS DECIMAL(12,2))), 0) as total FROM receipt_records WHERE DATE(receipt_date) = CURDATE()'
        );
        const [monthRev] = await pool.execute(
            'SELECT COALESCE(SUM(CAST(collected_amount AS DECIMAL(12,2))), 0) as total FROM receipt_records WHERE YEAR(receipt_date) = YEAR(CURDATE()) AND MONTH(receipt_date) = MONTH(CURDATE())'
        );
        const [pkgCount] = await pool.execute(
            'SELECT COUNT(*) as cnt FROM customer_packages WHERE is_active = 1'
        );

        // New orders this week (Monday start)
        const [newOrders] = await pool.execute(
            'SELECT COUNT(*) as cnt FROM customers WHERE order_date >= DATE_SUB(CURDATE(), INTERVAL WEEKDAY(CURDATE()) DAY)'
        );
        // Installed this week (Monday start)
        const [installed] = await pool.execute(
            'SELECT COUNT(*) as cnt FROM customers WHERE installation_date >= DATE_SUB(CURDATE(), INTERVAL WEEKDAY(CURDATE()) DAY)'
        );
        // Packages breakdown (top 15 active)
        const [pkgs] = await pool.execute(
            `SELECT p.name, COUNT(*) as cnt
             FROM customer_packages cp JOIN packages p ON cp.package_id = p.id
             WHERE cp.is_active = 1
             GROUP BY p.name
             ORDER BY cnt DESC
             LIMIT 15`
        );

        const noFinance = !req.session.user || req.session.user.finance_access !== 1;
        res.json({
            total_customers: total,
            status_counts: counts,
            today_revenue: noFinance ? null : parseFloat(todayRev[0].total),
            month_revenue: noFinance ? null : parseFloat(monthRev[0].total),
            active_packages: parseInt(pkgCount[0].cnt),
            new_orders_this_week: parseInt(newOrders[0].cnt),
            installed_this_week: parseInt(installed[0].cnt),
            packages_breakdown: pkgs.map(r => ({ name: r.name, count: parseInt(r.cnt) }))
        });
    } catch (err) {
        console.error('Dashboard summary error:', err);
        res.status(500).json({ error: 'Failed to fetch dashboard summary' });
    }
});

app.get('/api/dashboard/recent', requireFinanceAccess, async (req, res) => {
    try {
        const [rows] = await pool.execute(
            `SELECT r.id, r.receipt_number, r.collected_amount, r.receipt_date, r.payment_channel,
                    r.status, c.name as customer_name, c.ftth_id
             FROM receipt_records r
             JOIN customers c ON r.customer_id = c.id
             ORDER BY r.receipt_date DESC
             LIMIT 20`
        );
        res.json(rows.map(r => ({ ...r, collected_amount: parseFloat(r.collected_amount) })));
    } catch (err) {
        console.error('Recent payments error:', err);
        res.status(500).json({ error: 'Failed to fetch recent payments' });
    }
});

// ============ CUSTOMER ROUTES ============

app.get('/api/customers', async (req, res) => {
    try {
        const page = Math.max(1, parseInt(req.query.page) || 1);
        const limit = Math.min(100, Math.max(1, parseInt(req.query.limit) || 50));
        const offset = (page - 1) * limit;

        let where = 'WHERE 1=1';
        const params = [];

        if (req.query.status_id) { where += ' AND c.status_id = ?'; params.push(req.query.status_id); }
        if (req.query.township_id) { where += ' AND c.township_id = ?'; params.push(req.query.township_id); }
        if (req.query.search) {
            where += ' AND (c.name LIKE ? OR c.phone_1 LIKE ? OR c.ftth_id LIKE ? OR c.address LIKE ? OR c.pppoe_account LIKE ?)';
            const s = '%' + req.query.search + '%';
            params.push(s, s, s, s, s);
        }

        const [countRows] = await pool.execute(
            'SELECT COUNT(*) as total FROM customers c ' + where, params
        );
        const total = countRows[0].total;

        const [rows] = await pool.execute(
            `SELECT c.id, c.ftth_id, c.name, c.phone_1, c.email, c.address, c.onu_serial,
                    c.pppoe_account, c.expiry_date, c.wallet_balance, c.status_id,
                    s.name as status_name, t.name as township_name,
                    p.name as package_name, p.speed, p.price
             FROM customers c
             LEFT JOIN status s ON c.status_id = s.id
             LEFT JOIN townships t ON c.township_id = t.id
             LEFT JOIN customer_packages cp ON cp.customer_id = c.id AND cp.is_active = 1
             LEFT JOIN packages p ON cp.package_id = p.id
             ${where}
             ORDER BY c.id DESC
             LIMIT ${limit} OFFSET ${offset}`,
            params
        );

        res.json({
            customers: rows.map(r => ({ ...r, wallet_balance: parseFloat(r.wallet_balance || 0), price: r.price ? parseInt(r.price) : null })),
            total,
            page,
            pages: Math.ceil(total / limit)
        });
    } catch (err) {
        console.error('Customers list error:', err);
        res.status(500).json({ error: 'Failed to fetch customers' });
    }
});

app.get('/api/customers/:id', async (req, res) => {
    try {
        const [rows] = await pool.execute(
            `SELECT c.*, s.name as status_name, t.name as township_name,
                    p.name as package_name, p.speed, p.price, p.type as package_type,
                    cp.start_date as pkg_start, cp.end_date as pkg_end, cp.is_active as pkg_active
             FROM customers c
             LEFT JOIN status s ON c.status_id = s.id
             LEFT JOIN townships t ON c.township_id = t.id
             LEFT JOIN customer_packages cp ON cp.customer_id = c.id AND cp.is_active = 1
             LEFT JOIN packages p ON cp.package_id = p.id
             WHERE c.id = ?`,
            [req.params.id]
        );
        if (rows.length === 0) return res.status(404).json({ error: 'Customer not found' });

        const cust = rows[0];
        cust.wallet_balance = parseFloat(cust.wallet_balance || 0);
        if (cust.price) cust.price = parseInt(cust.price);

        res.json(cust);
    } catch (err) {
        console.error('Customer detail error:', err);
        res.status(500).json({ error: 'Failed to fetch customer' });
    }
});

app.get('/api/customers/:id/invoices', requireBilling, async (req, res) => {
    try {
        const [rows] = await pool.execute(
            `SELECT id, bill_number, invoice_number, period_covered, date_issued,
                    total_payable, customer_status, start_date, end_date, type
             FROM invoices
             WHERE customer_id = ?
             ORDER BY id DESC
             LIMIT 50`,
            [req.params.id]
        );
        res.json(rows);
    } catch (err) {
        console.error('Customer invoices error:', err);
        res.status(500).json({ error: 'Failed to fetch invoices' });
    }
});

app.get('/api/customers/:id/receipts', requireBilling, async (req, res) => {
    try {
        const [rows] = await pool.execute(
            `SELECT r.id, r.receipt_number, r.collected_amount, r.receipt_date, r.payment_channel,
                    r.payment_category, r.status, r.remark, r.receipt_url, r.voucher_url,
                    (SELECT ps.id FROM payment_slips ps
                      WHERE ps.status IN ('approved','auto_verified')
                        AND ( ps.receipt_match_id = r.id
                           OR ( ps.customer_id = r.customer_id
                                AND ABS(CAST(ps.amount AS DECIMAL(12,2)) - CAST(r.collected_amount AS DECIMAL(12,2))) <= 1000
                                AND ABS(TIMESTAMPDIFF(HOUR, ps.created_at, r.receipt_date)) <= 24 ) )
                      ORDER BY (ps.receipt_match_id = r.id) DESC, ps.id DESC
                      LIMIT 1) AS slip_id
             FROM receipt_records r
             WHERE r.customer_id = ?
             ORDER BY r.id DESC
             LIMIT 50`,
            [req.params.id]
        );
        res.json(rows.map(r => ({ ...r, collected_amount: parseFloat(r.collected_amount || 0) })));
    } catch (err) {
        console.error('Customer receipts error:', err);
        res.status(500).json({ error: 'Failed to fetch receipts' });
    }
});

// ============ CC-BOT PAYMENT SLIP PHOTO PROXY (OSSBSS-SLIP-PHOTOS-20260524) ============
// Proxies a customer-uploaded payment slip photo from Telegram. The CC bot
// stores only photo_file_id; resolve it to a temporary Telegram file URL via
// getFile, then stream the image back so the bot token is never exposed to the
// browser. Staff auth via requireBilling (and /api requireAuth).
app.get('/api/slip-photo/:slipId', requireBilling, async (req, res) => {
    const token = cfg.telegram.ccBotToken;
    if (!token) return res.status(503).json({ error: 'CC bot token not configured (set CC_BOT_TOKEN in .env)' });
    try {
        const [rows] = await pool.execute(
            'SELECT photo_file_id FROM payment_slips WHERE id = ? LIMIT 1', [req.params.slipId]);
        if (!rows.length) return res.status(404).json({ error: 'Slip not found' });
        const fileId = rows[0].photo_file_id;
        if (!fileId) return res.status(404).json({ error: 'No photo on this slip' });

        const gfResp = await fetch(`https://api.telegram.org/bot${token}/getFile?file_id=${encodeURIComponent(fileId)}`);
        const gf = await gfResp.json();
        if (!gf.ok || !gf.result || !gf.result.file_path) {
            return res.status(502).json({ error: 'Telegram getFile failed (file may be expired)', detail: gf.description || null });
        }
        const fileResp = await fetch(`https://api.telegram.org/file/bot${token}/${gf.result.file_path}`);
        if (!fileResp.ok) return res.status(502).json({ error: 'Telegram file download failed', status: fileResp.status });

        const ct = fileResp.headers.get('content-type') || 'image/jpeg';
        const buf = Buffer.from(await fileResp.arrayBuffer());
        res.setHeader('Content-Type', ct);
        res.setHeader('Cache-Control', 'private, max-age=300');
        res.setHeader('Content-Disposition', `inline; filename=slip-${req.params.slipId}.jpg`);
        res.send(buf);
    } catch (err) {
        console.error('Slip photo proxy error:', err.message);
        res.status(500).json({ error: 'Failed to fetch slip photo' });
    }
});

app.get('/api/customers/:id/history', async (req, res) => {
    try {
        const [rows] = await pool.execute(
            `SELECT ch.id, ch.type, ch.date, ch.created_at,
                    os.name as old_status_name, ns.name as new_status_name,
                    op.name as old_package_name, np.name as new_package_name,
                    u.name as actor_name
             FROM customer_histories ch
             LEFT JOIN status os ON ch.old_status = os.id
             LEFT JOIN status ns ON ch.new_status = ns.id
             LEFT JOIN packages op ON ch.old_package = op.id
             LEFT JOIN packages np ON ch.new_package = np.id
             LEFT JOIN users u ON ch.actor_id = u.id
             WHERE ch.customer_id = ?
             ORDER BY ch.id DESC
             LIMIT 50`,
            [req.params.id]
        );
        res.json(rows);
    } catch (err) {
        console.error('Customer history error:', err);
        res.status(500).json({ error: 'Failed to fetch history' });
    }
});

// ============ CUSTOMER UPDATE ============

app.put('/api/customers/:id', async (req, res) => {
    try {
        const b = req.body;
        await pool.execute(
            `UPDATE customers SET
                name=?, nrc=?, phone_1=?, phone_2=?, email=?, address=?, location=?,
                latitude=?, longitude=?,
                township_id=?, project_id=?, social_account=?, sale_channel=?,
                order_date=?, status_id=?, sale_person_id=?, sale_remark=?,
                extra_bandwidth=?, foc=?, foc_period=?, customer_type=?,
                ftth_id=?, prefer_install_date=?, installation_date=?, service_activation_date=?,
                subcom_id=?, pop_id=?, pop_device_id=?, dn_id=?, sn_id=?,
                splitter_no=?, gpon_ontid=?, port_balance=?, fiber_distance=?,
                bundle=?, onu_serial=?, onu_power=?, vlan=?,
                wlan_ssid=?, wlan_password=?, pppoe_account=?, pppoe_password=?,
                installation_remark=?, contract_term=?, advance_payment=?, advance_payment_day=?
            WHERE id=?`,
            [
                b.name, b.nrc || null, b.phone_1 || null, b.phone_2 || null, b.email || null, b.address, b.location || null,
                (b.latitude === '' || b.latitude === null || b.latitude === undefined) ? null : b.latitude,
                (b.longitude === '' || b.longitude === null || b.longitude === undefined) ? null : b.longitude,
                b.township_id, b.project_id || null, b.social_account || null, b.sale_channel || null,
                b.order_date || null, b.status_id, b.sale_person_id || null, b.sale_remark || null,
                b.extra_bandwidth || null, b.foc || null, b.foc_period || null, b.customer_type || null,
                b.ftth_id, b.prefer_install_date || null, b.installation_date || null, b.service_activation_date || null,
                b.subcom_id || null, b.pop_id || null, b.pop_device_id || null, b.dn_id || null, b.sn_id || null,
                b.splitter_no || null, b.gpon_ontid || null, b.port_balance || null, b.fiber_distance || null,
                b.bundle || null, b.onu_serial || null, b.onu_power || null, b.vlan || null,
                b.wlan_ssid || null, b.wlan_password || null, b.pppoe_account || null, b.pppoe_password || null,
                b.installation_remark || null, b.contract_term || null, b.advance_payment || null, b.advance_payment_day || null,
                req.params.id
            ]
        );

        // Update package if changed
        if (b.package_id) {
            const [existing] = await pool.execute(
                'SELECT id, package_id FROM customer_packages WHERE customer_id = ? AND is_active = 1', [req.params.id]
            );
            if (existing.length > 0 && existing[0].package_id != b.package_id) {
                await pool.execute('UPDATE customer_packages SET package_id=? WHERE id=?', [b.package_id, existing[0].id]);
            } else if (existing.length === 0) {
                await pool.execute('INSERT INTO customer_packages (customer_id, package_id, start_date, is_active) VALUES (?,?,CURDATE(),1)',
                    [req.params.id, b.package_id]);
            }
        }

        // Log activity
        const ip = req.headers['x-real-ip'] || req.headers['x-forwarded-for'] || req.ip;
        pool.execute('INSERT INTO ossbss_activity_log (user_email, user_name, action, method, path, details, ip_address) VALUES (?,?,?,?,?,?,?)',
            [req.session.user.email, req.session.user.name, 'update_customer', 'PUT', '/api/customers/' + req.params.id,
             JSON.stringify({ customer_id: req.params.id, name: b.name, ftth_id: b.ftth_id }).substring(0, 500), ip]).catch(() => {});

        res.json({ message: 'Customer updated' });
    } catch (err) {
        console.error('Customer update error:', err);
        res.status(500).json({ error: 'Failed to update customer' });
    }
});

// ============ LOOKUPS (combined for edit form) ============

app.get('/api/lookups', async (req, res) => {
    try {
        const [townships] = await pool.execute('SELECT id, name FROM townships ORDER BY name');
        const [packages] = await pool.execute('SELECT id, name, speed, price, type FROM packages ORDER BY name');
        const [statuses] = await pool.execute('SELECT id, name, type FROM status ORDER BY id');
        const [projects] = await pool.execute('SELECT id, name FROM projects ORDER BY name');
        const [subcoms] = await pool.execute('SELECT id, name FROM subcoms WHERE disabled=0 ORDER BY name');
        const [pops] = await pool.execute('SELECT id, site_name as name FROM pops ORDER BY site_name');
        const [popDevices] = await pool.execute('SELECT pd.id, pd.device_name as name, pd.pop_id FROM pop_devices pd ORDER BY pd.device_name');
        const [dnPorts] = await pool.execute('SELECT id, name, pop_device_id FROM dn_ports ORDER BY name');
        const [snPorts] = await pool.execute('SELECT id, name, dn_id FROM sn_ports ORDER BY name');
        const [staff] = await pool.execute('SELECT id, name FROM users WHERE disabled=0 ORDER BY name');
        res.json({ townships, packages, statuses, projects, subcoms, pops, popDevices, dnPorts, snPorts, staff });
    } catch (err) {
        console.error('Lookups error:', err);
        res.status(500).json({ error: 'Failed to fetch lookups' });
    }
});

// ============ RADIUS ROUTES ============

// RADIUS API helper
const RADIUS_API = { host: cfg.radius.host, port: cfg.radius.port, user: cfg.radius.user, pass: cfg.radius.pass };
let radiusToken = null;
let radiusTokenExp = 0;

async function radiusLogin() {
    if (radiusToken && Date.now() < radiusTokenExp) return radiusToken;
    try {
        const http = require('http');
        const data = `name=${RADIUS_API.user}&password=${encodeURIComponent(RADIUS_API.pass)}`;
        const body = await new Promise((resolve, reject) => {
            const req = http.request({ hostname: RADIUS_API.host, port: RADIUS_API.port, path: '/api/login', method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(data) }, timeout: 5000
            }, (res) => { let d = ''; res.on('data', c => d += c); res.on('end', () => resolve(d)); });
            req.on('error', reject); req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
            req.write(data); req.end();
        });
        const parsed = JSON.parse(body);
        radiusToken = parsed.token;
        radiusTokenExp = Date.now() + 50 * 60 * 1000; // 50 min
        return radiusToken;
    } catch (e) { console.error('RADIUS login error:', e.message); return null; }
}

async function radiusGetAccount(pppoe_account) {
    const token = await radiusLogin();
    if (!token) return null;
    try {
        const http = require('http');
        const data = `pppoe_account=${encodeURIComponent(pppoe_account)}`;
        const body = await new Promise((resolve, reject) => {
            const req = http.request({ hostname: RADIUS_API.host, port: RADIUS_API.port, path: '/api/get-account', method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(data), 'Authorization': 'Bearer ' + token }, timeout: 5000
            }, (res) => { let d = ''; res.on('data', c => d += c); res.on('end', () => resolve(d)); });
            req.on('error', reject); req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
            req.write(data); req.end();
        });
        const parsed = JSON.parse(body);
        return parsed.data && parsed.data.length > 0 ? parsed.data[0] : null;
    } catch (e) { console.error('RADIUS get-account error:', e.message); return null; }
}


// RADIUS data from dk_imdb directly (DMA port 3031 never ran — bypass API)
// Marker: RADIUS-DB-DIRECT-20260527
async function radiusGetAccountFromDB(pppoe_account) {
    try {
        const [sessions] = await pool.execute(
            `SELECT framedipaddress, acctstarttime, acctstoptime, acctsessiontime, callingstationid
             FROM radacct WHERE username = ? ORDER BY radacctid DESC LIMIT 1`,
            [pppoe_account]
        );
        const [expRows] = await pool.execute(
            `SELECT value FROM radcheck WHERE username = ? AND attribute = "Expiration" LIMIT 1`,
            [pppoe_account]
        );
        const [custRows] = await pool.execute(
            `SELECT c.status_id, c.created_at,
                    COALESCE(c.promotion_package_plan, p.name) AS pkg_name,
                    u.name AS created_by_name
             FROM customers c
             LEFT JOIN customer_packages cp ON cp.customer_id = c.id AND cp.is_active = 1
             LEFT JOIN packages p ON p.id = cp.package_id
             LEFT JOIN users u ON u.id = c.sale_person_id
             WHERE c.pppoe_account = ? LIMIT 1`,
            [pppoe_account]
        );
        const s = sessions[0] || null;
        const c2 = custRows[0] || null;
        return {
            acctstoptime: s ? s.acctstoptime : null,
            acctsessiontime: s ? s.acctsessiontime : 0,
            framedipaddress: s ? s.framedipaddress : null,
            acctstarttime: s ? s.acctstarttime : null,
            callingstationid: s ? s.callingstationid : null,
            srvname: c2 ? c2.pkg_name : null,
            srvid: null, // package_id column does not exist in customers table
            enableuser: c2 ? (c2.status_id === 2 ? 1 : 0) : null,
            createdon: c2 ? c2.created_at : null,
            createdby: c2 ? c2.created_by_name : null,
            expiration: expRows[0] ? expRows[0].value : null,
            _source: "db_direct"
        };
    } catch (e) { console.error("RADIUS DB error:", e.message); return null; }
}

app.get('/api/radius/status/:ftth_id', async (req, res) => {
    try {
        const [cust] = await pool.execute(
            'SELECT pppoe_account FROM customers WHERE ftth_id = ? LIMIT 1',
            [req.params.ftth_id]
        );
        if (cust.length === 0) return res.status(404).json({ error: 'Customer not found' });

        const username = cust[0].pppoe_account;
        if (!username) return res.json({ status: 'no_pppoe', message: 'No PPPoE account configured' });

        // Get data from RADIUS API
        const radiusData = await radiusGetAccountFromDB(username);

        if (radiusData) {
            const isOnline = !radiusData.acctstoptime;
            const sessionSeconds = radiusData.acctsessiontime || 0;
            const hours = Math.floor(sessionSeconds / 3600);
            const mins = Math.floor((sessionSeconds % 3600) / 60);

            res.json({
                username,
                source: 'db_direct',
                is_online: isOnline,
                service_plan: radiusData.srvname || null,
                srvid: radiusData.srvid || null,
                account_status: radiusData.enableuser ? 'Active' : 'Disabled',
                enable_user: radiusData.enableuser,
                registered_on: radiusData.createdon || null,
                registered_by: radiusData.createdby || null,
                current_ip: radiusData.framedipaddress || null,
                online_start_time: radiusData.acctstarttime || null,
                active_session_time: hours > 0 ? hours + ':' + String(mins).padStart(2, '0') : mins + ' min',
                last_logoff: isOnline ? 'Currently Online' : (radiusData.acctstoptime || null),
                caller_id_mac: radiusData.callingstationid || null,
                expiration_date: radiusData.expiration || null
            });
        } else {
            // Fallback to radacct table
            const [sessions] = await pool.execute(
                `SELECT radacctid, acctstarttime, acctstoptime, acctupdatetime,
                        acctsessiontime, framedipaddress, nasipaddress,
                        acctinputoctets, acctoutputoctets, acctterminatecause, callingstationid
                 FROM radacct WHERE username = ? ORDER BY radacctid DESC LIMIT 1`, [username]
            );
            const isOnline = sessions.length > 0 && !sessions[0].acctstoptime;
            res.json({
                username,
                source: 'radacct_fallback',
                is_online: isOnline,
                service_plan: null,
                account_status: null,
                current_ip: sessions.length > 0 ? sessions[0].framedipaddress : null,
                online_start_time: sessions.length > 0 ? sessions[0].acctstarttime : null,
                caller_id_mac: sessions.length > 0 ? sessions[0].callingstationid : null,
                last_session: sessions.length > 0 ? sessions[0] : null
            });
        }
    } catch (err) {
        console.error('RADIUS status error:', err);
        res.status(500).json({ error: 'Failed to fetch RADIUS status' });
    }
});

// ============ LOOKUP ROUTES ============

app.get('/api/townships', async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT id, name, short_code FROM townships ORDER BY name');
        res.json(rows);
    } catch (err) {
        res.status(500).json({ error: 'Failed to fetch townships' });
    }
});

app.get('/api/packages', async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT id, name, speed, price, type FROM packages WHERE status = 1 ORDER BY name');
        res.json(rows);
    } catch (err) {
        res.status(500).json({ error: 'Failed to fetch packages' });
    }
});

// ============ PDF GENERATION ============
const PDFDocument = require('pdfkit');

app.get('/api/invoices/:id/pdf', requireBilling, async (req, res) => {
    try {
        const [rows] = await pool.execute(
            `SELECT i.*, c.name as customer_name, c.phone_1, c.address, c.email,
                    t.name as township_name, p.name as package_name
             FROM invoices i
             JOIN customers c ON i.customer_id = c.id
             LEFT JOIN townships t ON c.township_id = t.id
             LEFT JOIN customer_packages cp ON cp.customer_id = c.id AND cp.is_active = 1
             LEFT JOIN packages p ON cp.package_id = p.id
             WHERE i.id = ?`, [req.params.id]
        );
        if (rows.length === 0) return res.status(404).json({ error: 'Invoice not found' });
        const inv = rows[0];

        // Serve stored PDF if available (identical to Laravel)
        if (inv.invoice_file) {
            const storedPath = inv.invoice_file.replace('/usr/local/ispmanager-app/storage/app/public/', path.join(__dirname, 'storage') + '/');
            if (fs.existsSync(storedPath)) {
                res.setHeader('Content-Type', 'application/pdf');
                res.setHeader('Content-Disposition', `inline; filename=Invoice-${inv.bill_number}.pdf`);
                return res.sendFile(storedPath);
            }
        }

        // Fallback: generate with pdfkit and cache to disk

        const doc = new PDFDocument({ size: 'A4', margin: 50 });
        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader('Content-Disposition', `inline; filename=Invoice-${inv.bill_number}.pdf`);
        const _invChunks = [];
        doc.on('data', c => _invChunks.push(c));
        doc.on('end', () => {
            const buf = Buffer.concat(_invChunks);
            try {
                let sp;
                if (inv.invoice_file && inv.invoice_file.startsWith('/usr/local/ispmanager-app/storage/app/public/')) {
                    sp = inv.invoice_file.replace('/usr/local/ispmanager-app/storage/app/public/', path.join(__dirname, 'storage') + '/');
                } else {
                    const ts = new Date().toISOString().replace(/\D/g,'').slice(2,16);
                    sp = path.join(__dirname, 'storage', String(inv.ftth_id || 'unknown'), ts + '-' + inv.bill_number + '.pdf');
                }
                fs.mkdirSync(path.dirname(sp), { recursive: true });
                fs.writeFileSync(sp, buf);
            } catch (e) { console.error('CRM invoice PDF cache write failed:', e.message); }
            res.send(buf);
        });

        // Header with Logo
        const invoiceLogoPath = path.join(__dirname, 'storage', 'images', cfg.branding.logoFile);
        if (fs.existsSync(invoiceLogoPath)) {
            doc.image(invoiceLogoPath, 50, 40, { width: 200 });
        } else {
            doc.fontSize(20).font('Helvetica-Bold').text(cfg.isp.name, 50, 50);
            doc.fontSize(10).font('Helvetica').text(cfg.isp.tagline, 50, 75);
        }
        doc.fontSize(26).font('Helvetica-Bold').fillColor('#c0392b').text('INVOICE', 370, 48, { width: 175, align: 'right' });
        doc.fillColor('#1e293b');

        doc.moveTo(50, 95).lineTo(545, 95).lineWidth(2).stroke('#c0392b');
        doc.lineWidth(1);

        // Customer Info
        let y = 115;
        doc.fontSize(10).font('Helvetica-Bold').text('Bill To:', 50, y);
        doc.font('Helvetica').text(inv.bill_to || inv.customer_name, 50, y + 15);
        doc.text('FTTH ID: ' + inv.ftth_id, 50, y + 30);
        doc.text(inv.address || '', 50, y + 45, { width: 250 });

        doc.font('Helvetica-Bold').text('Invoice Details:', 350, y);
        doc.font('Helvetica').text('Date Issued: ' + (inv.date_issued || '-'), 350, y + 15);
        doc.text('Period: ' + (inv.period_covered || '-'), 350, y + 30);
        doc.text('Coverage: ' + (inv.start_date || '') + ' to ' + (inv.end_date || ''), 350, y + 45);

        // Table
        y = 200;
        doc.moveTo(50, y).lineTo(545, y).stroke('#e2e8f0');
        y += 10;
        doc.font('Helvetica-Bold').fontSize(9);
        doc.text('DESCRIPTION', 50, y); doc.text('QTY', 280, y); doc.text('RATE', 370, y); doc.text('AMOUNT', 460, y);
        y += 20;
        doc.moveTo(50, y).lineTo(545, y).stroke('#e2e8f0');
        y += 10;

        doc.font('Helvetica').fontSize(10);
        doc.text(inv.service_description || inv.package_name || 'Internet Service', 50, y);
        doc.text(inv.qty || '1', 280, y);
        doc.text((inv.normal_cost || inv.current_charge || 0).toLocaleString() + ' ' + cfg.isp.currency, 370, y);
        doc.text((inv.current_charge || 0).toLocaleString() + ' ' + cfg.isp.currency, 460, y);

        y += 30;
        doc.moveTo(50, y).lineTo(545, y).stroke('#e2e8f0');
        y += 10;

        if (inv.previous_balance && parseInt(inv.previous_balance) > 0) {
            doc.text('Previous Balance', 350, y); doc.text(parseInt(inv.previous_balance).toLocaleString() + ' ' + cfg.isp.currency, 460, y); y += 18;
        }
        if (inv.otc && parseInt(inv.otc) > 0) {
            doc.text('OTC', 350, y); doc.text(parseInt(inv.otc).toLocaleString() + ' ' + cfg.isp.currency, 460, y); y += 18;
        }
        if (inv.discount && parseInt(inv.discount) > 0) {
            doc.text('Discount', 350, y); doc.text('-' + parseInt(inv.discount).toLocaleString() + ' ' + cfg.isp.currency, 460, y); y += 18;
        }
        if (inv.tax && parseInt(inv.tax) > 0) {
            doc.text('Tax', 350, y); doc.text(parseInt(inv.tax).toLocaleString() + ' ' + cfg.isp.currency, 460, y); y += 18;
        }

        y += 5;
        doc.moveTo(350, y).lineTo(545, y).stroke('#1e293b');
        y += 10;
        doc.font('Helvetica-Bold').fontSize(12);
        doc.text('TOTAL', 350, y); doc.text((inv.total_payable || 0).toLocaleString() + ' ' + cfg.isp.currency, 460, y);

        // Footer
        doc.fontSize(9).font('Helvetica').fillColor('#94a3b8');
        doc.text(cfg.branding.pdfFooter, 50, 750, { align: 'center' });

        doc.end();
    } catch (err) {
        console.error('Invoice PDF error:', err);
        res.status(500).json({ error: 'Failed to generate invoice PDF' });
    }
});

app.get('/api/receipts/:id/pdf', requireBilling, async (req, res) => {
    try {
        const [rows] = await pool.execute(
            `SELECT r.*, c.name as customer_name, c.ftth_id, c.phone_1, c.address, c.email,
                    t.name as township_name, u.name as receipt_person_name, cu.name as collected_person_name,
                    i.bill_number, i.invoice_number, i.period_covered, i.service_description, i.start_date, i.end_date,
                    p.name as package_name, p.speed as package_speed
             FROM receipt_records r
             JOIN customers c ON r.customer_id = c.id
             LEFT JOIN townships t ON c.township_id = t.id
             LEFT JOIN users u ON r.receipt_person = u.id
             LEFT JOIN users cu ON r.collected_person = cu.id
             LEFT JOIN invoices i ON r.invoice_id = i.id
             LEFT JOIN customer_packages cp ON cp.customer_id = c.id AND cp.is_active = 1
             LEFT JOIN packages p ON cp.package_id = p.id
             WHERE r.id = ?`, [req.params.id]
        );
        if (rows.length === 0) return res.status(404).json({ error: 'Receipt not found' });
        const rc = rows[0];

        // Serve stored PDF if available (identical to Laravel)
        if (rc.receipt_file) {
            const storedPath = rc.receipt_file.replace('/usr/local/ispmanager-app/storage/app/public/', path.join(__dirname, 'storage') + '/');
            if (fs.existsSync(storedPath)) {
                res.setHeader('Content-Type', 'application/pdf');
                res.setHeader('Content-Disposition', `inline; filename=Receipt-${rc.receipt_number}.pdf`);
                return res.sendFile(storedPath);
            }
        }

        // Fallback: generate with pdfkit (matching Laravel format) and cache to disk
        const doc = new PDFDocument({ size: 'A4', margin: 50 });
        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader('Content-Disposition', `inline; filename=Receipt-${rc.receipt_number}.pdf`);
        const _rctChunks = [];
        doc.on('data', c => _rctChunks.push(c));
        doc.on('end', () => {
            const buf = Buffer.concat(_rctChunks);
            try {
                let sp;
                if (rc.receipt_file && rc.receipt_file.startsWith('/usr/local/ispmanager-app/storage/app/public/')) {
                    sp = rc.receipt_file.replace('/usr/local/ispmanager-app/storage/app/public/', path.join(__dirname, 'storage') + '/');
                } else if (rc.receipt_file) {
                    sp = path.join(__dirname, 'storage', rc.receipt_file);
                } else {
                    const ts = new Date().toISOString().replace(/\D/g,'').slice(2,16);
                    sp = path.join(__dirname, 'storage', String(rc.ftth_id || 'unknown'), ts + '-R' + (rc.bill_no || rc.receipt_number) + '.pdf');
                }
                fs.mkdirSync(path.dirname(sp), { recursive: true });
                fs.writeFileSync(sp, buf);
            } catch (e) { console.error('CRM receipt PDF cache write failed:', e.message); }
            res.send(buf);
        });

        const leftM = 50;
        const pageW = 495; // printable width (A4 = 595 - 50 left - 50 right)
        const rightEdge = leftM + pageW; // 545
        const amt = parseInt(rc.collected_amount || 0);
        const price = amt.toLocaleString('en-US', { minimumFractionDigits: 2 });
        const receiptDate = rc.receipt_date ? new Date(rc.receipt_date) : new Date();
        const dateStr = receiptDate.toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' });
        const svcDesc = (rc.service_description || rc.package_name || 'Internet Service') + (rc.package_speed ? ' - ' + rc.package_speed + ' Mbps' : '');
        const receiptNum = 'REC' + (rc.bill_no || '') + 'RCPT' + (rc.receipt_number || '');
        const invoiceNum = 'INV' + (rc.invoice_number || rc.bill_no || '');
        const fmtDate = (d) => { if (!d) return ''; const dt = new Date(d); return dt.toLocaleDateString('en-GB', {day:'2-digit',month:'2-digit',year:'numeric'}).replace(/\//g,'-'); };
        const servicePeriod = fmtDate(rc.start_date) + ' to ' + fmtDate(rc.end_date);
        const rightColX = 370; // right column start
        const rightColW = rightEdge - rightColX; // width for right column text

        // === HEADER with Logo ===
        const logoPath = path.join(__dirname, 'storage', 'images', cfg.branding.logoFile);
        if (fs.existsSync(logoPath)) {
            doc.image(logoPath, leftM, 40, { width: 200 });
        } else {
            doc.fontSize(22).font('Helvetica-Bold').text(cfg.isp.name, leftM, 50);
            doc.fontSize(9).font('Helvetica').text(cfg.isp.tagline, leftM + 100, 55);
            doc.fontSize(9).text(cfg.isp.country, leftM + 100, 67);
        }
        doc.fontSize(26).font('Helvetica-Bold').fillColor('#c0392b').text('RECEIPT', rightColX, 48, { width: rightColW, align: 'right' });
        doc.fillColor('#1e293b');

        // Red line
        doc.moveTo(leftM, 95).lineTo(rightEdge, 95).lineWidth(2).stroke('#c0392b');
        doc.lineWidth(1);

        // === BILL TO + Receipt info ===
        let y = 115;
        doc.fontSize(10).font('Helvetica-Bold').fillColor('#546e7a').text('BILL TO', leftM, y);
        doc.fillColor('#1e293b');

        // Right side receipt info
        doc.fontSize(8).font('Helvetica').fillColor('#546e7a').text('RECEIPT NUMBER', rightColX, y, { width: rightColW, align: 'right' });
        doc.fontSize(11).font('Helvetica-Bold').fillColor('#1e293b').text(receiptNum, rightColX, y + 11, { width: rightColW, align: 'right' });

        y += 28;
        doc.fontSize(14).font('Helvetica-Bold').text(rc.customer_name, leftM, y);

        doc.fontSize(8).font('Helvetica').fillColor('#546e7a').text('INVOICE NUMBER', rightColX, y, { width: rightColW, align: 'right' });
        doc.fontSize(11).font('Helvetica-Bold').fillColor('#1e293b').text(invoiceNum, rightColX, y + 11, { width: rightColW, align: 'right' });

        y += 28;
        doc.fontSize(9).font('Helvetica').fillColor('#546e7a').text('Customer ID: ' + rc.ftth_id, leftM, y);

        doc.fontSize(8).font('Helvetica').fillColor('#546e7a').text('DATE', rightColX, y, { width: rightColW, align: 'right' });
        doc.fontSize(12).font('Helvetica-Bold').fillColor('#1e293b').text(dateStr, rightColX, y + 11, { width: rightColW, align: 'right' });

        y += 28;
        doc.fontSize(9).font('Helvetica').fillColor('#546e7a');
        const addr = rc.address || '';
        const fullAddr = addr.toLowerCase().includes(rc.township_name ? rc.township_name.toLowerCase() : '___') ? addr : addr + (rc.township_name ? ', ' + rc.township_name + ' Township' : '');
        doc.text('Address: ' + fullAddr, leftM, y, { width: 310 });
        y += doc.heightOfString('Address: ' + fullAddr, { width: 340 }) + 4;
        doc.text('Contact: ' + (rc.phone_1 || '-'), leftM, y);
        y += 14;
        doc.text('Package: ' + svcDesc, leftM, y);

        // === TABLE ===
        y += 30;
        const colX = [leftM, leftM + 40, leftM + 220, leftM + 310, leftM + 395];

        // Table header (dark background)
        doc.rect(leftM, y, pageW, 25).fill('#37474f');
        doc.fontSize(8).font('Helvetica-Bold').fillColor('#ffffff');
        doc.text('NO.', colX[0] + 5, y + 8);
        doc.text('SERVICE DESCRIPTION', colX[1] + 5, y + 8);
        doc.text('QUANTITY', colX[2] + 5, y + 8);
        doc.text('PRICE', colX[3] + 5, y + 8);
        doc.text('TOTAL AMOUNT', colX[4] + 5, y + 8);
        y += 25;

        // Table row
        doc.fillColor('#1e293b');
        const rowY = y + 8;
        doc.fontSize(9).font('Helvetica-Bold').text('1', colX[0] + 5, rowY);
        doc.text(svcDesc, colX[1] + 5, rowY, { width: 190 });
        doc.fontSize(8).font('Helvetica').fillColor('#546e7a');
        doc.text('Internet Monthly Subscription', colX[1] + 5, rowY + 16);
        doc.text('Service Period: ' + servicePeriod, colX[1] + 5, rowY + 28);
        doc.fillColor('#1e293b').font('Helvetica');
        doc.fontSize(9).text('1 Month', colX[2] + 5, rowY);
        doc.text(price, colX[3] + 5, rowY);
        doc.text(price, colX[4] + 5, rowY);
        y += 55;

        // Separator
        doc.moveTo(leftM, y).lineTo(rightEdge, y).stroke('#e0e0e0');
        y += 8;

        // Subtotal
        doc.fontSize(9).font('Helvetica').text('Subtotal', colX[3] - 20, y, { width: 100, align: 'right' });
        doc.text(cfg.isp.currency + ' ' + price, colX[4] + 5, y);
        y += 20;

        // Separator
        doc.moveTo(leftM, y).lineTo(rightEdge, y).stroke('#e0e0e0');
        y += 8;

        // Grand Total
        doc.font('Helvetica-Bold').text('Grand Total', colX[3] - 20, y, { width: 100, align: 'right' });
        doc.text(cfg.isp.currency + ' ' + price, colX[4] + 5, y);
        y += 20;

        // Separator
        doc.moveTo(leftM, y).lineTo(rightEdge, y).stroke('#e0e0e0');
        y += 8;

        // Paid
        doc.font('Helvetica-Bold').text('Paid', colX[3] - 20, y, { width: 100, align: 'right' });
        doc.text(cfg.isp.currency + ' ' + price, colX[4] + 5, y);
        y += 25;

        // === SERVICE PERIOD (grey box) ===
        doc.rect(leftM, y, pageW, 35).fill('#f5f5f5');
        doc.fontSize(8).font('Helvetica-Bold').fillColor('#546e7a').text('SERVICE PERIOD', leftM + 10, y + 5);
        doc.fontSize(10).font('Helvetica').fillColor('#1e293b').text(servicePeriod, leftM + 10, y + 18);
        y += 40;

        // === REMARK (grey box, if exists) ===
        if (rc.remark) {
            doc.rect(leftM, y, pageW, 35).fill('#f5f5f5');
            doc.fontSize(8).font('Helvetica-Bold').fillColor('#546e7a').text('REMARK', leftM + 10, y + 5);
            doc.fontSize(10).font('Helvetica').fillColor('#1e293b').text(rc.remark, leftM + 10, y + 18, { width: pageW - 20 });
            y += 40;
        }

        // === SIGNATURES ===
        y += 30;
        doc.fontSize(10).font('Helvetica').fillColor('#1e293b');
        doc.text('Collected Person : ' + (rc.collected_person_name || rc.receipt_person_name || ''), leftM, y);
        doc.text('Paid By : ' + rc.customer_name, 320, y);

        y += 40;
        doc.moveTo(leftM, y).lineTo(leftM + 150, y).stroke('#546e7a');
        doc.moveTo(320, y).lineTo(470, y).stroke('#546e7a');
        y += 5;
        doc.fontSize(8).fillColor('#546e7a').text('Signature', leftM, y);
        doc.text('Signature', 320, y);

        doc.end();
    } catch (err) {
        console.error('Receipt PDF error:', err);
        res.status(500).json({ error: 'Failed to generate receipt PDF' });
    }
});

// ============ ADMIN ROUTES ============

// Role middleware for admin routes

// Per-user finance_access flag (added 2026-05-08). Gates ONLY finance-summary
// endpoints (revenue totals, expense data, profit/loss reports). Routine
// billing operations (invoice/receipt CRUD, PDF download) remain open to
// non-staff per the existing role model via requireBilling — those routes do
// NOT use this gate.
function requireFinanceAccess(req, res, next) {
    if (!req.session.user || req.session.user.finance_access !== 1) {
        return res.status(403).json({ error: 'Revenue/expense/profit data is restricted to authorized finance users.' });
    }
    next();
}
// Original "non-staff" check preserved for routine billing operations
// (invoice list, receipt list/upload, customer invoice/receipt views, PDFs,
// RADIUS extension on payment). Admins and super_admins reach these — staff
// users do not. This is unchanged behavior from before 2026-05-08.
function requireBilling(req, res, next) {
    if (req.session.user && req.session.user.role === 'staff') {
        return res.status(403).json({ error: 'Billing actions are restricted to admin users.' });
    }
    next();
}
function requireAdmin(req, res, next) {
    if (!req.session.user || !['admin', 'super_admin'].includes(req.session.user.role)) {
        return res.status(403).json({ error: 'Admin access required' });
    }
    next();
}
function requireSuperAdmin(req, res, next) {
    if (!req.session.user || req.session.user.role !== 'super_admin') {
        return res.status(403).json({ error: 'Super admin access required' });
    }
    next();
}

// --- OSSBSS Users (portal access) ---
app.get('/api/admin/users', requireSuperAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT id, email, name, role, is_active, last_login, created_at FROM ossbss_users ORDER BY created_at');
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch users' }); }
});
app.post('/api/admin/users', requireSuperAdmin, async (req, res) => {
    try {
        const { email, name, role } = req.body;
        if (!email) return res.status(400).json({ error: 'Email is required' });
        await pool.execute('INSERT INTO ossbss_users (email, name, role) VALUES (?, ?, ?)', [email, name || null, role || 'staff']);
        res.json({ message: 'User added' });
    } catch (err) {
        if (err.code === 'ER_DUP_ENTRY') return res.status(400).json({ error: 'User already exists' });
        res.status(500).json({ error: 'Failed to add user' });
    }
});
app.put('/api/admin/users/:id', requireSuperAdmin, async (req, res) => {
    try {
        const { email, name, role, is_active } = req.body;
        await pool.execute('UPDATE ossbss_users SET email=?, name=?, role=?, is_active=? WHERE id=?',
            [email, name, role, is_active !== undefined ? is_active : 1, req.params.id]);
        res.json({ message: 'User updated' });
    } catch (err) { res.status(500).json({ error: 'Failed to update user' }); }
});
app.delete('/api/admin/users/:id', requireSuperAdmin, async (req, res) => {
    try {
        if (req.params.id == req.session.user.id) return res.status(400).json({ error: 'Cannot delete yourself' });
        await pool.execute('DELETE FROM ossbss_users WHERE id = ?', [req.params.id]);
        res.json({ message: 'User deleted' });
    } catch (err) { res.status(500).json({ error: 'Failed to delete user' }); }
});

// --- Staff Users (dk_imdb.users — the Laravel users) ---
app.get('/api/admin/staff', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute(
            `SELECT u.id, u.name, u.email, u.phone, u.role, u.disabled, u.last_login_time, u.last_login_ip,
                    r.name as role_name
             FROM users u LEFT JOIN roles r ON u.role = r.id ORDER BY u.id`
        );
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch staff' }); }
});
app.put('/api/admin/staff/:id', requireSuperAdmin, async (req, res) => {
    try {
        const { name, email, phone, role, disabled } = req.body;
        await pool.execute('UPDATE users SET name=?, email=?, phone=?, role=?, disabled=? WHERE id=?',
            [name, email, phone, role, disabled !== undefined ? disabled : 0, req.params.id]);
        res.json({ message: 'Staff updated' });
    } catch (err) { res.status(500).json({ error: 'Failed to update staff' }); }
});

// --- Roles ---
app.get('/api/admin/roles', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT * FROM roles ORDER BY id');
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch roles' }); }
});
app.post('/api/admin/roles', requireSuperAdmin, async (req, res) => {
    try {
        const { name } = req.body;
        if (!name) return res.status(400).json({ error: 'Name is required' });
        const [result] = await pool.execute('INSERT INTO roles (name) VALUES (?)', [name]);
        res.json({ id: result.insertId, message: 'Role created' });
    } catch (err) { res.status(500).json({ error: 'Failed to create role' }); }
});
app.put('/api/admin/roles/:id', requireSuperAdmin, async (req, res) => {
    try {
        const fields = req.body;
        const sets = Object.keys(fields).map(k => `${k} = ?`).join(', ');
        const vals = Object.values(fields);
        await pool.execute(`UPDATE roles SET ${sets} WHERE id = ?`, [...vals, req.params.id]);
        res.json({ message: 'Role updated' });
    } catch (err) { res.status(500).json({ error: 'Failed to update role' }); }
});

// --- Cities ---
app.get('/api/admin/cities', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT * FROM cities ORDER BY name');
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch cities' }); }
});
app.post('/api/admin/cities', requireSuperAdmin, async (req, res) => {
    try {
        const { name, short_code } = req.body;
        const [result] = await pool.execute('INSERT INTO cities (name, short_code) VALUES (?, ?)', [name, short_code || null]);
        res.json({ id: result.insertId, message: 'City created' });
    } catch (err) { res.status(500).json({ error: 'Failed to create city' }); }
});
app.put('/api/admin/cities/:id', requireSuperAdmin, async (req, res) => {
    try {
        const { name, short_code } = req.body;
        await pool.execute('UPDATE cities SET name=?, short_code=? WHERE id=?', [name, short_code, req.params.id]);
        res.json({ message: 'City updated' });
    } catch (err) { res.status(500).json({ error: 'Failed to update city' }); }
});
app.delete('/api/admin/cities/:id', requireSuperAdmin, async (req, res) => {
    try {
        await pool.execute('DELETE FROM cities WHERE id = ?', [req.params.id]);
        res.json({ message: 'City deleted' });
    } catch (err) { res.status(500).json({ error: 'Failed to delete city' }); }
});

// --- Townships ---
app.get('/api/admin/townships', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute(
            'SELECT t.*, c.name as city_name FROM townships t LEFT JOIN cities c ON t.city_id = c.id ORDER BY t.name'
        );
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch townships' }); }
});
app.post('/api/admin/townships', requireSuperAdmin, async (req, res) => {
    try {
        const { name, short_code, city_id } = req.body;
        const [result] = await pool.execute('INSERT INTO townships (name, short_code, city_id) VALUES (?, ?, ?)', [name, short_code, city_id]);
        res.json({ id: result.insertId, message: 'Township created' });
    } catch (err) { res.status(500).json({ error: 'Failed to create township' }); }
});
app.put('/api/admin/townships/:id', requireSuperAdmin, async (req, res) => {
    try {
        const { name, short_code, city_id } = req.body;
        await pool.execute('UPDATE townships SET name=?, short_code=?, city_id=? WHERE id=?', [name, short_code, city_id, req.params.id]);
        res.json({ message: 'Township updated' });
    } catch (err) { res.status(500).json({ error: 'Failed to update township' }); }
});
app.delete('/api/admin/townships/:id', requireSuperAdmin, async (req, res) => {
    try {
        const [refs] = await pool.execute('SELECT COUNT(*) as cnt FROM customers WHERE township_id = ?', [req.params.id]);
        if (refs[0].cnt > 0) return res.status(400).json({ error: `Cannot delete: ${refs[0].cnt} customers use this township` });
        await pool.execute('DELETE FROM townships WHERE id = ?', [req.params.id]);
        res.json({ message: 'Township deleted' });
    } catch (err) { res.status(500).json({ error: 'Failed to delete township' }); }
});

// --- Bundles (Package Bundles + Equipment) ---
app.get('/api/admin/bundles', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute(
            `SELECT pb.*, p.name as package_name, be.name as equipment_name
             FROM package_bundles pb
             LEFT JOIN packages p ON pb.package_id = p.id
             LEFT JOIN bundle_equiptments be ON pb.bundle_equiptment_id = be.id
             ORDER BY pb.id`
        );
        const [equipment] = await pool.execute('SELECT * FROM bundle_equiptments ORDER BY name');
        res.json({ bundles: rows, equipment });
    } catch (err) { res.status(500).json({ error: 'Failed to fetch bundles' }); }
});
app.post('/api/admin/bundles', requireSuperAdmin, async (req, res) => {
    try {
        const { package_id, bundle_equiptment_id, qty } = req.body;
        const [result] = await pool.execute('INSERT INTO package_bundles (package_id, bundle_equiptment_id, qty) VALUES (?, ?, ?)',
            [package_id, bundle_equiptment_id, qty]);
        res.json({ id: result.insertId, message: 'Bundle created' });
    } catch (err) { res.status(500).json({ error: 'Failed to create bundle' }); }
});

// --- Subcoms ---
app.get('/api/admin/subcoms', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT * FROM subcoms ORDER BY name');
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch subcoms' }); }
});
app.post('/api/admin/subcoms', requireSuperAdmin, async (req, res) => {
    try {
        const { name, rate, contact_person, email, phone } = req.body;
        const [result] = await pool.execute('INSERT INTO subcoms (name, rate, contact_person, email, phone) VALUES (?,?,?,?,?)',
            [name, rate, contact_person, email, phone]);
        res.json({ id: result.insertId, message: 'Subcom created' });
    } catch (err) { res.status(500).json({ error: 'Failed to create subcom' }); }
});
app.put('/api/admin/subcoms/:id', requireSuperAdmin, async (req, res) => {
    try {
        const { name, rate, contact_person, email, phone, disabled } = req.body;
        await pool.execute('UPDATE subcoms SET name=?, rate=?, contact_person=?, email=?, phone=?, disabled=? WHERE id=?',
            [name, rate, contact_person, email, phone, disabled || 0, req.params.id]);
        res.json({ message: 'Subcom updated' });
    } catch (err) { res.status(500).json({ error: 'Failed to update subcom' }); }
});

// --- POPs ---
app.get('/api/admin/pops', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT * FROM pops ORDER BY site_name');
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch POPs' }); }
});
app.post('/api/admin/pops', requireSuperAdmin, async (req, res) => {
    try {
        const { site_name, site_description, site_location } = req.body;
        const [result] = await pool.execute('INSERT INTO pops (site_name, site_description, site_location) VALUES (?,?,?)',
            [site_name, site_description || null, site_location || null]);
        res.json({ id: result.insertId, message: 'POP created' });
    } catch (err) { res.status(500).json({ error: 'Failed to create POP' }); }
});
app.put('/api/admin/pops/:id', requireSuperAdmin, async (req, res) => {
    try {
        const { site_name, site_description, site_location } = req.body;
        await pool.execute('UPDATE pops SET site_name=?, site_description=?, site_location=? WHERE id=?',
            [site_name, site_description, site_location, req.params.id]);
        res.json({ message: 'POP updated' });
    } catch (err) { res.status(500).json({ error: 'Failed to update POP' }); }
});

// --- POP Devices ---
app.get('/api/admin/pop-devices', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute(
            'SELECT pd.*, p.site_name as pop_name FROM pop_devices pd LEFT JOIN pops p ON pd.pop_id = p.id ORDER BY pd.id'
        );
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch POP devices' }); }
});

// --- DN Ports ---
app.get('/api/admin/dn-ports', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute(
            `SELECT d.*, pd.device_name as pop_device_name, p.site_name as pop_name
             FROM dn_ports d
             LEFT JOIN pop_devices pd ON d.pop_device_id = pd.id
             LEFT JOIN pops p ON pd.pop_id = p.id
             ORDER BY d.id`
        );
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch DN ports' }); }
});
app.post('/api/admin/dn-ports', requireSuperAdmin, async (req, res) => {
    try {
        const { name, port, description, location, input_dbm, pop, pop_device_id, gpon_frame, gpon_slot, gpon_port } = req.body;
        const [result] = await pool.execute(
            'INSERT INTO dn_ports (name, port, description, location, input_dbm, pop, pop_device_id, gpon_frame, gpon_slot, gpon_port) VALUES (?,?,?,?,?,?,?,?,?,?)',
            [name, port, description, location, input_dbm, pop || '{}', pop_device_id, gpon_frame, gpon_slot, gpon_port]);
        res.json({ id: result.insertId, message: 'DN Port created' });
    } catch (err) { res.status(500).json({ error: 'Failed to create DN port' }); }
});

// --- SN Ports ---
app.get('/api/admin/sn-ports', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute(
            'SELECT s.*, d.name as dn_name FROM sn_ports s LEFT JOIN dn_ports d ON s.dn_id = d.id ORDER BY s.id'
        );
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch SN ports' }); }
});
app.post('/api/admin/sn-ports', requireSuperAdmin, async (req, res) => {
    try {
        const { name, port, dn_id, description, location, input_dbm } = req.body;
        const [result] = await pool.execute(
            'INSERT INTO sn_ports (name, port, dn_id, description, location, input_dbm) VALUES (?,?,?,?,?,?)',
            [name, port, dn_id, description, location, input_dbm]);
        res.json({ id: result.insertId, message: 'SN Port created' });
    } catch (err) { res.status(500).json({ error: 'Failed to create SN port' }); }
});

// --- SLA ---
app.get('/api/admin/sla', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT * FROM sla ORDER BY id');
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch SLA' }); }
});
app.post('/api/admin/sla', requireSuperAdmin, async (req, res) => {
    try {
        const { percentage } = req.body;
        const [result] = await pool.execute('INSERT INTO sla (percentage) VALUES (?)', [percentage]);
        res.json({ id: result.insertId, message: 'SLA created' });
    } catch (err) { res.status(500).json({ error: 'Failed to create SLA' }); }
});

// --- Packages ---
app.get('/api/admin/packages', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute(
            'SELECT p.*, s.percentage as sla_percentage FROM packages p LEFT JOIN sla s ON p.sla_id = s.id ORDER BY p.name'
        );
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch packages' }); }
});
app.post('/api/admin/packages', requireSuperAdmin, async (req, res) => {
    try {
        const { name, speed, radius_package, contract_period, type, sla_id, status, price, currency } = req.body;
        const [result] = await pool.execute(
            'INSERT INTO packages (name, speed, radius_package, contract_period, type, sla_id, status, price, currency) VALUES (?,?,?,?,?,?,?,?,?)',
            [name, speed, radius_package, contract_period || 1, type || 'ftth', sla_id || 0, status || 0, price, currency || 'mmk']);
        res.json({ id: result.insertId, message: 'Package created' });
    } catch (err) { res.status(500).json({ error: 'Failed to create package' }); }
});
app.put('/api/admin/packages/:id', requireSuperAdmin, async (req, res) => {
    try {
        const { name, speed, radius_package, contract_period, type, sla_id, status, price, currency } = req.body;
        await pool.execute(
            'UPDATE packages SET name=?, speed=?, radius_package=?, contract_period=?, type=?, sla_id=?, status=?, price=?, currency=? WHERE id=?',
            [name, speed, radius_package, contract_period, type, sla_id, status, price, currency, req.params.id]);
        res.json({ message: 'Package updated' });
    } catch (err) { res.status(500).json({ error: 'Failed to update package' }); }
});

// --- Projects ---
app.get('/api/admin/projects', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT * FROM projects ORDER BY name');
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch projects' }); }
});
app.post('/api/admin/projects', requireSuperAdmin, async (req, res) => {
    try {
        const { name } = req.body;
        const [result] = await pool.execute('INSERT INTO projects (name) VALUES (?)', [name]);
        res.json({ id: result.insertId, message: 'Project created' });
    } catch (err) { res.status(500).json({ error: 'Failed to create project' }); }
});
app.put('/api/admin/projects/:id', requireSuperAdmin, async (req, res) => {
    try {
        const { name } = req.body;
        await pool.execute('UPDATE projects SET name=? WHERE id=?', [name, req.params.id]);
        res.json({ message: 'Project updated' });
    } catch (err) { res.status(500).json({ error: 'Failed to update project' }); }
});

// --- Customer Status ---
app.get('/api/admin/statuses', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT * FROM status ORDER BY id');
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch statuses' }); }
});
app.put('/api/admin/statuses/:id', requireSuperAdmin, async (req, res) => {
    try {
        const { name, color, type } = req.body;
        await pool.execute('UPDATE status SET name=?, color=?, type=? WHERE id=?', [name, color, type, req.params.id]);
        res.json({ message: 'Status updated' });
    } catch (err) { res.status(500).json({ error: 'Failed to update status' }); }
});

// --- Email Templates ---
app.get('/api/admin/templates', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT * FROM email_templates ORDER BY id');
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch templates' }); }
});
app.post('/api/admin/templates', requireSuperAdmin, async (req, res) => {
    try {
        const { name, title, cc_email, body, type, default_name, is_bulk } = req.body;
        const [result] = await pool.execute(
            'INSERT INTO email_templates (name, title, cc_email, body, type, default_name, is_bulk) VALUES (?,?,?,?,?,?,?)',
            [name, title, cc_email, body, type, default_name, is_bulk || 0]);
        res.json({ id: result.insertId, message: 'Template created' });
    } catch (err) { res.status(500).json({ error: 'Failed to create template' }); }
});
app.put('/api/admin/templates/:id', requireSuperAdmin, async (req, res) => {
    try {
        const { name, title, cc_email, body, type, default_name, is_bulk } = req.body;
        await pool.execute(
            'UPDATE email_templates SET name=?, title=?, cc_email=?, body=?, type=?, default_name=?, is_bulk=? WHERE id=?',
            [name, title, cc_email, body, type, default_name, is_bulk, req.params.id]);
        res.json({ message: 'Template updated' });
    } catch (err) { res.status(500).json({ error: 'Failed to update template' }); }
});

// --- Announcements ---
app.get('/api/admin/announcements', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT * FROM announcements ORDER BY id DESC');
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch announcements' }); }
});

// --- SMS Gateway ---
app.get('/api/admin/sms-gateway', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT * FROM sms_gateway ORDER BY id');
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch SMS gateway' }); }
});
app.put('/api/admin/sms-gateway/:id', requireSuperAdmin, async (req, res) => {
    try {
        const { sender_id, status, api_url, sid, token, single_sms, bulk_sms, info } = req.body;
        await pool.execute(
            'UPDATE sms_gateway SET sender_id=?, status=?, api_url=?, sid=?, token=?, single_sms=?, bulk_sms=?, info=? WHERE id=?',
            [sender_id, status, api_url, sid, token, single_sms, bulk_sms, info, req.params.id]);
        res.json({ message: 'SMS gateway updated' });
    } catch (err) { res.status(500).json({ error: 'Failed to update SMS gateway' }); }
});

// --- RADIUS Config ---
app.get('/api/admin/radius-config', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT * FROM radius_config ORDER BY id');
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch RADIUS config' }); }
});
app.put('/api/admin/radius-config/:id', requireSuperAdmin, async (req, res) => {
    try {
        const { server, port, enabled, admin_user, admin_password } = req.body;
        await pool.execute('UPDATE radius_config SET server=?, port=?, enabled=?, admin_user=?, admin_password=? WHERE id=?',
            [server, port, enabled, admin_user, admin_password, req.params.id]);
        res.json({ message: 'RADIUS config updated' });
    } catch (err) { res.status(500).json({ error: 'Failed to update RADIUS config' }); }
});

// --- Billing Config ---
app.get('/api/admin/billing-config', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT * FROM bill_configuration ORDER BY id');
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch billing config' }); }
});
app.put('/api/admin/billing-config/:id', requireSuperAdmin, async (req, res) => {
    try {
        const { exclude_list, mrc_day, prepaid_day, mrc_month, prepaid_month } = req.body;
        await pool.execute('UPDATE bill_configuration SET exclude_list=?, mrc_day=?, prepaid_day=?, mrc_month=?, prepaid_month=? WHERE id=?',
            [exclude_list, mrc_day, prepaid_day, mrc_month, prepaid_month, req.params.id]);
        res.json({ message: 'Billing config updated' });
    } catch (err) { res.status(500).json({ error: 'Failed to update billing config' }); }
});

// --- SMTP Settings ---
app.get('/api/admin/smtp', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT * FROM smtp_settings ORDER BY id');
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch SMTP settings' }); }
});
app.put('/api/admin/smtp/:id', requireSuperAdmin, async (req, res) => {
    try {
        const { host, port, encryption, username, password, from_address, from_name, is_active } = req.body;
        await pool.execute(
            'UPDATE smtp_settings SET host=?, port=?, encryption=?, username=?, password=?, from_address=?, from_name=?, is_active=? WHERE id=?',
            [host, port, encryption, username, password, from_address, from_name, is_active, req.params.id]);
        res.json({ message: 'SMTP settings updated' });
    } catch (err) { res.status(500).json({ error: 'Failed to update SMTP settings' }); }
});

// --- System Settings ---
app.get('/api/admin/system-settings', requireAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT * FROM system_settings ORDER BY id');
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch system settings' }); }
});
app.put('/api/admin/system-settings/:id', requireSuperAdmin, async (req, res) => {
    try {
        const { application_name, accent_color, theme_color } = req.body;
        await pool.execute('UPDATE system_settings SET application_name=?, accent_color=?, theme_color=? WHERE id=?',
            [application_name, accent_color, theme_color, req.params.id]);
        res.json({ message: 'System settings updated' });
    } catch (err) { res.status(500).json({ error: 'Failed to update system settings' }); }
});

// --- Activity Log ---
app.get('/api/admin/activity-log', requireAdmin, async (req, res) => {
    try {
        const page = Math.max(1, parseInt(req.query.page) || 1);
        const limit = Math.min(100, parseInt(req.query.limit) || 50);
        const offset = (page - 1) * limit;

        let where = 'WHERE 1=1';
        const params = [];
        if (req.query.search) {
            where += ' AND (a.description LIKE ? OR a.subject_type LIKE ? OR a.causer_type LIKE ?)';
            const s = '%' + req.query.search + '%';
            params.push(s, s, s);
        }

        const [countRows] = await pool.execute('SELECT COUNT(*) as total FROM activity_log a ' + where, params);
        const [rows] = await pool.execute(
            `SELECT a.* FROM activity_log a ${where} ORDER BY a.id DESC LIMIT ${limit} OFFSET ${offset}`, params
        );
        res.json({ logs: rows, total: countRows[0].total, page, pages: Math.ceil(countRows[0].total / limit) });
    } catch (err) { res.status(500).json({ error: 'Failed to fetch activity log' }); }
});

// --- Database Backup Info ---
app.get('/api/admin/db-backup', requireSuperAdmin, async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT * FROM db_backup ORDER BY id DESC LIMIT 20');
        res.json(rows);
    } catch (err) { res.status(500).json({ error: 'Failed to fetch backup info' }); }
});

// Admin page route
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin.html')));


// ============ BILLING ROUTES ============
app.get("/billing", (req, res) => res.sendFile(path.join(__dirname, "public", "billing.html")));

app.get("/api/billing/stats", requireBilling, async (req, res) => {
    try {
        const [[monthly]] = await pool.execute("SELECT COALESCE(SUM(CAST(collected_amount AS DECIMAL(15,2))),0) as month_collected FROM receipt_records WHERE MONTH(created_at)=MONTH(NOW()) AND YEAR(created_at)=YEAR(NOW())");
        const [[today2]] = await pool.execute("SELECT COALESCE(SUM(CAST(collected_amount AS DECIMAL(15,2))),0) as today_collected FROM receipt_records WHERE DATE(created_at)=CURDATE()");
        const [[pending]] = await pool.execute("SELECT COUNT(*) as pending_count FROM invoices i LEFT JOIN receipt_records r ON r.invoice_id=i.id WHERE r.id IS NULL OR r.status NOT IN ('full_paid','over_paid')");
        const [[pendingAmt]] = await pool.execute("SELECT COALESCE(SUM(i.total_payable),0) as pending_amount FROM invoices i LEFT JOIN receipt_records r ON r.invoice_id=i.id WHERE (r.id IS NULL OR r.status NOT IN ('full_paid','over_paid')) AND i.created_at >= DATE_SUB(NOW(), INTERVAL 90 DAY)");
        res.json({ month_collected: monthly.month_collected, today_collected: today2.today_collected, pending_count: pending.pending_count, pending_amount: pendingAmt.pending_amount });
    } catch (err) { console.error("Billing stats error:", err); res.status(500).json({ error: "Failed" }); }
});

app.get("/api/billing/all-invoices", requireBilling, async (req, res) => {
    try {
        const page = parseInt(req.query.page) || 1;
        const limit = parseInt(req.query.limit) || 50;
        const offset = (page - 1) * limit;
        const search = req.query.search || "";
        const status = req.query.status || "";
        let where = "WHERE 1=1"; const params = [];
        if (search) { where += " AND (c.name LIKE ? OR c.ftth_id LIKE ? OR i.bill_number LIKE ?)"; params.push("%" + search + "%", "%" + search + "%", "%" + search + "%"); }
        if (status === "paid") where += " AND r.status IN ('full_paid','over_paid')";
        else if (status === "unpaid") where += " AND (r.id IS NULL OR r.status NOT IN ('full_paid','over_paid'))";
        const [rows] = await pool.execute(
            "SELECT i.id, i.bill_number, i.period_covered, i.total_payable, i.date_issued, i.end_date, i.bill_month, i.bill_year," +
            " c.id as customer_id, c.name as customer_name, c.ftth_id, c.phone_1," +
            " r.status as receipt_status, r.collected_amount, r.payment_channel, r.receipt_number, r.id as receipt_id" +
            " FROM invoices i JOIN customers c ON c.id = i.customer_id LEFT JOIN receipt_records r ON r.invoice_id = i.id" +
            " " + where + " ORDER BY i.created_at DESC LIMIT " + limit + " OFFSET " + offset, params);
        const [[{total}]] = await pool.execute(
            "SELECT COUNT(*) as total FROM invoices i JOIN customers c ON c.id=i.customer_id LEFT JOIN receipt_records r ON r.invoice_id=i.id " + where, params);
        res.json({ data: rows, total, page, limit });
    } catch (err) { console.error("All invoices error:", err); res.status(500).json({ error: "Failed" }); }
});

// ============ MANUAL RECEIPT CREATION ============
app.post("/api/receipts/manual", requireBilling, async (req, res) => {
    const { invoice_id, collected_amount, payment_channel, transition, remark, receipt_date, extend_radius } = req.body;
    if (!invoice_id || !collected_amount || !payment_channel) return res.status(400).json({ error: "invoice_id, collected_amount, payment_channel are required" });
    try {
        const [[inv]] = await pool.execute(
            "SELECT i.*, c.pppoe_account, c.id as cust_id FROM invoices i JOIN customers c ON c.id=i.customer_id WHERE i.id=?", [invoice_id]);
        if (!inv) return res.status(404).json({ error: "Invoice not found" });
        const issued = parseInt(inv.total_payable) || 0;
        const collected = parseInt(collected_amount);
        let status = "full_paid";
        if (collected < issued) status = "under_paid";
        else if (collected > issued) status = "over_paid";
        const outstanding = Math.max(0, issued - collected);
        const ts = new Date().toISOString().replace(/[^0-9]/g, "").slice(2, 16);
        const rcpt_number = cfg.branding.receiptPrefix + ts;
        const rdate = receipt_date || new Date().toISOString().slice(0, 19).replace("T", " ");
        const month = new Date().getMonth() + 1;
        const year = new Date().getFullYear();
        await pool.execute(
            "INSERT INTO receipt_records (customer_id,receipt_number,month,year,bill_no,invoice_id,status,issue_amount,collected_amount,outstanding_amount,payment_channel,transition,receipt_date,remark,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,NOW(),NOW())",
            [inv.cust_id, rcpt_number, month, year, inv.bill_number, invoice_id, status, issued, collected, outstanding, payment_channel, transition || null, rdate, remark || null]);
        if ((status === "full_paid" || status === "over_paid") && extend_radius && inv.pppoe_account && inv.end_date) {
            try {
                const d = new Date(inv.end_date);
                const mns = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];
                const expStr = d.getDate() + " " + mns[d.getMonth()] + " " + d.getFullYear();
                const [existR] = await pool.execute("SELECT id FROM radcheck WHERE username=? AND attribute='Expiration' LIMIT 1", [inv.pppoe_account]);
                if (existR.length > 0) { await pool.execute("UPDATE radcheck SET value=? WHERE username=? AND attribute='Expiration'", [expStr, inv.pppoe_account]); }
                else { await pool.execute("INSERT INTO radcheck (username,attribute,op,value) VALUES (?,?,?,?)", [inv.pppoe_account, "Expiration", ":=", expStr]); }
            } catch (re) { console.error("RADIUS expiry update failed:", re.message); }
        }
        res.json({ success: true, receipt_number: rcpt_number, status, outstanding });
    } catch (err) { console.error("Manual receipt error:", err); res.status(500).json({ error: "Failed: " + err.message }); }
});

app.get("/api/receipts", requireBilling, async (req, res) => {
    try {
        const page = parseInt(req.query.page) || 1;
        const limit = parseInt(req.query.limit) || 50;
        const offset = (page - 1) * limit;
        const search = req.query.search || "";
        const rstatus = req.query.status || "";
        let where = "WHERE 1=1"; const params = [];
        if (search) { where += " AND (c.name LIKE ? OR c.ftth_id LIKE ? OR r.receipt_number LIKE ?)"; params.push("%" + search + "%", "%" + search + "%", "%" + search + "%"); }
        if (rstatus) { where += " AND r.status = ?"; params.push(rstatus); }
        const [rows] = await pool.execute(
            "SELECT r.id, r.receipt_number, r.status, r.issue_amount, r.collected_amount, r.outstanding_amount," +
            " r.payment_channel, r.transition, r.receipt_date, r.remark, r.created_at," +
            " r.voucher_url," +
            " c.id as customer_id, c.name as customer_name, c.ftth_id," +
            " i.bill_number, i.period_covered" +
            " FROM receipt_records r JOIN customers c ON c.id = r.customer_id LEFT JOIN invoices i ON i.id = r.invoice_id" +
            " " + where + " ORDER BY r.created_at DESC LIMIT " + limit + " OFFSET " + offset, params);
        const [[{total}]] = await pool.execute(
            "SELECT COUNT(*) as total FROM receipt_records r JOIN customers c ON c.id=r.customer_id LEFT JOIN invoices i ON i.id=r.invoice_id " + where, params);
        res.json({ data: rows, total, page, limit });
    } catch (err) { console.error("Receipts list error:", err); res.status(500).json({ error: "Failed" }); }
});


// ============ SLIP UPLOAD ============
const multer = require('multer');
const slipStorage = multer.diskStorage({
    destination: (req, file, cb) => {
        const dir = path.join(__dirname, 'public', 'slips');
        require('fs').mkdirSync(dir, { recursive: true });
        cb(null, dir);
    },
    filename: (req, file, cb) => {
        const ext = path.extname(file.originalname) || '.jpg';
        cb(null, 'slip_' + Date.now() + ext);
    }
});
const slipUpload = multer({ storage: slipStorage, limits: { fileSize: 10 * 1024 * 1024 } });

app.post("/api/receipts/:id/slip", requireBilling, slipUpload.single('slip'), async (req, res) => {
    const { id } = req.params;
    try {
        const [[rec]] = await pool.execute("SELECT id, voucher_url FROM receipt_records WHERE id=? LIMIT 1", [id]);
        if (!rec) return res.status(404).json({ error: "Receipt not found" });
        if (!req.file) return res.status(400).json({ error: "No file uploaded" });
        const slipUrl = `/slips/${req.file.filename}`;
        await pool.execute("UPDATE receipt_records SET voucher_url=? WHERE id=?", [slipUrl, id]);
        res.json({ success: true, voucher_url: slipUrl });
    } catch (err) { console.error("Slip upload error:", err); res.status(500).json({ error: "Failed" }); }
});

// ============ RADIUS CONTROL ============
app.post("/api/radius/extend", requireBilling, async (req, res) => {
    const { ftth_id, end_date } = req.body;
    if (!ftth_id || !end_date) return res.status(400).json({ error: "ftth_id and end_date required" });
    try {
        const [[cust]] = await pool.execute("SELECT pppoe_account FROM customers WHERE ftth_id=? LIMIT 1", [ftth_id]);
        if (!cust || !cust.pppoe_account) return res.status(404).json({ error: "No PPPoE account for this customer" });
        const d = new Date(end_date);
        const mns = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];
        const expStr = d.getDate() + " " + mns[d.getMonth()] + " " + d.getFullYear();
        const [existR] = await pool.execute("SELECT id FROM radcheck WHERE username=? AND attribute='Expiration' LIMIT 1", [cust.pppoe_account]);
        if (existR.length > 0) { await pool.execute("UPDATE radcheck SET value=? WHERE username=? AND attribute='Expiration'", [expStr, cust.pppoe_account]); }
        else { await pool.execute("INSERT INTO radcheck (username,attribute,op,value) VALUES (?,?,?,?)", [cust.pppoe_account, "Expiration", ":=", expStr]); }
        res.json({ success: true, pppoe_account: cust.pppoe_account, new_expiry: expStr });
    } catch (err) { console.error("RADIUS extend error:", err); res.status(500).json({ error: "Failed" }); }
});

app.post("/api/radius/suspend", requireAdmin, async (req, res) => {
    const { ftth_id } = req.body;
    if (!ftth_id) return res.status(400).json({ error: "ftth_id required" });
    try {
        const [[cust]] = await pool.execute("SELECT pppoe_account FROM customers WHERE ftth_id=? LIMIT 1", [ftth_id]);
        if (!cust || !cust.pppoe_account) return res.status(404).json({ error: "No PPPoE account" });
        const [exR] = await pool.execute("SELECT id FROM radcheck WHERE username=? AND attribute='Auth-Type' LIMIT 1", [cust.pppoe_account]);
        if (exR.length > 0) { await pool.execute("UPDATE radcheck SET value='Reject' WHERE username=? AND attribute='Auth-Type'", [cust.pppoe_account]); }
        else { await pool.execute("INSERT INTO radcheck (username,attribute,op,value) VALUES (?,?,?,?)", [cust.pppoe_account, "Auth-Type", ":=", "Reject"]); }
        res.json({ success: true, message: "Account suspended in RADIUS" });
    } catch (err) { console.error("RADIUS suspend error:", err); res.status(500).json({ error: "Failed" }); }
});

app.post("/api/radius/activate", requireAdmin, async (req, res) => {
    const { ftth_id } = req.body;
    if (!ftth_id) return res.status(400).json({ error: "ftth_id required" });
    try {
        const [[cust]] = await pool.execute("SELECT pppoe_account FROM customers WHERE ftth_id=? LIMIT 1", [ftth_id]);
        if (!cust || !cust.pppoe_account) return res.status(404).json({ error: "No PPPoE account" });
        await pool.execute("DELETE FROM radcheck WHERE username=? AND attribute='Auth-Type'", [cust.pppoe_account]);
        res.json({ success: true, message: "RADIUS Auth-Type restriction removed" });
    } catch (err) { console.error("RADIUS activate error:", err); res.status(500).json({ error: "Failed" }); }
});


// RADIUS expiry update relay for FOC bot (SG cannot reach 10.0.10.42 directly)
app.post("/api/radius/set-expiry", async (req, res) => {
    const apiKey = req.headers["x-api-key"];
    if (apiKey !== "TrueNET-Radius-2026") {
        return res.status(403).json({ ok: false, error: "Invalid API key" });
    }
    const { username, expiration } = req.body;
    if (!username || !expiration) {
        return res.status(400).json({ ok: false, error: "Missing username or expiration" });
    }
    try {
        const [result] = await pool.execute("UPDATE truenet_db.rm_users SET expiration = ? WHERE username = ?", [expiration, username]);
        res.json({ ok: true, expiration, affected: result.affectedRows });
    } catch (err) {
        console.error("RADIUS set-expiry error:", err.message);
        res.status(500).json({ ok: false, error: err.message });
    }
});

// ============ INCIDENT ROUTES ============

app.get("/incidents", (req, res) => res.sendFile(path.join(__dirname, "public", "incidents.html")));
app.get("/incident", (req, res) => res.sendFile(path.join(__dirname, "public", "incidents.html")));

app.get("/api/incidents/stats", async (req, res) => {
    try {
        const [bystatus] = await pool.execute("SELECT status, COUNT(*) as cnt FROM incidents GROUP BY status");
        const [bypriority] = await pool.execute("SELECT priority, COUNT(*) as cnt FROM incidents WHERE status IN (1,2,4,5) GROUP BY priority");
        const [[today3]] = await pool.execute("SELECT COUNT(*) as cnt FROM incidents WHERE DATE(created_at)=CURDATE()");
        res.json({ by_status: bystatus, by_priority: bypriority, today_opened: today3.cnt });
    } catch (err) { res.status(500).json({ error: "Failed" }); }
});

app.get("/api/incidents", async (req, res) => {
    try {
        const page = parseInt(req.query.page) || 1;
        const limit = parseInt(req.query.limit) || 50;
        const offset = (page - 1) * limit;
        const search = req.query.search || "";
        const istatus = req.query.status || "";
        const priority = req.query.priority || "";
        const itype = req.query.type || "";
        let where = "WHERE 1=1"; const params = [];
        if (search) { where += " AND (i.code LIKE ? OR c.name LIKE ? OR c.ftth_id LIKE ?)"; params.push("%" + search + "%", "%" + search + "%", "%" + search + "%"); }
        if (istatus) { where += " AND i.status = ?"; params.push(istatus); }
        if (priority) { where += " AND i.priority = ?"; params.push(priority); }
        if (itype) { where += " AND i.type = ?"; params.push(itype); }
        const [rows] = await pool.execute(
            "SELECT i.id, i.code, i.priority, i.status, i.type, i.topic, i.description," +
            " i.date, i.time, i.close_date, i.created_at," +
            " c.id as customer_id, c.name as customer_name, c.ftth_id, c.phone_1," +
            " u.name as incharge_name" +
            " FROM incidents i JOIN customers c ON c.id = i.customer_id LEFT JOIN users u ON u.id = i.incharge_id" +
            " " + where + " ORDER BY i.created_at DESC LIMIT " + limit + " OFFSET " + offset, params);
        const [[{total}]] = await pool.execute(
            "SELECT COUNT(*) as total FROM incidents i JOIN customers c ON c.id=i.customer_id LEFT JOIN users u ON u.id=i.incharge_id " + where, params);
        res.json({ data: rows, total, page, limit });
    } catch (err) { console.error("Incidents error:", err); res.status(500).json({ error: "Failed" }); }
});

app.post("/api/incidents", async (req, res) => {
    const { customer_id, priority, type, topic, description, incharge_id, date, time } = req.body;
    if (!customer_id || !priority || !type || !incharge_id) return res.status(400).json({ error: "customer_id, priority, type, incharge_id required" });
    try {
        const [[last]] = await pool.execute("SELECT MAX(id) as max_id FROM incidents");
        const next_id = (last.max_id || 0) + 1;
        const code = "T-" + next_id;
        const idate = date || new Date().toISOString().slice(0, 10);
        const itime = time || new Date().toISOString().slice(11, 19);
        const [result] = await pool.execute(
            "INSERT INTO incidents (code, customer_id, priority, type, topic, description, incharge_id, status, date, time, created_at, updated_at) VALUES (?,?,?,?,?,?,?,1,?,?,NOW(),NOW())",
            [code, customer_id, priority, type, topic || null, description || null, incharge_id, idate, itime]);
        const actor = req.session.user ? req.session.user.name : "System";
        await pool.execute("INSERT INTO incident_histories (incident_id, action, datetime, actor_id, created_at) VALUES (?,?,NOW(),?,NOW())",
            [result.insertId, "Ticket created by " + actor + ". Priority: " + priority + ", Type: " + type, 1]);
        res.json({ success: true, id: result.insertId, code });
    } catch (err) { console.error("Create incident error:", err); res.status(500).json({ error: "Failed: " + err.message }); }
});

app.get("/api/incidents/:id", async (req, res) => {
    try {
        const [[inc]] = await pool.execute(
            "SELECT i.*, c.name as customer_name, c.ftth_id, c.phone_1, c.address, u.name as incharge_name, cb.name as closed_by_name" +
            " FROM incidents i JOIN customers c ON c.id = i.customer_id LEFT JOIN users u ON u.id = i.incharge_id LEFT JOIN users cb ON cb.id = i.closed_by" +
            " WHERE i.id = ? OR i.code = ?", [req.params.id, req.params.id]);
        if (!inc) return res.status(404).json({ error: "Incident not found" });
        const [history] = await pool.execute(
            "SELECT h.*, u.name as actor_name FROM incident_histories h LEFT JOIN users u ON u.id = h.actor_id WHERE h.incident_id = ? ORDER BY h.datetime ASC", [inc.id]);
        res.json({ ...inc, history });
    } catch (err) { console.error("Incident detail error:", err); res.status(500).json({ error: "Failed" }); }
});

app.put("/api/incidents/:id", async (req, res) => {
    const { status, priority, incharge_id, close_date, close_time, resolved_date, resolved_time, description } = req.body;
    try {
        const [[inc]] = await pool.execute("SELECT id, status, priority FROM incidents WHERE id=? LIMIT 1", [req.params.id]);
        if (!inc) return res.status(404).json({ error: "Not found" });
        const sets = []; const params = [];
        if (status !== undefined) { sets.push("status=?"); params.push(status); }
        if (priority !== undefined) { sets.push("priority=?"); params.push(priority); }
        if (incharge_id !== undefined) { sets.push("incharge_id=?"); params.push(incharge_id); }
        if (close_date !== undefined) { sets.push("close_date=?"); params.push(close_date); }
        if (close_time !== undefined) { sets.push("close_time=?"); params.push(close_time); }
        if (resolved_date !== undefined) { sets.push("resolved_date=?"); params.push(resolved_date); }
        if (resolved_time !== undefined) { sets.push("resolved_time=?"); params.push(resolved_time); }
        if (description !== undefined) { sets.push("description=?"); params.push(description); }
        sets.push("updated_at=NOW()");
        if (sets.length > 1) { params.push(req.params.id); await pool.execute("UPDATE incidents SET " + sets.join(",") + " WHERE id=?", params); }
        const actor = req.session.user ? req.session.user.name : "System";
        const snames = { 1:"Open", 2:"In Progress", 3:"Resolved", 4:"On Hold", 5:"Escalated", 6:"Cancelled" };
        const changes = [];
        if (status !== undefined && status != inc.status) changes.push("Status: " + (snames[status] || status));
        if (priority !== undefined && priority !== inc.priority) changes.push("Priority: " + priority);
        if (changes.length > 0) {
            await pool.execute("INSERT INTO incident_histories (incident_id, action, datetime, actor_id, created_at) VALUES (?,?,NOW(),?,NOW())",
                [inc.id, "Updated by " + actor + ": " + changes.join(", "), 1]);
        }
        res.json({ success: true });
    } catch (err) { console.error("Update incident error:", err); res.status(500).json({ error: "Failed" }); }
});

app.post("/api/incidents/:id/comment", async (req, res) => {
    const { comment } = req.body;
    if (!comment) return res.status(400).json({ error: "comment required" });
    try {
        const actor = req.session.user ? req.session.user.name : "Unknown";
        await pool.execute("INSERT INTO incident_histories (incident_id, action, datetime, actor_id, created_at) VALUES (?,?,NOW(),?,NOW())",
            [req.params.id, "[Comment by " + actor + "] " + comment, 1]);
        res.json({ success: true });
    } catch (err) { console.error("Comment error:", err); res.status(500).json({ error: "Failed" }); }
});

// ============ REPORTS ROUTES ============
app.get("/reports", (req, res) => res.sendFile(path.join(__dirname, "public", "reports.html")));

app.get("/api/reports/revenue", requireFinanceAccess, async (req, res) => {
    try {
        const months = parseInt(req.query.months) || 6;
        const [monthly] = await pool.execute(
            "SELECT DATE_FORMAT(created_at, '%Y-%m') as month, SUM(CAST(collected_amount AS DECIMAL(15,2))) as total, COUNT(*) as count" +
            " FROM receipt_records WHERE created_at >= DATE_SUB(NOW(), INTERVAL ? MONTH)" +
            " GROUP BY DATE_FORMAT(created_at, '%Y-%m') ORDER BY month ASC", [months]);
        const [byChannel] = await pool.execute(
            "SELECT payment_channel, SUM(CAST(collected_amount AS DECIMAL(15,2))) as total, COUNT(*) as count" +
            " FROM receipt_records WHERE created_at >= DATE_SUB(NOW(), INTERVAL ? MONTH)" +
            " GROUP BY payment_channel ORDER BY total DESC LIMIT 10", [months]);
        const [[summary]] = await pool.execute(
            "SELECT SUM(CAST(collected_amount AS DECIMAL(15,2))) as total_collected, COUNT(*) as total_receipts" +
            " FROM receipt_records WHERE created_at >= DATE_SUB(NOW(), INTERVAL ? MONTH)", [months]);
        res.json({ monthly, by_channel: byChannel, summary });
    } catch (err) { console.error("Revenue report error:", err); res.status(500).json({ error: "Failed" }); }
});

app.get("/api/reports/customers", async (req, res) => {
    try {
        const [byStatus] = await pool.execute("SELECT s.name as status, s.color, COUNT(c.id) as count FROM status s LEFT JOIN customers c ON c.status_id=s.id GROUP BY s.id, s.name, s.color ORDER BY count DESC");
        const [byPackage] = await pool.execute("SELECT p.name as package, COUNT(cp.id) as count FROM customer_packages cp JOIN packages p ON p.id=cp.package_id WHERE cp.is_active=1 GROUP BY p.id, p.name ORDER BY count DESC LIMIT 15");
        const [[totals]] = await pool.execute("SELECT COUNT(*) as total, SUM(CASE WHEN status_id=2 THEN 1 ELSE 0 END) as active, SUM(CASE WHEN status_id=3 THEN 1 ELSE 0 END) as suspended, SUM(CASE WHEN status_id=4 THEN 1 ELSE 0 END) as `terminated` FROM customers");
        res.json({ by_status: byStatus, by_package: byPackage, totals });
    } catch (err) { console.error("Customer report error:", err); res.status(500).json({ error: "Failed" }); }
});

app.get("/api/reports/daily", requireFinanceAccess, async (req, res) => {
    try {
        const date = req.query.date || new Date().toISOString().slice(0, 10);
        const [receipts] = await pool.execute(
            "SELECT r.receipt_number, r.collected_amount, r.payment_channel, r.status, r.created_at, c.name as customer_name, c.ftth_id, i.bill_number" +
            " FROM receipt_records r JOIN customers c ON c.id=r.customer_id LEFT JOIN invoices i ON i.id=r.invoice_id WHERE DATE(r.created_at)=? ORDER BY r.created_at DESC", [date]);
        const [[dsummary]] = await pool.execute("SELECT COUNT(*) as count, COALESCE(SUM(CAST(collected_amount AS DECIMAL(15,2))),0) as total FROM receipt_records WHERE DATE(created_at)=?", [date]);
        res.json({ date, receipts, summary: dsummary });
    } catch (err) { console.error("Daily report error:", err); res.status(500).json({ error: "Failed" }); }
});

app.get("/api/reports/export", requireFinanceAccess, async (req, res) => {
    try {
        const ExcelJS = require("exceljs");
        const etype = req.query.type || "receipts";
        const from = req.query.from || new Date(Date.now() - 30 * 86400000).toISOString().slice(0, 10);
        const to = req.query.to || new Date().toISOString().slice(0, 10);
        const wb = new ExcelJS.Workbook();
        wb.creator = cfg.branding.excelCreator;
        if (etype === "receipts") {
            const ws = wb.addWorksheet("Receipts");
            ws.columns = [
                { header:"Receipt No", key:"receipt_number", width:22 },
                { header:"Customer", key:"customer_name", width:25 },
                { header:"FTTH ID", key:"ftth_id", width:14 },
                { header:"Invoice", key:"bill_number", width:18 },
                { header:"Issue Amt", key:"issue_amount", width:14 },
                { header:"Collected", key:"collected_amount", width:14 },
                { header:"Outstanding", key:"outstanding_amount", width:14 },
                { header:"Channel", key:"payment_channel", width:18 },
                { header:"Status", key:"status", width:14 },
                { header:"Date", key:"created_at", width:22 }
            ];
            ws.getRow(1).font = { bold: true };
            const [rows] = await pool.execute(
                "SELECT r.receipt_number, c.name as customer_name, c.ftth_id, i.bill_number, r.issue_amount, r.collected_amount, r.outstanding_amount, r.payment_channel, r.status, r.created_at" +
                " FROM receipt_records r JOIN customers c ON c.id=r.customer_id LEFT JOIN invoices i ON i.id=r.invoice_id WHERE DATE(r.created_at) BETWEEN ? AND ? ORDER BY r.created_at DESC", [from, to]);
            rows.forEach(row => ws.addRow(row));
        } else if (etype === "invoices") {
            const ws = wb.addWorksheet("Invoices");
            ws.columns = [
                { header:"Bill No", key:"bill_number", width:20 },
                { header:"Customer", key:"customer_name", width:25 },
                { header:"FTTH ID", key:"ftth_id", width:14 },
                { header:"Period", key:"period_covered", width:20 },
                { header:"Total", key:"total_payable", width:14 },
                { header:"Status", key:"receipt_status", width:14 },
                { header:"Date Issued", key:"date_issued", width:18 }
            ];
            ws.getRow(1).font = { bold: true };
            const [rows] = await pool.execute(
                "SELECT i.bill_number, c.name as customer_name, c.ftth_id, i.period_covered, i.total_payable, COALESCE(r.status,'unpaid') as receipt_status, i.date_issued" +
                " FROM invoices i JOIN customers c ON c.id=i.customer_id LEFT JOIN receipt_records r ON r.invoice_id=i.id WHERE DATE(i.created_at) BETWEEN ? AND ? ORDER BY i.created_at DESC", [from, to]);
            rows.forEach(row => ws.addRow(row));
        } else if (etype === "customers") {
            const ws = wb.addWorksheet("Customers");
            ws.columns = [
                { header:"FTTH ID", key:"ftth_id", width:14 },
                { header:"Name", key:"name", width:25 },
                { header:"Phone", key:"phone_1", width:16 },
                { header:"Status", key:"status_name", width:16 },
                { header:"Package", key:"package_name", width:20 },
                { header:"Order Date", key:"order_date", width:16 },
                { header:"Install Date", key:"installation_date", width:16 },
                { header:"Address", key:"address", width:40 }
            ];
            ws.getRow(1).font = { bold: true };
            const [rows] = await pool.execute(
                "SELECT c.ftth_id, c.name, c.phone_1, s.name as status_name, p.name as package_name, c.order_date, c.installation_date, c.address" +
                " FROM customers c LEFT JOIN status s ON s.id=c.status_id LEFT JOIN customer_packages cp ON cp.customer_id=c.id AND cp.is_active=1 LEFT JOIN packages p ON p.id=cp.package_id ORDER BY c.id ASC");
            rows.forEach(row => ws.addRow(row));
        }
        res.setHeader("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet");
        res.setHeader("Content-Disposition", "attachment; filename=" + cfg.branding.exportPrefix + "-" + etype + "-" + from + "-to-" + to + ".xlsx");
        await wb.xlsx.write(res);
        res.end();
    } catch (err) { console.error("Export error:", err); res.status(500).json({ error: "Export failed" }); }
});

// ============ START SERVER ============

app.listen(PORT, () => {
    console.log(cfg.isp.name + ' OSSBSS running on port ' + PORT);
});
