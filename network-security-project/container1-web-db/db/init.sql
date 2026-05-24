-- ============================================================
--  Database Initialization for Network Security Lab
-- ============================================================

CREATE TABLE IF NOT EXISTS users (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    username    VARCHAR(50)  NOT NULL UNIQUE,
    password    VARCHAR(255) NOT NULL,
    email       VARCHAR(100) NOT NULL,
    role        ENUM('admin','user') DEFAULT 'user',
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login  TIMESTAMP NULL,
    is_active   TINYINT(1) DEFAULT 1
);

CREATE TABLE IF NOT EXISTS products (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    name        VARCHAR(100) NOT NULL,
    description TEXT,
    price       DECIMAL(10,2) NOT NULL,
    stock       INT DEFAULT 0,
    category    VARCHAR(50),
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS orders (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    user_id     INT NOT NULL,
    product_id  INT NOT NULL,
    quantity    INT NOT NULL DEFAULT 1,
    total       DECIMAL(10,2) NOT NULL,
    status      ENUM('pending','processing','shipped','delivered') DEFAULT 'pending',
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id)    REFERENCES users(id),
    FOREIGN KEY (product_id) REFERENCES products(id)
);

CREATE TABLE IF NOT EXISTS security_logs (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    event_type  VARCHAR(50),
    source_ip   VARCHAR(45),
    description TEXT,
    severity    ENUM('low','medium','high','critical') DEFAULT 'low',
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ── Sample Data ────────────────────────────────────────────────
INSERT IGNORE INTO users (username, password, email, role) VALUES
('admin', SHA2('Admin@2024!', 256), 'admin@lab.local', 'admin'),
('alice', SHA2('Alice@123',   256), 'alice@lab.local', 'user'),
('bob',   SHA2('Bob@123',     256), 'bob@lab.local',   'user');

INSERT IGNORE INTO products (name, description, price, stock, category) VALUES
('Laptop Pro X',      'High-performance laptop',          12999999.00, 10, 'Electronics'),
('Wireless Mouse',    'Ergonomic wireless mouse',           299999.00, 50, 'Accessories'),
('Mechanical Keyboard','RGB mechanical keyboard',           799999.00, 30, 'Accessories'),
('USB-C Hub',         '7-in-1 USB-C Hub',                  499999.00, 25, 'Accessories'),
('Monitor 27"',       '4K IPS display',                   4999999.00, 15, 'Electronics');

-- ── Initial security log ───────────────────────────────────────
INSERT INTO security_logs (event_type, source_ip, description, severity) VALUES
('SYSTEM_START', '127.0.0.1', 'Web application initialized', 'low');
