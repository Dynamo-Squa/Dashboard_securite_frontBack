const sqlite3 = require('sqlite3').verbose(); 
const bcrypt = require("bcrypt");
const db = new sqlite3.Database('./securenotes.db'); 

db.serialize(async () => { 
  db.run(`CREATE TABLE IF NOT EXISTS users ( 
    id INTEGER PRIMARY KEY AUTOINCREMENT,  
    email TEXT,  
    password TEXT,  
    role TEXT,
    loginAttempts INTEGER DEFAULT 0,
    isLocked INTEGER DEFAULT 0
  )`); 

  db.run(`CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    content TEXT NOT NULL,
    user_id INTEGER,
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);

  db.run("DELETE FROM users"); 

  const adminPass = await bcrypt.hash("Azerty0000!", 10);
  const superAdminPass = await bcrypt.hash("Admin1234!", 10);
  const userPass = await bcrypt.hash("User1234!", 10);

  db.run("INSERT INTO users (email, password, role) VALUES (?, ?, ?)",
    ['admin@test.com', adminPass, 'admin']
  );

  db.run("INSERT INTO users (email, password, role) VALUES (?, ?, ?)",
    ['superadmin@test.com', superAdminPass, 'admin']
  );

  db.run("INSERT INTO users (email, password, role) VALUES (?, ?, ?)",
    ['user1@test.com', userPass, 'user']
  );
  db.run("INSERT INTO users (email, password, role) VALUES (?, ?, ?)",
    ['user2@test.com', userPass, 'user']
  );
  db.run("INSERT INTO users (email, password, role) VALUES (?, ?, ?)",
    ['user3@test.com', userPass, 'user']
  );

  console.log("Base de données SQLite initialisée avec succès."); 
}); 

module.exports = db;
