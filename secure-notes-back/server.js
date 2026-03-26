require('dotenv').config();

const sanitizeHtml = require("sanitize-html");

const { body, validationResult } = require('express-validator');
const fs = require('fs');
const jwt = require('jsonwebtoken');
const authMiddleware = require('./middleware/auth');

const bcrypt = require('bcrypt');
const db = require('./database');

const express = require('express'); 
const cors = require('cors'); 
const isAdmin = require('./middleware/isAdmin');
const app = express(); 
app.use(cors()); 
app.use(express.json());

const rateLimit = require("express-rate-limit");

const adminDeleteLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 3,
  message: { error: "Trop de suppressions. Réessayez plus tard." }
});


function logSecurityEvent(message) {
  const timestamp = new Date().toISOString();

  const logLine = `[${timestamp}] - ${message}\n`;

  fs.appendFile('security.log', logLine, (err) => {
    if (err) {
      console.error("Erreur lors de l'écriture du log de sécurité :", err);
    }
  });
}

function logAdminAction(message) {
  const timestamp = new Date().toISOString();
  const line = `[${timestamp}] - ${message}\n`;

  fs.appendFile("admin_actions.log", line, (err) => {
    if (err) console.error("Erreur log admin :", err.message);
  });
}

 
app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;

  const query = `SELECT * FROM users WHERE email = ?`;

  db.get(query, [email], async (err, user) => {
    if (err) {
      console.error(err.message);
      return res.status(500).json({ error: "Une erreur interne du serveur est survenue." });
    }

    if (!user) {
      return res.status(401).json({ error: "Identifiants incorrects" });
    }

    if (user.isLocked === 1) {
      return res.status(403).json({ error: "Compte verrouillé" });
    }

    const isValid = await bcrypt.compare(password, user.password);

    if (!isValid) {
      const newAttempts = user.loginAttempts + 1;

      if (newAttempts >= 5) {
        const lockQuery = `UPDATE users SET isLocked = 1, loginAttempts = ? WHERE id = ?`;
        db.run(lockQuery, [newAttempts, user.id]);

        logSecurityEvent(`Compte verrouillé : ${user.email}`);

        return res.status(403).json({ error: "Compte verrouillé après trop de tentatives" });
      }

      const updateAttempts = `UPDATE users SET loginAttempts = ? WHERE id = ?`;
      db.run(updateAttempts, [newAttempts, user.id]);

      return res.status(401).json({ error: "Identifiants incorrects" });
    }

    const resetQuery = `UPDATE users SET loginAttempts = 0 WHERE id = ?`;
    db.run(resetQuery, [user.id]);

    logSecurityEvent(`Connexion réussie pour l'utilisateur ${user.email}`);

    // Payload avec le rôle
    const payload = {
      id: user.id,
      email: user.email,
      role: user.role
    };

    const token = jwt.sign(payload, process.env.JWT_SECRET, {
      expiresIn: "24h"
    });

    delete user.password;

    res.json({
      message: "Connexion réussie",
      user,
      token
    });
  });
});



app.post('/api/auth/register',
  [
    body('email')
      .isEmail()
      .withMessage("Format d'email invalide"),

    body('password')
      .isLength({ min: 8 })
      .withMessage("Le mot de passe doit faire au moins 8 caractères")
  ],
  async (req, res) => {

    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const { email, password } = req.body;

    if (!email || !password) {
      console.error(err.message);
      return res.status(500).json({ error: "Une erreur interne du serveur est survenue." });

    }

    const checkQuery = `SELECT * FROM users WHERE email = ?`;

    db.get(checkQuery, [email], async (err, existingUser) => {
      if (err) {
        console.error(err.message);
        return res.status(500).json({ error: "Une erreur interne du serveur est survenue." });
      }

      if (existingUser) {
        return res.status(409).json({ error: "Cet email est déjà utilisé" });
      }

      // Hash du mot de passe
      const hashedPassword = await bcrypt.hash(password, 10);

      const insertQuery = `INSERT INTO users (email, password) VALUES (?, ?)`;

      db.run(insertQuery, [email, hashedPassword], function (err) {
        if (err) {
          console.error(err.message);
          return res.status(500).json({ error: "Une erreur interne du serveur est survenue." });

        }

        res.status(201).json({
          message: "Inscription réussie",
          user: { id: this.lastID, email },
          token: "super-faux-token"
        });
      });
    });
  }
);


app.delete("/api/notes/:id", authMiddleware, (req, res) => {
  const { id } = req.params;
  const userId = req.user.id;

  const deleteQuery = "DELETE FROM notes WHERE id = ? AND user_id = ?";

  db.run(deleteQuery, [id, userId], function (err) {
    if (err) {
      console.error(err);
      console.error(err.message);
      return res.status(500).json({ error: "Une erreur interne du serveur est survenue." });
    }

    // this.changes === nombre de lignes supprimées
    if (this.changes === 0) {
      return res.status(403).json({ error: "Note introuvable ou non autorisée" });
    }

    return res.status(200).json({ message: "Note supprimée avec succès" });
  });
});

app.delete("/api/users/me", authMiddleware, (req, res) => {
  const userId = req.user.id;

  const deleteNotesQuery = "DELETE FROM notes WHERE user_id = ?";

  db.run(deleteNotesQuery, [userId], function (err) {
    if (err) {
      console.error(err.message);
      return res.status(500).json({ error: "Une erreur interne du serveur est survenue." });
    }

    const deleteUserQuery = "DELETE FROM users WHERE id = ?";

    db.run(deleteUserQuery, [userId], function (err) {
      if (err) {
        console.error(err.message);
        return res.status(500).json({ error: "Une erreur interne du serveur est survenue." });
      }

      
      return res.json({ message: "Compte supprimé avec succès." });
    });
  });
});


app.post("/api/notes", authMiddleware, (req, res) => {
  const { content } = req.body;
  const userId = req.user.id;

  if (!content) {
    return res.status(400).json({ error: "Le contenu de la note est obligatoire" });
  }
  const query = "INSERT INTO notes (content, user_id) VALUES (?, ?)";

  db.run(query, [content, userId], function (err) {
    if (err) {
  console.error(err.message);
  return res.status(500).json({ error: "Une erreur interne du serveur est survenue." });
}

    res.status(201).json({
      message: "Note ajoutée avec succès",
      note: {
        id: this.lastID,
        content: content,
        user_id: userId
      }
    });
  });
});


app.get('/api/users', authMiddleware, isAdmin, (req, res) => {
  const query = "SELECT id, email, role FROM users";

  db.all(query, [], (err, users) => {
    if (err) {
  console.error(err.message);
  return res.status(500).json({ error: "Une erreur interne du serveur est survenue." });
}


    res.json({
      message: "Liste des utilisateurs",
      users
    });
  });
});

app.get("/api/notes", authMiddleware, (req, res) => {
  const query = "SELECT * FROM notes";

  db.all(query, [], (err, notes) => {
    if (err) {
  console.error(err.message);
  return res.status(500).json({ error: "Une erreur interne du serveur est survenue." });
}


    res.json(notes);
  });
});

// Mission 1 : L'Édition de Profil
app.put("/api/users/:id",
  authMiddleware,
  [
    body("email")
      .optional()
      .isEmail()
      .withMessage("Format d'email invalide"),

    body("bio")
      .optional()
      .isString()
      .withMessage("La bio doit être du texte")
  ],
  (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const userIdFromToken = req.user.id;
    const userIdFromParams = parseInt(req.params.id, 10);

    if (userIdFromToken !== userIdFromParams) {
      return res.status(403).json({
        error: "Vous n'êtes pas autorisé à modifier ce profil."
      });
    }

    const { email, bio } = req.body;

    const cleanBio = sanitizeHtml(bio || "");

    const updateQuery = `
      UPDATE users
      SET email = ?, bio = ?
      WHERE id = ?
    `;

    db.run(updateQuery, [email, cleanBio, userIdFromParams], function (err) {
      if (err) {
        console.error(err.message);
        return res.status(500).json({
          error: "Une erreur interne du serveur est survenue."
        });
      }

      return res.json({
        message: "Profil mis à jour avec succès",
        user: {
          id: userIdFromParams,
          email,
          bio: cleanBio
        }
      });
    });
  }
);

// Mission 2 : Le Verrouillage du Back-Office
app.get("/api/admin/users", authMiddleware, isAdmin, (req, res) => {
  const query = "SELECT id, email, role, bio FROM users";

  db.all(query, [], (err, users) => {
    if (err) {
      console.error(err.message); 
      return res.status(500).json({
        error: "Une erreur interne du serveur est survenue."
      });
    }

    return res.json({
      message: "Liste des utilisateurs",
      users
    });
  });
});

// Mission 3 : La Modération Extrême
app.delete("/api/admin/users/:id",
  authMiddleware,
  isAdmin,
  adminDeleteLimiter,
  (req, res) => {
    const adminId = req.user.id; 
    const userId = parseInt(req.params.id, 10);

    if (adminId === userId) {
      return res.status(400).json({
        error: "Un administrateur ne peut pas supprimer son propre compte."
      });
    }

    const deleteNotesQuery = "DELETE FROM notes WHERE user_id = ?";

    db.run(deleteNotesQuery, [userId], function (err) {
      if (err) {
        console.error(err.message);
        return res.status(500).json({
          error: "Une erreur interne du serveur est survenue."
        });
      }

      const deleteUserQuery = "DELETE FROM users WHERE id = ?";

      db.run(deleteUserQuery, [userId], function (err) {
        if (err) {
          console.error(err.message);
          return res.status(500).json({
            error: "Une erreur interne du serveur est survenue."
          });
        }

        if (this.changes === 0) {
          return res.status(404).json({
            error: "Utilisateur introuvable."
          });
        }

        logAdminAction(`L'admin ${adminId} a supprimé l'utilisateur ${userId}`);

        return res.json({
          message: "Utilisateur supprimé avec succès."
        });
      });
    });
  }
);

// Mission 5 : L'Audit en temps réel 
app.get("/api/admin/logs", authMiddleware, isAdmin, (req, res) => {
  const logFile = "admin_actions.log";

  fs.readFile(logFile, "utf8", (err, data) => {
    if (err) {
      
      if (err.code === "ENOENT") {
        return res.json({ logs: [] });
      }

      console.error(err.message);
      return res.status(500).json({
        error: "Une erreur interne du serveur est survenue."
      });
    }

    const lines = data.split("\n").filter((line) => line.trim() !== "");

    return res.json({ logs: lines });
  });
});




 
 
const PORT = 3000; 
app.listen(PORT, () => { 
  console.log(`
🚀
 Serveur Back-end démarré sur http://localhost:${PORT}`); 
}); 