const fs = require("fs");

// Fonction de log directement dans ce fichier
function logSecurityEvent(message) {
  const timestamp = new Date().toISOString();
  const logLine = `[${timestamp}] - ${message}\n`;

  fs.appendFile("security.log", logLine, (err) => {
    if (err) {
      console.error("Erreur lors de l'écriture du log de sécurité :", err);
    }
  });
}

const isAdmin = (req, res, next) => {
  if (!req.user) {
    logSecurityEvent("Tentative d'accès admin par un utilisateur non authentifié");
    return res.status(401).json({ error: "Non authentifié" });
  }

  if (req.user.role === "admin") {
    return next();
  }

  logSecurityEvent(
    `Tentative d'intrusion : utilisateur ${req.user.email} a tenté d'accéder à une route admin`
  );

  return res.status(403).json({ error: "Accès réservé aux administrateurs" });
};

module.exports = isAdmin;
