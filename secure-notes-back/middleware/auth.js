const jwt = require('jsonwebtoken');

const verifyToken = (req, res, next) => {
  // 1. Récupérer le header Authorization
  const authHeader = req.headers['authorization'];

  // 2. Vérifier qu'il existe
  if (!authHeader) {
    return res.status(401).json({ error: "Accès refusé : aucun token fourni" });
  }

  // 3. Extraire le token (format : "Bearer eyJhbGciOi...")
  const token = authHeader.split(' ')[1];

  // 4. Vérifier la présence du token
  if (!token) {
    return res.status(401).json({ error: "Token manquant ou invalide" });
  }

  // 5. Vérifier la validité du token
  jwt.verify(token, process.env.JWT_SECRET, (err, decodedUser) => {
    // Si erreur → token expiré ou signature incorrecte
    if (err) {
      return res.status(403).json({ error: "Token invalide ou expiré" });
    }

    // Si OK → on attache l'utilisateur décodé à la requête
    req.user = decodedUser;

    // On laisse passer la requête
    next();
  });
};

module.exports = verifyToken;