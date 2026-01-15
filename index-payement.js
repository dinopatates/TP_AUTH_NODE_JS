import express from "express";
import jwt from "jsonwebtoken";

const app = express();
const HOST = "0.0.0.0";
const PORT = 3001;
const SECRET = "abcdefghij";


function authorize(requiredScopes) {
  return (req, res, next) => {
    const authHeader = req.headers.authorization;

    if (!authHeader) return res.status(401).json({ error: "Token manquant" });

    const parts = authHeader.split(" ");
    if (parts.length !== 2 || parts[0] !== "Bearer")
      return res.status(401).json({ error: "Format Bearer invalide" });

    const token = parts[1];

    try {
      const payload = jwt.verify(token, SECRET);

      // verifier que le scope contient au moins un des droits requis
      const hasScope = requiredScopes.some(scope => payload.scope.includes(scope));
      if (!hasScope) return res.status(403).json({ error: "Droits insuffisants" });

      req.user = payload; // garder les infos du token pour la suite
      next();
    } catch (err) {
      return res.status(401).json({ error: "Token invalide ou expiré" });
    }
  };
}

// Route protég
app.get("/payments", authorize(["payments:r", "payments:rw"]), (req, res) => {
  res.json({
    ok: "Vous avez accès à payments !",
    user: req.user, // infos du token
  });
});

// route protected
app.get("/invoices", authorize(["invoices:r", "invoices:rw"]), (req, res) => {
  res.json({
    ok: "Vous avez accès aux invoices !",
    user: req.user,
  });
});

app.listen(PORT, HOST, () => {
  console.log(`Payments API listening at http://${HOST}:${PORT}`);
});
