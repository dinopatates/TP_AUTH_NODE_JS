import express from "express";
import jwt from "jsonwebtoken";

const app = express();
app.use(express.json());

const HOST = "0.0.0.0";
const PORT = 3001;
const SECRET = "abcdefghij";

const payments = [];
let paymentId = 1;

/* middleware */
function authorize(requiredScopes) {
  return (req, res, next) => {
    const authHeader = req.headers.authorization;
    if (!authHeader) return res.status(401).json({ error: "Token manquant" });

    const [type, token] = authHeader.split(" ");
    if (type !== "Bearer")
      return res.status(401).json({ error: "Format Bearer invalide" });

    try {
      const payload = jwt.verify(token, SECRET);

      const hasScope = requiredScopes.some(scope =>
        payload.scope.includes(scope)
      );

      if (!hasScope)
        return res.status(403).json({ error: "Droits insuffisants" });

      req.user = payload;
      next();
    } catch {
      return res.status(401).json({ error: "Token invalide" });
    }
  };
}

/*rotues de payments*/

/**
 * CREATE PAYMENT
 * POST /payments
 * Scope qu'il faut : payments:rw
 */
app.post("/payments", authorize(["payments:rw"]), (req, res) => {
  const { amount, description } = req.body || {};

  if (!amount || !description) {
    return res.status(400).json({ error: "amount et description requis" });
  }

  const payment = {
    id: paymentId++,
    amount,
    description,
  };

  payments.push(payment);
  res.status(201).json(payment);
});

/**
 * read avec id
 * GET /payments/:paymentid
 * Scope qu'il faut : payments:r/payments:rw
 */
app.get(
  "/payments/:paymentid",
  authorize(["payments:r", "payments:rw"]),
  (req, res) => {
    const id = parseInt(req.params.paymentid);
    const payment = payments.find(p => p.id === id);

    if (!payment) {
      return res.status(404).json({ error: "Payment introuvable" });
    }

    res.json(payment);
  }
);

/**
 * DELETE PAYMENT
 * DELETE /payments/:paymentid
 * Scope requis : payments:rw
 */
app.delete(
  "/payments/:paymentid",
  authorize(["payments:rw"]),
  (req, res) => {
    const id = parseInt(req.params.paymentid);
    const index = payments.findIndex(p => p.id === id);

    if (index === -1) {
      return res.status(404).json({ error: "Payment introuvable" });
    }

    payments.splice(index, 1);
    res.json({ message: "Payment supprimé" });
  }
);

app.listen(PORT, HOST, () => {
  console.log(`Payments API listening at http://${HOST}:${PORT}`);
});
