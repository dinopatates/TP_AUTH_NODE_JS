import express from "express";
import jwt from "jsonwebtoken";

const app = express();

//parser le Jon automatiquement
app.use(express.json());

const HOST = "0.0.0.0";
const PORT = 3000;
const SECRET = "abcdefghij";

const users = [
  { id: 1, username: "lloyet", password: "toto", scope: ["payments:rw"] },
  { id: 2, username: "toto", password: "tutu", scope: ["invoices:r"] },
];

app.post("/v2/login", (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: "username et password obligatoires" });
  }

  const user = users.find(u => u.username === username && u.password === password);
  if (!user) return res.status(401).json({ error: "Identifiants invalides" });

  const token = jwt.sign(
    {
      userid: user.id,
      username: user.username,
      scope: user.scope,
    },
    SECRET,
    { algorithm: "HS256", expiresIn: "1d" }
  );

  res.status(200).json({ token });
});

app.listen(PORT, HOST, () => {
  console.log(`Auth API listening at http://${HOST}:${PORT}`);
});
