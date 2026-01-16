import express from "express";
import jwt from "jsonwebtoken";
import Database from "better-sqlite3";

const HOST = "0.0.0.0";
const PORT = 3000;
const SECRET = "abcdefghij";

const app = express();
app.use(express.json());

const database = new Database("db.sqlite", { fileMustExist: true });

function authorize(requiredScopes) {
  return (req, res, next) => {
    const authHeader = req.headers.authorization;
    if (!authHeader) return res.status(401).json({ error: "Token manquant" });

    const [type, token] = authHeader.split(" ");
    if (type !== "Bearer") return res.status(401).json({ error: "Format Bearer invalide" });

    try {
      const payload = jwt.verify(token, SECRET);
      const hasScope = requiredScopes.some(scope => payload.scope.includes(scope));
      if (!hasScope) return res.status(403).json({ error: "Droits insuffisants" });

      req.user = payload;
      next();
    } catch {
      return res.status(401).json({ error: "Token invalide ou expiré" });
    }
  };
}

function getUserByEmail(email) {
  const sql = `
    SELECT 
      u.id AS user_id,
      u.email AS user_email,
      u.password AS user_password,
      r.name AS role_name
    FROM user u
    INNER JOIN role r ON u.role_id = r.id
    WHERE u.email = @email
  `;
  return database.prepare(sql).get({ email }) || null;
}

function createUser(id, email, password, role_id) {
  database.prepare(`
    INSERT INTO user (id, email, password, role_id, created_at)
    VALUES (@id, @email, @password, @role_id, datetime('now'))
  `).run({ id, email, password, role_id });
}

function deleteUser(id) {
  database.prepare("DELETE FROM user WHERE id=@id").run({ id });
}

/* creation */
app.post("/users", authorize(["users:rw"]), (req, res) => {
  const { id, email, password, role_id } = req.body;
  if (!id || !email || !password || !role_id)
    return res.status(400).json({ error: "Champs manquants" });

  if (getUserByEmail(email)) return res.status(409).json({ error: "Utilisateur déjà existant" });

  createUser(id, email, password, role_id);
  res.status(201).json({ message: "Utilisateur créé", id, email, role_id });
});

/* supprimer user */
app.delete("/users/:id", authorize(["users:rw"]), (req, res) => {
  const id = req.params.id;
  const user = database.prepare("SELECT id FROM user WHERE id=@id").get({ id });
  if (!user) return res.status(404).json({ error: "Utilisateur introuvable" });

  deleteUser(id);
  res.json({ message: "Utilisateur supprimé", id });
});

/* creation role */
app.post("/roles", (req, res) => {
  const { id, name } = req.body;
  if (!id || !name) return res.status(400).json({ error: "id et name requis" });

  const exists = database.prepare("SELECT * FROM role WHERE id=@id").get({ id });
  if (exists) return res.status(409).json({ error: "Rôle déjà existant" });

  database.prepare(`
    INSERT INTO role (id, name, created_at)
    VALUES (@id, @name, datetime('now'))
  `).run({ id, name });

  res.status(201).json({ message: `Rôle '${id}' créé` });
});

/* login v2 */
app.post("/v2/login", (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.sendStatus(400);

  const user = getUserByEmail(email);
  if (!user || user.user_password !== password) return res.sendStatus(401);

  const scope = user.role_name === "admin"
    ? ["users:rw", "payments:rw"]
    : ["users:r", "payments:r"];

  const token = jwt.sign({
    userid: user.user_id,
    email: user.user_email,
    scope
  }, SECRET, { expiresIn: "1d" });

  res.json({ token });
});

app.listen(PORT, HOST, () => {
  console.log(`Auth API listening at http://${HOST}:${PORT}`);
});

/**
 * PUT /users/:id
 * tjr le rw requis
 */
app.put("/users/:id", authorize(["users:rw"]), (req, res) => {
  const id = req.params.id;
  const { email, password, role_id } = req.body;

  // existe ou pas
  const user = database.prepare("SELECT * FROM user WHERE id=@id").get({ id });
  if (!user) return res.status(404).json({ error: "Utilisateur introuvable" });

  if (!email || !password || !role_id) {
    return res.status(400).json({ error: "Champs manquants : email, password, role_id" });
  }

  // update le user
  database.prepare(`
    UPDATE user
    SET email=@email, password=@password, role_id=@role_id
    WHERE id=@id
  `).run({ id, email, password, role_id });

  res.json({ message: "Utilisateur modifié", id, email, role_id });
});
