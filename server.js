import express from "express";
import jwt from "jsonwebtoken";
import usuarios from "./usuarios.js";
import "dotenv/config";

const app = express();
const PORT = process.env.PORT || 3000;
const SECRET_KEY = process.env.SECRET_KEY;

if (!SECRET_KEY) {
  throw new Error("SECRET_KEY não definida no .env");
}

app.use(express.json());

// Login: recebe email e senha, devolve um token JWT válido por 1 hora
app.post("/login", (req, res) => {
  const { email, senha } = req.body;

  const usuario = usuarios.find(
    (user) =>
      user.email.trim().toLowerCase() === email?.trim().toLowerCase() &&
      user.senha === senha,
  );

  if (!usuario) {
    return res.status(401).json({ message: "Email ou senha inválidos" });
  }

  const token = jwt.sign(
    { id: usuario.id, username: usuario.username.trim(), role: usuario.role },
    SECRET_KEY,
    { expiresIn: "1h" },
  );

  res.status(200).json({ token });
});

// Middleware: tem acesso a req, res e next (a próxima função do ciclo
// requisição-resposta). Espera o header "Authorization: Bearer <token>"
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];

  if (!token) {
    return res.status(401).json({ message: "Token não fornecido" });
  }

  jwt.verify(token, SECRET_KEY, { algorithms: ["HS256"] }, (err, user) => {
    if (err) return res.status(403).json({ message: "Token inválido" });

    req.user = user;
    next();
  });
};

// Middleware: libera a rota só para os perfis informados
const authorizeRoles =
  (...roles) =>
  (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ message: "Acesso negado" });
    }
    next();
  };

// Qualquer usuário autenticado
app.get("/protected", authenticateToken, (req, res) => {
  res.status(200).json({ message: "Acesso concedido a rota protegida" });
});

// Somente admin
app.get("/admin", authenticateToken, authorizeRoles("admin"), (req, res) => {
  res.status(200).json({ message: "Área do administrador" });
});

// Admin e psicólogas (o valor "psicolaga" segue o que está no usuarios.js)
app.get(
  "/psicologas",
  authenticateToken,
  authorizeRoles("admin", "psicolaga"),
  (req, res) => {
    res.status(200).json({ message: "Área das psicólogas" });
  },
);

// Somente pacientes
app.get(
  "/paciente",
  authenticateToken,
  authorizeRoles("paciente"),
  (req, res) => {
    res.status(200).json({ message: "Área do paciente" });
  },
);

app.listen(PORT, () => {
  console.log(`Servidor rodando na porta ${PORT}`);
});
