const express = require("express");

const app = express();
app.use(express.json());

const PORT = process.env.PORT || 3000;

// A Meta usa esta rota para verificar o endereço do webhook.
app.get("/webhook", (req, res) => {
  const mode = req.query["hub.mode"];
  const token = req.query["hub.verify_token"];
  const challenge = req.query["hub.challenge"];
  const expectedToken = process.env.META_VERIFY_TOKEN;

  if (mode === "subscribe" && expectedToken && token === expectedToken) {
    console.log("Webhook da Meta verificado.");
    return res.status(200).send(challenge);
  }

  return res.sendStatus(403);
});

// A Meta enviará notificações de webhook para esta rota.
app.post("/webhook", (req, res) => {
  // Confirma o recebimento sem registrar o conteúdo das mensagens.
  console.log("Evento de webhook do Instagram recebido.");
  return res.sendStatus(200);
});

app.get("/", (_req, res) => {
  res.status(200).send("Backend do webhook do Instagram está ativo.");
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Servidor iniciado na porta ${PORT}.`);
});
