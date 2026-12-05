const express = require("express");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const SUPABASE_URL = (process.env.SUPABASE_URL || "").replace(/\/+$/, "");
const SUPABASE_SECRET_KEY = process.env.SUPABASE_SECRET_KEY;
const CRM_OWNER_ID = process.env.CRM_OWNER_ID;

app.use(express.json({
  limit: "1mb",
  verify: (req, _res, buffer) => {
    // Guarda o corpo original para validar a assinatura enviada pela Meta.
    req.rawBody = Buffer.from(buffer);
  }
}));

async function supabaseRequest(table, params = {}, options = {}) {
  if (!SUPABASE_URL || !SUPABASE_SECRET_KEY) {
    throw new Error("A conexão com o Supabase não está configurada.");
  }

  const url = new URL(`${SUPABASE_URL}/rest/v1/${table}`);

  for (const [key, value] of Object.entries(params)) {
    url.searchParams.set(key, value);
  }

  const headers = {
    apikey: SUPABASE_SECRET_KEY,
    Authorization: `Bearer ${SUPABASE_SECRET_KEY}`
  };

  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    headers.Prefer = "return=representation";
  }

  const response = await fetch(url, {
    method: options.method || "GET",
    headers,
    body: options.body === undefined
      ? undefined
      : JSON.stringify(options.body)
  });

  if (!response.ok) {
    const details = await response.text();
    console.error(`Supabase respondeu ${response.status} na tabela ${table}:`, details);
    throw new Error(`Falha ao acessar a tabela ${table} no Supabase.`);
  }

  const text = await response.text();
  return text ? JSON.parse(text) : null;
}

function timingSafeStringEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;

  const left = Buffer.from(a);
  const right = Buffer.from(b);

  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

function normalizeTimestamp(value) {
  if (value === null || value === undefined || value === "") {
    return new Date().toISOString();
  }

  const numericValue = typeof value === "number"
    ? value
    : typeof value === "string" && value.trim() !== ""
      ? Number(value.trim())
      : NaN;

  if (Number.isFinite(numericValue) && numericValue > 0) {
    // Converte segundos Unix para milissegundos; mantém timestamps já em milissegundos.
    const milliseconds = numericValue < 1e12
      ? numericValue * 1000
      : numericValue;
    const date = new Date(milliseconds);

    return Number.isFinite(date.getTime())
      ? date.toISOString()
      : new Date().toISOString();
  }

  if (typeof value === "string") {
    const parsedDate = new Date(value);
    if (Number.isFinite(parsedDate.getTime())) {
      return parsedDate.toISOString();
    }
  }

  return new Date().toISOString();
}

async function findOrCreateContact(senderId) {
  const matches = await supabaseRequest("contacts", {
    select: "id,owner_id",
    instagram_scoped_id: `eq.${senderId}`,
    limit: "1"
  });

  if (matches?.length) return matches[0];

  if (!CRM_OWNER_ID) {
    throw new Error("Configure CRM_OWNER_ID no Render para criar contatos.");
  }

  const created = await supabaseRequest("contacts", {}, {
    method: "POST",
    body: [{
      owner_id: CRM_OWNER_ID,
      name: "Contato Instagram",
      instagram_scoped_id: senderId,
      category: "Comercial",
      stage: "Novo contato"
    }]
  });

  if (!created?.[0]?.id) {
    throw new Error("O Supabase não retornou o contato criado.");
  }

  return created[0];
}

// A Meta chama esta rota para verificar o endereço do webhook.
app.get("/webhook", (req, res) => {
  const mode = req.query["hub.mode"];
  const token = req.query["hub.verify_token"];
  const challenge = req.query["hub.challenge"];
  const expectedToken = process.env.META_VERIFY_TOKEN;

  if (!expectedToken) {
    console.error("META_VERIFY_TOKEN não está configurado.");
    return res.status(503).send("Webhook verification is not configured.");
  }

  if (
    mode === "subscribe" &&
    typeof challenge === "string" &&
    timingSafeStringEqual(token, expectedToken)
  ) {
    console.log("Webhook da Meta verificado.");
    return res.status(200).send(challenge);
  }

  return res.sendStatus(403);
});

// A Meta envia notificações de mensagens para esta rota.
app.post("/webhook", async (req, res) => {
  const appSecret = process.env.META_APP_SECRET;

  if (!appSecret) {
    console.error("META_APP_SECRET não está configurado.");
    return res.status(503).send("Webhook signature verification is not configured.");
  }

  const receivedSignature = req.get("x-hub-signature-256") || "";
  const expectedSignature =
    "sha256=" +
    crypto
      .createHmac("sha256", appSecret)
      .update(req.rawBody || Buffer.alloc(0))
      .digest("hex");

  if (!timingSafeStringEqual(receivedSignature, expectedSignature)) {
    console.warn("Webhook rejeitado: assinatura inválida ou ausente.");
    return res.sendStatus(401);
  }

  if (!req.body || typeof req.body !== "object" || Array.isArray(req.body)) {
    return res.status(400).send("Invalid webhook payload.");
  }

  if (!SUPABASE_URL || !SUPABASE_SECRET_KEY) {
    console.error("As variáveis do Supabase não estão configuradas.");
    return res.status(503).send("Supabase is not configured.");
  }

  try {
    let savedCount = 0;
    const entries = Array.isArray(req.body.entry) ? req.body.entry : [];
    const diagnostics = {
      object: typeof req.body.object === "string" ? req.body.object : "ausente",
      entries: entries.length,
      messagingEvents: 0,
      changeEvents: 0,
      inboundMessageEvents: 0,
      echoes: 0,
      ignoredNonMessageEvents: 0,
      savedMessages: 0,
      changeFields: [],
      changeDetails: []
    };

    for (const entry of entries) {
      const events = Array.isArray(entry?.messaging) ? entry.messaging : [];
      const changes = Array.isArray(entry?.changes) ? entry.changes : [];

      diagnostics.messagingEvents += events.length;
      diagnostics.changeEvents += changes.length;

      for (const change of changes) {
        if (
          typeof change?.field === "string" &&
          !diagnostics.changeFields.includes(change.field)
        ) {
          diagnostics.changeFields.push(change.field);
        }

        const value = change?.value && typeof change.value === "object"
          ? change.value
          : {};
        const message = value.message && typeof value.message === "object"
          ? value.message
          : {};
        const messages = Array.isArray(value.messages)
          ? value.messages
          : [];

        diagnostics.changeDetails.push({
          field: typeof change?.field === "string" ? change.field : "ausente",
          valueKeys: Object.keys(value),
          senderKeys: value.sender && typeof value.sender === "object"
            ? Object.keys(value.sender)
            : [],
          recipientKeys: value.recipient && typeof value.recipient === "object"
            ? Object.keys(value.recipient)
            : [],
          messageKeys: Object.keys(message),
          messagesCount: messages.length,
          firstMessageKeys: messages[0] && typeof messages[0] === "object"
            ? Object.keys(messages[0])
            : [],
          hasTimestamp: value.timestamp !== undefined,
          hasMessageText:
            typeof message.text === "string" ||
            messages.some(item => typeof item?.text === "string")
        });
      }

      for (const event of events) {
        const senderId = event?.sender?.id;
        const message = event?.message;

        if (message?.is_echo) {
          diagnostics.echoes += 1;
          continue;
        }

        if (!senderId || !message) {
          diagnostics.ignoredNonMessageEvents += 1;
          continue;
        }

        diagnostics.inboundMessageEvents += 1;

        const text = typeof message.text === "string"
          ? message.text.trim()
          : "";

        const attachmentTypes = Array.isArray(message.attachments)
          ? message.attachments.map(item => item.type).filter(Boolean)
          : [];

        const body = text || (
          attachmentTypes.length
            ? `[Anexo do Instagram: ${attachmentTypes.join(", ")}]`
            : "[Mensagem do Instagram sem texto]"
        );

        const contact = await findOrCreateContact(String(senderId));

        const createdAt = normalizeTimestamp(event.timestamp);

        await supabaseRequest("messages", {}, {
          method: "POST",
          body: [{
            owner_id: contact.owner_id,
            contact_id: contact.id,
            direction: "inbound",
            status: "received",
            body,
            created_at: createdAt
          }]
        });

        savedCount += 1;
        diagnostics.savedMessages = savedCount;
      }

      // A Meta também pode enviar mensagens no formato entry.changes.
      for (const change of changes) {
        if (change?.field !== "messages") continue;

        const value = change?.value && typeof change.value === "object"
          ? change.value
          : {};
        const changeMessages = Array.isArray(value.messages)
          ? value.messages
          : value.message && typeof value.message === "object"
            ? [value.message]
            : [];

        for (const message of changeMessages) {
          if (message?.is_echo) {
            diagnostics.echoes += 1;
            continue;
          }

          const senderId =
            value.sender?.id ||
            message?.sender?.id ||
            message?.from?.id;

          if (!senderId) {
            diagnostics.ignoredNonMessageEvents += 1;
            continue;
          }

          diagnostics.inboundMessageEvents += 1;

          const text = typeof message.text === "string"
            ? message.text.trim()
            : "";

          const attachmentTypes = Array.isArray(message.attachments)
            ? message.attachments.map(item => item.type).filter(Boolean)
            : [];

          const body = text || (
            attachmentTypes.length
              ? `[Anexo do Instagram: ${attachmentTypes.join(", ")}]`
              : "[Mensagem do Instagram sem texto]"
          );

          const contact = await findOrCreateContact(String(senderId));

          const createdAt = normalizeTimestamp(
            value.timestamp ?? message.timestamp
          );

          await supabaseRequest("messages", {}, {
            method: "POST",
            body: [{
              owner_id: contact.owner_id,
              contact_id: contact.id,
              direction: "inbound",
              status: "received",
              body,
              created_at: createdAt
            }]
          });

          savedCount += 1;
          diagnostics.savedMessages = savedCount;
        }
      }
    }

    console.log(`Webhook processado. Diagnóstico: ${JSON.stringify(diagnostics)}.`);
    return res.sendStatus(200);
  } catch (error) {
    console.error("Falha ao processar webhook:", error.message);
    return res.sendStatus(500);
  }
});

app.get("/", (_req, res) => {
  res.status(200).send("Backend do webhook do Instagram está ativo.");
});

app.get("/health", (_req, res) => {
  res.status(200).json({ status: "ok" });
});

// Respostas controladas para JSON inválido ou payload acima do limite.
app.use((error, _req, res, next) => {
  if (res.headersSent) return next(error);

  const status = Number(error.status) || 500;
  console.error("Falha ao processar requisição:", error.message);

  if (status === 400 || status === 413) {
    return res.status(status).json({
      error: status === 413
        ? "Payload excede o limite permitido."
        : "JSON inválido."
    });
  }

  return res.status(500).json({ error: "Erro interno do servidor." });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Servidor iniciado na porta ${PORT}.`);

  if (!process.env.META_VERIFY_TOKEN) {
    console.warn("Configure META_VERIFY_TOKEN nas variáveis do Render.");
  }
  if (!process.env.META_APP_SECRET) {
    console.warn("Configure META_APP_SECRET no Render antes de receber webhooks.");
  }
  if (!SUPABASE_URL) {
    console.warn("Configure SUPABASE_URL nas variáveis do Render.");
  }
  if (!SUPABASE_SECRET_KEY) {
    console.warn("Configure SUPABASE_SECRET_KEY nas variáveis do Render.");
  }
  if (!CRM_OWNER_ID) {
    console.warn("Configure CRM_OWNER_ID no Render para criar novos contatos.");
  }
});
