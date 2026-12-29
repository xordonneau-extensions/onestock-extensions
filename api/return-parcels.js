// Backend de l'extension : vérifie la signature OneStock, puis lit les retours d'une commande.
// Les identifiants viennent uniquement des variables d'environnement.
const crypto = require("node:crypto");
const http = require("node:http");
const https = require("node:https");

const MAX_AGE_SECONDS = 6 * 60 * 60;

function env(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Variable d'environnement manquante : ${name}`);
  return value;
}

function isSignatureValid(signature, extensionId, userId, secret) {
  const [first, ...hashes] = signature.split(",").map((part) => part.trim());
  const timestamp = first.replace(/^t=/, "");
  const age = Math.floor(Date.now() / 1000) - Number(timestamp);
  if (!/^\d+$/.test(timestamp) || age > MAX_AGE_SECONDS || age < -300) return false;

  const expected = crypto
    .createHmac("sha256", secret)
    .update(`${timestamp}.${extensionId}##${userId}`)
    .digest();
  return hashes.some((part) => {
    const received = Buffer.from(part.replace(/^h\d+=/, ""), "hex");
    return received.length === expected.length && crypto.timingSafeEqual(received, expected);
  });
}

// Copie du body pour les logs, sans le mot de passe ni le token.
function maskSecrets(body) {
  return JSON.stringify(body, (key, value) => (key === "password" || key === "token" ? "***" : value));
}

// fetch() interdit un body sur un GET, or OneStock en attend un : on passe par http(s).request.
function callOneStock(method, path, body) {
  const url = new URL(env("ONESTOCK_API_URL").replace(/\/+$/, "") + path);
  const payload = JSON.stringify(body);
  console.log(`→ ${method} ${url.href} body=${maskSecrets(body)}`);
  const client = url.protocol === "http:" ? http : https;

  return new Promise((resolve, reject) => {
    const request = client.request(
      url,
      {
        method,
        timeout: 8000,
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(payload),
          "User-Agent": "onestock-extension-returns/1.0",
        },
      },
      (response) => {
        let text = "";
        response.setEncoding("utf8");
        response.on("data", (chunk) => (text += chunk));
        response.on("error", reject);
        response.on("end", () => {
          // Le contenu des réponses réussies n'est pas journalisé : token et données client.
          const { server, via, "content-type": type } = response.headers;
          console.log(`← ${method} ${path} HTTP ${response.statusCode} ${JSON.stringify({ server, via, type })}`);
          if (response.statusCode < 200 || response.statusCode >= 300) {
            return reject(new Error(`${method} ${path} : HTTP ${response.statusCode} ${text.slice(0, 300)}`));
          }
          try {
            resolve(JSON.parse(text));
          } catch {
            reject(new Error(`${method} ${path} : réponse non JSON`));
          }
        });
      }
    );
    request.on("timeout", () => request.destroy(new Error(`${method} ${path} : délai dépassé`)));
    request.on("error", reject);
    request.end(payload);
  });
}

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "POST") return res.status(405).json({ error: "Méthode non autorisée" });

  const { signature, extension_id, user_id, order_id } = req.body || {};
  if (![signature, extension_id, user_id, order_id].every((v) => typeof v === "string" && v)) {
    return res.status(400).json({ error: "Paramètres manquants" });
  }

  try {
    if (!isSignatureValid(signature, extension_id, user_id, env("SIGNATURE_SECRET_KEY"))) {
      return res.status(403).json({ error: "Signature invalide ou expirée" });
    }

    const site_id = env("ONESTOCK_SITE_ID");
    const { token } = await callOneStock("POST", "/login", {
      user_id: env("ONESTOCK_API_USER"),
      password: env("ONESTOCK_API_PWD"),
      site_id,
    });
    const data = await callOneStock("GET", "/return_parcels", {
      token,
      site_id,
      filter: { order_ids: [order_id] },
      pagination: { limit: 20 },
    });

    const parcels = Array.isArray(data) ? data : data && data.return_parcels;
    if (!Array.isArray(parcels)) {
      throw new Error(`Format inattendu, clés reçues : ${Object.keys(data || {}).join(", ")}`);
    }
    // On ne renvoie au navigateur que le nécessaire, sans données client.
    return res.status(200).json({ return_parcels: parcels.map(({ id, state }) => ({ id, state })) });
  } catch (error) {
    console.error(error.message); // visible dans les logs Vercel
    return res.status(502).json({ error: "Impossible de lire les retours. Consultez les logs du serveur." });
  }
};
