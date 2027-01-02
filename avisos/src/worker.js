// Envía al móvil los avisos de averías críticas de Mixpak System.
// La app llama aquí con la sesión de la persona; este programa comprueba quién
// es, lee la orden y manda el aviso. La clave de Firebase va en el secreto
// FIREBASE_KEY de Cloudflare: nunca en este archivo.
const PROJECT = "mixpak-system";
const DB = `projects/${PROJECT}/databases/(default)/documents`;
const FIRESTORE = "https://firestore.googleapis.com/v1/";
const RECEIVERS = ["mecanico", "supervisor", "admin"];
const MAX_PHONES = 35; // Cloudflare gratis admite 50 llamadas por petición
const ID = /^[A-Za-z0-9_-]{1,128}$/;

const CORS = { "access-control-allow-origin": "*", "access-control-allow-methods": "POST, GET, OPTIONS", "access-control-allow-headers": "authorization, content-type" };
const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: { ...CORS, "content-type": "application/json; charset=utf-8" } });

class Fail extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
  }
}

/* ---------- Claves ---------- */

const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromB64 = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const text = (s) => new TextEncoder().encode(s);

function readKey(env) {
  let key;
  try {
    key = JSON.parse(env.FIREBASE_KEY);
  } catch {
    throw new Fail(500, "clave-mal-copiada");
  }
  if (!key?.private_key || !key.client_email) throw new Fail(500, "clave-mal-copiada");
  if (key.project_id !== PROJECT) throw new Fail(500, "clave-de-otro-proyecto");
  return key;
}

let cached = null;
async function accessToken(env) {
  const now = Math.floor(Date.now() / 1000);
  if (cached && cached.until > now + 60) return cached.token;
  const key = readKey(env);
  const head = b64(text(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const claims = b64(text(JSON.stringify({
    iss: key.client_email, aud: "https://oauth2.googleapis.com/token", iat: now, exp: now + 3600,
    scope: "https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/firebase.messaging",
  })));
  let signature;
  try {
    const pem = key.private_key.replace(/-----[^-]+-----/g, "").replace(/\s/g, "");
    const rsa = await crypto.subtle.importKey("pkcs8", fromB64(pem), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
    signature = b64(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", rsa, text(`${head}.${claims}`)));
  } catch {
    throw new Fail(500, "clave-mal-copiada");
  }
  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: `${head}.${claims}.${signature}` }),
  });
  if (!res.ok) throw new Fail(res.status >= 500 ? 502 : 500, res.status >= 500 ? "google-no-responde" : "clave-rechazada");
  const data = await res.json();
  cached = { token: data.access_token, until: now + data.expires_in };
  return cached.token;
}

/* ---------- Firestore ---------- */

function plain(value = {}) {
  if ("mapValue" in value) return fields(value.mapValue.fields);
  if ("integerValue" in value) return Number(value.integerValue);
  return Object.values(value)[0];
}
const fields = (f = {}) => Object.fromEntries(Object.entries(f).map(([k, v]) => [k, plain(v)]));

const google = (token, url, body, method = body ? "POST" : "GET") => fetch(url, {
  method,
  headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
  body: body && JSON.stringify(body),
});

// Firestore comprueba la sesión: si fuera falsa o caducada, no entrega la ficha
async function whoCalls(request) {
  const session = (request.headers.get("authorization") || "").replace(/^Bearer /, "");
  let uid;
  try {
    uid = JSON.parse(new TextDecoder().decode(fromB64(session.split(".")[1]))).sub;
  } catch {
    throw new Fail(401, "sin-sesion");
  }
  if (!ID.test(uid || "")) throw new Fail(401, "sin-sesion");
  const res = await google(session, `${FIRESTORE}${DB}/team/${uid}`);
  if (res.status >= 500 || res.status === 429) throw new Fail(502, "google-no-responde");
  if (!res.ok) throw new Fail(401, "sin-sesion");
  const person = fields((await res.json()).fields);
  if (person.aprobado !== true || person.role === "pantalla") throw new Fail(403, "sin-permiso");
  return { uid, ...person };
}

async function readTask(token, id) {
  const res = await google(token, `${FIRESTORE}${DB}/tasks/${id}`);
  if (res.status === 404) throw new Fail(404, "orden-no-encontrada");
  if (!res.ok) throw new Fail(502, "google-no-responde");
  const doc = await res.json();
  return { ...fields(doc.fields), updateTime: doc.updateTime };
}

// Deja marcada la orden para que nunca se avise dos veces, aunque lleguen dos
// peticiones a la vez: solo una consigue marcarla.
async function mark(token, id, updateTime, value) {
  const res = await google(
    token,
    `${FIRESTORE}${DB}/tasks/${id}?updateMask.fieldPaths=alertedAt&currentDocument.${updateTime ? `updateTime=${encodeURIComponent(updateTime)}` : "exists=true"}`,
    { fields: value ? { alertedAt: { timestampValue: value } } : {} },
    "PATCH"
  );
  return res.ok;
}

async function phones(token) {
  const res = await google(token, `${FIRESTORE}${DB}:runQuery`, {
    structuredQuery: { from: [{ collectionId: "team" }], where: { fieldFilter: { field: { fieldPath: "aprobado" }, op: "EQUAL", value: { booleanValue: true } } } },
  });
  if (!res.ok) throw new Fail(502, "google-no-responde");
  const list = new Map();
  for (const { document } of await res.json()) {
    if (!document) continue;
    const person = fields(document.fields);
    if (!RECEIVERS.includes(person.role)) continue;
    for (const [device, address] of Object.entries(person.push || {})) {
      if (ID.test(device) && typeof address === "string" && address) list.set(address, { address, device, uid: document.name.split("/").pop() });
    }
  }
  return [...list.values()];
}

/* ---------- Envío ---------- */

// "sent" | "gone" (la app ya no está en ese móvil) | "error"
async function push(token, address, data) {
  const res = await google(token, `https://fcm.googleapis.com/v1/projects/${PROJECT}/messages:send`, {
    message: { token: address, data, android: { priority: "HIGH", ttl: "14400s" } },
  });
  if (res.ok) return "sent";
  const detail = await res.text();
  console.error("Aviso no enviado", res.status, detail.slice(0, 300));
  return res.status === 404 || detail.includes("UNREGISTERED") ? "gone" : "error";
}

const forget = (token, p) => google(token, `${FIRESTORE}${DB}/team/${p.uid}?updateMask.fieldPaths=${encodeURIComponent(`push.\`${p.device}\``)}&currentDocument.exists=true`, { fields: {} }, "PATCH");

async function alertTask(token, id, device, later) {
  let task = await readTask(token, id);
  const skip = (t) => t.priority !== "critica" || t.status === "completada" || t.deletedAt || t.alertedAt;
  if (skip(task)) return { sent: 0, skipped: true };
  const list = (await phones(token)).filter((p) => p.device !== device).slice(0, MAX_PHONES);
  if (!list.length) return { sent: 0 };
  const now = new Date().toISOString();
  if (!await mark(token, id, task.updateTime, now)) {
    // Alguien la ha tocado entretanto (al subir las fotos, por ejemplo)
    task = await readTask(token, id);
    if (skip(task)) return { sent: 0, skipped: true };
    if (!await mark(token, id, task.updateTime, now)) throw new Fail(502, "ocupado");
  }
  const by = task.technicianName || task.technician;
  const data = {
    title: `Avería crítica: ${task.machine || "sin máquina"}`.slice(0, 120),
    body: `${task.title || ""}${by ? `\nAvisa ${by}` : ""}`.slice(0, 400),
    open: `tarea:${id}`,
  };
  const results = await Promise.all(list.map((p) => push(token, p.address, data).catch(() => "error")));
  const sent = results.filter((r) => r === "sent").length;
  const gone = list.filter((_, i) => results[i] === "gone").slice(0, 5);
  if (gone.length) later(Promise.allSettled(gone.map((p) => forget(token, p))));
  if (!sent && results.includes("error")) {
    await mark(token, id, null, null);
    throw new Fail(502, "envio-fallido");
  }
  return { sent };
}

// El aviso de prueba va solo al móvil de quien lo pide
async function test(token, person, device) {
  const address = person.push?.[device];
  if (!RECEIVERS.includes(person.role) || !address) throw new Fail(409, "movil-sin-conectar");
  const result = await push(token, address, { title: "Aviso de prueba", body: "Los avisos urgentes funcionan en este móvil.", open: "prueba" });
  if (result !== "sent") throw new Fail(result === "gone" ? 409 : 502, result === "gone" ? "movil-sin-conectar" : "envio-fallido");
  return { sent: 1 };
}

const STATUS = {
  "clave-mal-copiada": "Falta la clave de Firebase o está mal copiada. Revisa el secreto FIREBASE_KEY.",
  "clave-de-otro-proyecto": "La clave es de otro proyecto de Firebase.",
  "clave-rechazada": "Google no acepta la clave. Crea una nueva en Firebase.",
  "google-no-responde": "Google no responde ahora. Prueba dentro de un minuto.",
};

async function statusPage(env) {
  let line = "Todo listo. Copia la dirección de esta página y pégala en la app, en Ajustes, Avisos urgentes.";
  let good = true;
  try {
    await accessToken(env);
  } catch (err) {
    good = false;
    line = STATUS[err.message] || "Algo no va bien.";
  }
  return new Response(
    `<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Avisos de Mixpak System</title><body style="font:18px/1.5 system-ui;max-width:32rem;margin:3rem auto;padding:0 1rem"><h1>${good ? "✅" : "⚠️"} Avisos de Mixpak System</h1><p>${line}</p></body></html>`,
    { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } }
  );
}

export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") return new Response(null, { headers: { ...CORS, "access-control-max-age": "86400" } });
    if (request.method === "GET") return statusPage(env);
    if (request.method !== "POST") return reply(405, { error: "metodo" });
    try {
      const body = await request.json().catch(() => null);
      const device = String(body?.device || "");
      if (!body?.test && !ID.test(body?.taskId || "")) throw new Fail(400, "peticion");
      const person = await whoCalls(request);
      const token = await accessToken(env);
      return reply(200, body.test ? await test(token, person, device) : await alertTask(token, body.taskId, device, (p) => ctx.waitUntil(p)));
    } catch (err) {
      if (!(err instanceof Fail)) console.error(err);
      return reply(err.status || 500, { error: err instanceof Fail ? err.message : "error" });
    }
  },
};
