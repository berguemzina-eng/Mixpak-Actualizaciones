// Avisos urgentes de Mixpak System (Google Apps Script).
// La app llama aquí con la sesión de la persona. Este programa comprueba quién
// es, lee la orden y manda el aviso. Funciona con los permisos de tu cuenta de
// Google: no hay ninguna clave que guardar.
const PROJECT = "mixpak-system";
const DB = `https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents`;
const FCM = `https://fcm.googleapis.com/v1/projects/${PROJECT}/messages:send`;
const RECEIVERS = ["mecanico", "supervisor", "admin"];
const ID = /^[A-Za-z0-9_-]{1,128}$/;

function fail(status, code) {
  const err = new Error(code);
  err.status = status;
  return err;
}

/* ---------- Firestore ---------- */

function plain(value) {
  if ("mapValue" in value) return fields(value.mapValue.fields);
  return Object.values(value)[0];
}
const fields = (f) => Object.fromEntries(Object.entries(f || {}).map(([k, v]) => [k, plain(v)]));

function options(body, method) {
  return {
    method: method || (body ? "post" : "get"),
    contentType: "application/json",
    headers: { Authorization: `Bearer ${ScriptApp.getOAuthToken()}`, "x-goog-user-project": PROJECT },
    payload: body ? JSON.stringify(body) : undefined,
    muteHttpExceptions: true,
  };
}

function google(url, body, method) {
  const res = UrlFetchApp.fetch(encodeURI(url), options(body, method));
  return { code: res.getResponseCode(), text: res.getContentText() };
}

function needed(res) {
  if (res.code === 200) return JSON.parse(res.text);
  console.error(res.code, res.text.slice(0, 500));
  throw fail(502, "google-no-responde");
}

// Firestore comprueba la sesión: si fuera falsa o caducada, no entrega la ficha
function whoCalls(session) {
  let uid = "";
  try {
    uid = JSON.parse(Utilities.newBlob(Utilities.base64DecodeWebSafe(session.split(".")[1])).getDataAsString()).sub;
  } catch (err) {
    throw fail(401, "sin-sesion");
  }
  if (!ID.test(uid || "")) throw fail(401, "sin-sesion");
  const res = UrlFetchApp.fetch(encodeURI(`${DB}/team/${uid}`), { headers: { Authorization: `Bearer ${session}` }, muteHttpExceptions: true });
  const code = res.getResponseCode();
  if (code >= 500 || code === 429) throw fail(502, "google-no-responde");
  if (code !== 200) throw fail(401, "sin-sesion");
  const person = fields(JSON.parse(res.getContentText()).fields);
  if (person.aprobado !== true || person.role === "pantalla") throw fail(403, "sin-permiso");
  return person;
}

function phones() {
  const rows = needed(google(`${DB}:runQuery`, {
    structuredQuery: { from: [{ collectionId: "team" }], where: { fieldFilter: { field: { fieldPath: "aprobado" }, op: "EQUAL", value: { booleanValue: true } } } },
  }));
  const list = new Map();
  rows.filter((r) => r.document).forEach(({ document }) => {
    const person = fields(document.fields);
    if (!RECEIVERS.includes(person.role)) return;
    Object.entries(person.push || {}).forEach(([device, address]) => {
      if (ID.test(device) && typeof address === "string" && address) list.set(address, { address, device, uid: document.name.split("/").pop() });
    });
  });
  return [...list.values()];
}

/* ---------- Envío ---------- */

const message = (address, data) => ({ message: { token: address, data, android: { priority: "HIGH", ttl: "14400s" } } });

// "sent" | "gone" (la app ya no está en ese móvil) | "error"
function outcome(code, text) {
  if (code === 200) return "sent";
  console.error("Aviso no enviado", code, text.slice(0, 500));
  return text.includes("UNREGISTERED") ? "gone" : "error";
}

// Marca la orden para que nunca se avise dos veces
const mark = (id, fieldsToSet) => google(`${DB}/tasks/${id}?updateMask.fieldPaths=alertedAt&currentDocument.exists=true`, { fields: fieldsToSet }, "patch");

function alertTask(id, device) {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(15000)) throw fail(502, "ocupado");
  try {
    const res = google(`${DB}/tasks/${id}`);
    if (res.code === 404) throw fail(404, "orden-no-encontrada");
    const task = fields(needed(res).fields);
    if (task.priority !== "critica" || task.status === "completada" || task.deletedAt || task.alertedAt) return { sent: 0, skipped: true };
    const list = phones().filter((p) => p.device !== device).slice(0, 100);
    if (!list.length) return { sent: 0 };
    needed(mark(id, { alertedAt: { timestampValue: new Date().toISOString() } }));
    const by = task.technicianName || task.technician;
    const data = {
      title: `Avería crítica: ${task.machine || "sin máquina"}`.slice(0, 120),
      body: `${task.title || ""}${by ? `\nAvisa ${by}` : ""}`.slice(0, 400),
      open: `tarea:${id}`,
    };
    let results;
    try {
      results = UrlFetchApp.fetchAll(list.map((p) => ({ url: FCM, ...options(message(p.address, data)) }))).map((r) => outcome(r.getResponseCode(), r.getContentText()));
    } catch (err) {
      console.error(err);
      results = ["error"];
    }
    list.filter((_, i) => results[i] === "gone").slice(0, 5).forEach((p) => {
      google(`${DB}/team/${p.uid}?updateMask.fieldPaths=push.\`${p.device}\`&currentDocument.exists=true`, { fields: {} }, "patch");
    });
    const sent = results.filter((r) => r === "sent").length;
    if (!sent && results.includes("error")) {
      mark(id, {});
      throw fail(502, "envio-fallido");
    }
    return { sent };
  } finally {
    lock.releaseLock();
  }
}

// El aviso de prueba va solo al móvil de quien lo pide
function sendTest(person, device) {
  const address = (person.push || {})[device];
  if (!RECEIVERS.includes(person.role) || !address) throw fail(409, "movil-sin-conectar");
  const res = google(FCM, message(address, { title: "Aviso de prueba", body: "Los avisos urgentes funcionan en este móvil.", open: "prueba" }));
  const result = outcome(res.code, res.text);
  if (result === "gone") throw fail(409, "movil-sin-conectar");
  if (result !== "sent") throw fail(502, "envio-fallido");
  return { sent: 1 };
}

/* ---------- Entrada ---------- */

// Apps Script siempre contesta 200: el resultado de verdad va en `status`
function doPost(e) {
  let out;
  try {
    let body = null;
    try {
      body = JSON.parse(e.postData.contents);
    } catch (err) {
      throw fail(400, "peticion");
    }
    if (!body || (!body.test && !ID.test(body.taskId || ""))) throw fail(400, "peticion");
    const person = whoCalls(String(body.session || ""));
    const device = String(body.device || "");
    out = { status: 200, ...(body.test ? sendTest(person, device) : alertTask(body.taskId, device)) };
  } catch (err) {
    if (!err.status) console.error(err);
    out = { status: err.status || 500, error: err.status ? err.message : "error" };
  }
  return ContentService.createTextOutput(JSON.stringify(out)).setMimeType(ContentService.MimeType.JSON);
}

// Página de comprobación: lee la base de datos y hace un envío simulado
function check() {
  const read = google(`${DB}/team?pageSize=1&mask.fieldPaths=role`);
  if (read.code !== 200) return `No puedo leer la base de datos (${read.code}).`;
  const dry = google(FCM, { validateOnly: true, message: { token: "comprobacion", data: { a: "b" } } });
  // Un móvil inventado da 400 o 404: eso ya confirma que hay permiso de envío
  if (![200, 400, 404].includes(dry.code)) return `No puedo enviar avisos (${dry.code}).`;
  return "";
}

function doGet() {
  let problem;
  try {
    problem = check();
  } catch (err) {
    console.error(err);
    problem = "Falta dar permiso al programa.";
  }
  const text = problem || "Todo listo. Copia la dirección que acaba en /exec y pégala en la app, en Ajustes, Avisos urgentes.";
  return HtmlService.createHtmlOutput(`<body style="font:18px/1.5 system-ui;max-width:32rem;margin:3rem auto;padding:0 1rem"><h1>${problem ? "⚠️" : "✅"} Avisos de Mixpak System</h1><p>${text}</p></body>`)
    .setTitle("Avisos de Mixpak System").addMetaTag("viewport", "width=device-width, initial-scale=1");
}
