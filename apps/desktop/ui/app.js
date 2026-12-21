// rednet desktop app. Every action is a request to the rednet service
// (daemon), forwarded by the Tauri backend (src-tauri/src/main.rs). Nothing
// here needs the command line.
const T = window.__TAURI__;
const invoke = T.core.invoke;
const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => [...root.querySelectorAll(s)];

// ---------- Helpers ----------

const esc = (v) =>
  String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

function size(bytes) {
  if (bytes == null) return "—";
  const units = ["o", "Ko", "Mo", "Go", "To"];
  let i = 0;
  let n = bytes;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i && n < 10 ? 1 : 0)} ${units[i]}`;
}
const GB = 1024 ** 3;
const DAY = 24 * 3600 * 1000;
const date = (ms) => (ms ? new Date(ms).toLocaleDateString("fr-FR", { day: "numeric", month: "long", year: "numeric" }) : "—");
const dateTime = (ms) => (ms ? new Date(ms).toLocaleString("fr-FR", { dateStyle: "medium", timeStyle: "short" }) : "—");
const join = (dir, name) => (dir === "/" ? `/${name}` : `${dir}/${name}`);
const parent = (path) => path.replace(/\/[^/]*$/, "") || "/";
const baseName = (path) => path.split("/").filter(Boolean).pop() ?? "/";

// Messages of the service, in plain words.
function friendly(error) {
  const e = String(error).replace(/^Error: /, "");
  const known = [
    [/cannot reach rednetd|Connection refused|os error 61|os error 2\)|pipe/i, "Le service rednet ne répond pas. Il démarre peut-être encore ; réessayez dans un instant."],
    [/quota exceeded|quota would only/i, "Votre espace est plein. Donnez plus d'espace au réseau, ou demandez du quota à un membre."],
    [/not enough reachable storage nodes|directory not stored/i, "Pas assez d'ordinateurs de stockage joignables pour sauvegarder. Il faut qu'au moins un membre donne de l'espace et soit allumé."],
    [/too many storage nodes away/i, "Trop d'ordinateurs seraient absents en même temps : la sécurité de vos données ne serait plus garantie. Choisissez d'autres dates."],
    [/absence too long/i, "Une absence ne peut pas dépasser 60 jours."],
    [/mnemonic|checksum|unknown word/i, "Cette phrase de récupération n'est pas valide. Vérifiez chaque mot."],
    [/malformed invitation link/i, "Ce lien d'invitation est incomplet. Copiez-le en entier."],
    [/already belongs to a registry/i, "Cet ordinateur fait déjà partie d'un réseau."],
    [/no such file or directory/i, "Ce fichier ou dossier n'existe plus."],
    [/already exists/i, "Un élément porte déjà ce nom."],
    [/not empty/i, "Ce dossier n'est pas vide."],
    [/lack .* bytes to take over/i, "Les autres disques de cet ordinateur n'ont pas assez de place pour reprendre ses données."],
    [/only admins|admins only|an admin/i, "Seul un administrateur peut faire cela."],
  ];
  for (const [re, text] of known) if (re.test(e)) return text;
  return e;
}

function toast(text, error = false) {
  const t = document.createElement("div");
  t.className = `toast${error ? " error" : ""}`;
  t.textContent = text;
  $("#toasts").appendChild(t);
  setTimeout(() => t.remove(), error ? 8000 : 4000);
}

const call = (cmd, args = {}) => invoke("daemon", { request: { cmd, ...args } });

// Runs `action`; shows `success` or a friendly error (and rethrows).
async function run(action, success) {
  try {
    const result = await action();
    if (success) toast(success);
    return result;
  } catch (e) {
    toast(friendly(e), true);
    throw e;
  }
}

// ---------- Modals ----------

// Shows a dialog. `body` is HTML; each button has a label, an optional kind
// and a value: undefined closes, a function is awaited with the dialog
// element (the dialog stays open if it throws), anything else is returned.
function modal(title, body, buttons = [{ label: "Fermer" }]) {
  return new Promise((resolve) => {
    const back = document.createElement("div");
    back.className = "modal-back";
    back.innerHTML = `<div class="modal" role="dialog"><h2>${esc(title)}</h2><div class="modal-body">${body}</div><div class="buttons"></div></div>`;
    const close = (v) => { back.remove(); resolve(v); };
    back.closeWith = close;
    for (const b of buttons) {
      const btn = document.createElement("button");
      btn.textContent = b.label;
      if (b.kind) btn.className = b.kind;
      btn.onclick = async () => {
        if (typeof b.value === "function") {
          btn.disabled = true;
          try { const r = await b.value(back); close(r ?? true); } catch { btn.disabled = false; }
        } else close(b.value);
      };
      $(".buttons", back).appendChild(btn);
    }
    back.addEventListener("click", (e) => { if (e.target === back) close(undefined); });
    $("#modal-root").appendChild(back);
    const first = $("input, select, textarea", back);
    if (first) first.focus();
  });
}

const lastModal = () => $("#modal-root").lastElementChild;
const closeModals = () => { for (const m of [...$("#modal-root").children]) m.closeWith?.(undefined); };
document.addEventListener("keydown", (e) => { if (e.key === "Escape") lastModal()?.closeWith?.(undefined); });
const formValues = (root) => Object.fromEntries($$("[name]", root).map((i) => [i.name, i.type === "checkbox" ? i.checked : i.value]));

function confirmDialog(title, text, label = "Confirmer", kind = "primary") {
  return modal(title, `<p>${text}</p>`, [{ label: "Annuler" }, { label, kind, value: true }]);
}

const normalizeWords = (text) => text.trim().toLowerCase().split(/\s+/).join(" ");

// Asks for the 24 words; resolves to them, or undefined.
function askMnemonic(title, why) {
  return modal(
    title,
    `<p>${why}</p><label>Phrase de récupération (24 mots)<textarea name="mnemonic" placeholder="mot1 mot2 mot3 …" autocomplete="off" spellcheck="false"></textarea></label>`,
    [{ label: "Annuler" }, { label: "Continuer", kind: "primary", value: (m) => {
      const words = normalizeWords($("[name=mnemonic]", m).value);
      if (words.split(" ").length !== 24) { toast("Il faut exactement 24 mots.", true); throw new Error(); }
      return words;
    } }],
  );
}

const copyButton = (text) => `<button class="small" data-copy="${esc(text)}">Copier</button>`;
document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-copy]");
  if (!b) return;
  await navigator.clipboard.writeText(b.dataset.copy);
  toast("Copié dans le presse-papiers");
});

// ---------- Labels ----------

function statusLabel(raw) {
  const kind = String(raw).split(" ")[0];
  return { Active: "Actif", Pending: "En attente de confirmation", Leaving: "Départ annoncé", Left: "Parti", Excluded: "Exclu", Purged: "Données supprimées" }[kind] ?? raw;
}

function pendingLabel(p) {
  const who = esc(p.target_name ?? "un membre");
  return { exclude: `Exclure ${who}`, demote: `Retirer le rôle d'administrateur à ${who}`, purge: `Supprimer les données de ${who}`, params: "Rendre les paramètres du réseau moins sûrs" }[p.kind] ?? esc(p.action);
}

function linkLabel(link) {
  if (!link) return `<span class="tag">pas de connexion ouverte</span>`;
  if (link.route === "self") return `<span class="tag">cet ordinateur</span>`;
  const rtt = link.rtt_ms != null ? ` (${link.rtt_ms} ms)` : "";
  return link.route === "direct"
    ? `<span class="tag ok">directe${rtt}</span>`
    : `<span class="tag warn" title="Plus lent : une redirection de port sur la box de cet ordinateur permettrait une connexion directe.">via relais${rtt}</span>`;
}

// ---------- State ----------

let status = null; // last reply to `status`
let computer = { hostname: "", platform: "", home: "" };
let page = "home";
let pageArg = null;
let filesDir = "/";

const registry = () => status?.registry;
const me = () => registry()?.members.find((m) => m.me);
const isAdmin = () => !!me()?.admin;
const myNode = () => registry()?.nodes.find((n) => n.mine);
const otherMembers = () => (registry()?.members ?? []).filter((m) => !m.me && String(m.status).startsWith("Active"));
// Pages that show a form: refreshing them would lose what the user types.
const formPages = new Set(["settings", "files", "shares", "journal"]);

async function refresh() {
  try {
    status = await call("status");
  } catch (e) {
    status = null;
    if ($("#wizard").hidden) renderUnreachable(e);
    return;
  }
  if (!registry()) {
    showWizard();
    return;
  }
  if (!$("#wizard").hidden) {
    if (wizard.keepOpen) return;
    $("#wizard").hidden = true;
  }
  renderChrome();
  if (!formPages.has(page) && !$("#modal-root").children.length) render();
  notify();
}

function renderUnreachable(e) {
  $("#shell").hidden = false;
  $("#page").innerHTML = `<h1>rednet</h1><div class="notice warn">${esc(friendly(e))}</div>`;
}

function renderChrome() {
  $("#shell").hidden = false;
  $("#network-name").textContent = `Réseau « ${registry().name} »`;
  for (const b of $$("#nav button")) b.classList.toggle("active", b.dataset.page === page);
  const r = registry();
  const confirmations = isAdmin() ? r.members.filter((m) => m.verification_code).length : 0;
  const approvals = isAdmin() ? r.absences.filter((a) => !a.approved && !a.mine).length : 0;
  setBadge("#badge-members", confirmations + r.pending.filter((p) => !p.mine).length);
  setBadge("#badge-storage", approvals);
  $("#nav-foot").textContent = me() ? `${me().name} · ${computer.hostname}` : "";
}

function setBadge(sel, n) {
  $(sel).hidden = !n;
  $(sel).textContent = n;
}

function go(to, arg = null) {
  page = to;
  pageArg = arg;
  if (!registry()) return;
  renderChrome();
  render();
}

function render() {
  const pages = { home: renderHome, files: renderFiles, shares: renderShares, members: renderMembers, storage: renderStorage, security: renderSecurity, settings: renderSettings, journal: renderJournal };
  Promise.resolve((pages[page] ?? renderHome)()).catch((e) => toast(friendly(e), true));
}

// ---------- Home ----------

function healthNotices() {
  const r = registry();
  const out = [];
  if (!r.nodes.length) {
    out.push(["danger", "Personne ne donne encore d'espace : vos fichiers ne peuvent pas être sauvegardés. Donnez de l'espace avec cet ordinateur s'il reste souvent allumé, ou invitez quelqu'un qui le fera.", ["Donner de l'espace", "storage"]]);
  } else if (r.redundancy?.degraded) {
    const t = r.redundancy.tolerated_losses;
    out.push(["warn", `Votre réseau a peu d'ordinateurs de stockage (${r.nodes.length}) : ${t ? `il supporte la panne de ${t} d'entre eux` : "la panne de l'un d'eux ferait perdre des fichiers"}. Plus de membres qui donnent de l'espace, c'est plus de sécurité.`, ["Inviter", "members"]]);
  }
  if (r.single_admin_warning) out.push(["warn", "Votre réseau n'a qu'un seul administrateur. Nommez-en un second : si le premier perd son accès, personne ne pourrait plus gérer le réseau.", ["Membres", "members"]]);
  const q = status.quota;
  if (q && q.quota_bytes && q.used_bytes / q.quota_bytes > 0.9) out.push(["warn", "Votre espace est presque plein.", ["Stockage", "storage"]]);
  for (const p of r.pending.filter((p) => !p.mine)) out.push(["warn", `Action en attente : ${pendingLabel(p)} (demandée par ${esc(p.by_name)}), effective le ${dateTime(p.effective_at)}. Un autre administrateur peut l'annuler d'ici là.`, ["Voir", "members"]]);
  if (isAdmin()) {
    for (const m of r.members.filter((m) => m.verification_code)) out.push(["info", `${esc(m.name)} attend votre confirmation.`, ["Confirmer", "members"]]);
    for (const a of r.absences.filter((a) => !a.approved && !a.mine)) out.push(["info", `${esc(a.owner_name)} demande une absence de son ordinateur jusqu'au ${date(a.until)}.`, ["Répondre", "storage"]]);
  }
  const away = r.absences.find((a) => a.mine && a.approved && a.from <= Date.now());
  if (away) out.push(["info", `Cet ordinateur est déclaré absent jusqu'au ${date(away.until)}.`, ["Je suis de retour", "storage"]]);
  return out;
}

function renderHome() {
  const r = registry();
  const q = status.quota ?? { quota_bytes: 0, used_bytes: 0 };
  const percent = q.quota_bytes ? Math.min(100, Math.round((q.used_bytes / q.quota_bytes) * 100)) : 0;
  const notices = healthNotices();
  const allGood = !notices.some(([k]) => k === "danger" || k === "warn");
  $("#page").innerHTML = `
    <h1>Bonjour ${esc(me()?.name ?? "")}</h1>
    <p class="muted">Vos fichiers sont chiffrés sur cet ordinateur, puis répartis chez les membres du réseau « ${esc(r.name)} ». Personne d'autre ne peut les lire.</p>
    ${allGood ? `<div class="notice ok">Tout va bien : vos fichiers sont protégés.</div>` : ""}
    ${notices.map(([k, text, [label, to]]) => `<div class="notice ${k}"><span>${text}</span><button class="small" data-go="${to}">${label}</button></div>`).join("")}
    <div class="cards">
      <div class="card stat"><span>Votre espace</span><strong>${size(q.used_bytes)} / ${size(q.quota_bytes)}</strong><div class="bar"><div id="quota-bar"></div></div><small class="muted">${q.allowed_bytes > q.quota_bytes * 1.05 ? `Limité par le plus petit ordinateur de stockage, qui garde un morceau de chaque fichier (quota : ${size(q.allowed_bytes)}).` : "Il grandit avec l'espace que vous donnez."}</small></div>
      <div class="card stat"><span>Sécurité</span><strong>${!r.redundancy ? "—" : r.redundancy.tolerated_losses ? `${r.redundancy.tolerated_losses} panne${r.redundancy.tolerated_losses > 1 ? "s" : ""}` : "Aucune panne"}</strong><small class="muted">${r.redundancy ? "d'ordinateur supportée sans rien perdre" : "aucun ordinateur de stockage"}</small></div>
      <div class="card stat"><span>Cet ordinateur garde</span><strong>${size(status.stored_bytes)}</strong><small class="muted">pour les autres membres (illisible pour vous)</small></div>
    </div>
    <h2>Accès rapide</h2>
    <div class="buttons start">
      <button class="primary" id="open-files">Ouvrir mes fichiers</button>
      <button data-go="files">Parcourir dans l'app</button>
      ${isAdmin() ? `<button data-go="members" data-invite>Inviter quelqu'un</button>` : ""}
      ${myNode() ? "" : `<button data-go="storage">Donner de l'espace</button>`}
    </div>`;
  // Inline style attributes are blocked by the app's content security policy.
  $("#quota-bar").style.width = `${percent}%`;
  $("#open-files").onclick = openFiles;
}

async function openFiles() {
  const drive = await invoke("drive");
  if (drive.platform === "macos") {
    return T.opener.openPath(`${computer.home}/Library/CloudStorage/rednet-rednet`).catch(() => go("settings"));
  }
  if (!drive.mounted) {
    const ok = await confirmDialog("Votre disque rednet", "Vos fichiers apparaîtront comme un dossier de votre ordinateur. L'activer maintenant ?", "Activer");
    if (!ok) return;
    await run(() => invoke("mount_drive", { path: drive.default }), "Disque rednet activé").catch(() => {});
    return T.opener.openPath(drive.default).catch(() => {});
  }
  return T.opener.openPath(drive.mounted).catch(() => {});
}

document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-go]");
  if (!b) return;
  go(b.dataset.go, b.hasAttribute("data-invite") ? "invite" : null);
});

// ---------- Files ----------

async function renderFiles() {
  if (pageArg?.path) {
    filesDir = pageArg.path;
    pageArg = null;
  }
  let entries;
  let target = null;
  try {
    entries = await call("ls", { path: filesDir });
  } catch {
    // A file: show its folder, then its actions.
    target = filesDir;
    filesDir = parent(filesDir);
    entries = await call("ls", { path: filesDir }).catch(() => []);
  }
  entries.sort((a, b) => (a.kind === b.kind ? a.name.localeCompare(b.name) : a.kind === "dir" ? -1 : 1));
  const parts = filesDir.split("/").filter(Boolean);
  const crumbs = [`<button data-dir="/">Mes fichiers</button>`]
    .concat(parts.map((p, i) => `<span class="muted">›</span><button data-dir="${esc(`/${parts.slice(0, i + 1).join("/")}`)}">${esc(p)}</button>`))
    .join("");
  const offline = new Set(status.offline ?? []);
  $("#page").innerHTML = `
    <div class="page-head"><h1>Mes fichiers</h1>
      <div class="buttons"><button id="new-folder">Nouveau dossier</button><button class="primary" id="upload">Envoyer des fichiers</button></div></div>
    <p class="muted">« Partagés avec moi » contient ce que les autres membres vous partagent ; « Espace public » est commun à tout le réseau.</p>
    <div class="breadcrumb">${crumbs}</div>
    <table><thead><tr><th>Nom</th><th>Taille</th><th>Modifié</th><th></th></tr></thead><tbody>
    ${filesDir !== "/" ? `<tr class="clickable" data-dir="${esc(parent(filesDir))}"><td colspan="4">⬑ Dossier parent</td></tr>` : ""}
    ${entries.map((e) => `<tr class="clickable" data-entry="${esc(e.name)}" data-kind="${e.kind}">
        <td><span class="file-name">${e.kind === "dir" ? "📁" : "📄"} ${esc(e.name)} ${offline.has(join(filesDir, e.name)) ? `<span class="tag ok" title="Toujours disponible sur cet ordinateur">hors connexion</span>` : ""}</span></td>
        <td>${e.kind === "dir" ? "" : size(e.size)}</td><td>${e.mtime ? dateTime(e.mtime) : ""}</td>
        <td class="actions"><button class="small" data-more>⋯</button></td></tr>`).join("")}
    ${entries.length ? "" : `<tr><td colspan="4" class="empty">Ce dossier est vide.</td></tr>`}
    </tbody></table>`;
  for (const b of $$("[data-dir]")) b.onclick = () => { filesDir = b.dataset.dir; renderFiles(); };
  for (const row of $$("tr[data-entry]")) {
    const path = join(filesDir, row.dataset.entry);
    const kind = row.dataset.kind;
    row.onclick = (e) => {
      if (kind === "dir" && !e.target.closest("[data-more]")) { filesDir = path; renderFiles(); return; }
      fileActions(path, kind);
    };
  }
  $("#upload").onclick = uploadFiles;
  $("#new-folder").onclick = newFolder;
  if (target) fileActions(target, "file");
}

async function uploadFiles() {
  const picked = await T.dialog.open({ multiple: true, title: "Fichiers à envoyer dans rednet" });
  if (!picked) return;
  const files = Array.isArray(picked) ? picked : [picked];
  for (const local of files) {
    const name = local.split(/[\\/]/).pop();
    toast(`Envoi de ${name}…`);
    await run(() => invoke("upload_file", { local, remote: join(filesDir, name) }), `${name} est sauvegardé`).catch(() => {});
  }
  renderFiles();
}

async function newFolder() {
  const name = await modal("Nouveau dossier", `<label>Nom<input name="name"></label>`, [
    { label: "Annuler" },
    { label: "Créer", kind: "primary", value: (m) => $("[name=name]", m).value.trim() },
  ]);
  if (!name || name === true) return;
  await run(() => call("mkdir", { path: join(filesDir, name) }), "Dossier créé").catch(() => {});
  renderFiles();
}

async function fileActions(path, kind) {
  const offline = (status.offline ?? []).includes(path);
  const p = modal(baseName(path), `<div class="sheet">
      ${kind === "file" ? `<button data-a="download">Enregistrer une copie sur cet ordinateur…</button>` : `<button data-a="open">Ouvrir le dossier</button>`}
      <button data-a="share">Partager avec un membre…</button>
      ${kind === "file" ? `<button data-a="versions">Versions précédentes…</button>` : ""}
      <button data-a="history">Historique (qui a fait quoi)…</button>
      <button data-a="offline">${offline ? "Ne plus garder hors connexion" : "Toujours garder sur cet ordinateur (hors connexion)"}</button>
      <button data-a="rename">Renommer ou déplacer…</button>
      <button data-a="delete" class="danger">Supprimer</button></div>`, [{ label: "Fermer" }]);
  const sheet = lastModal();
  for (const b of $$("[data-a]", sheet)) b.onclick = () => { sheet.closeWith(undefined); fileAction(b.dataset.a, path); };
  await p;
}

async function fileAction(action, path) {
  const name = baseName(path);
  const actions = {
    open: () => { filesDir = path; renderFiles(); },
    download: () => downloadFile(path),
    share: () => shareDialog(path),
    versions: () => versionsDialog(path),
    history: () => historyDialog(path),
    offline: async () => {
      const on = !(status.offline ?? []).includes(path);
      await run(() => call("offline", { path, enabled: on }), on ? "Gardé sur cet ordinateur, même hors connexion" : "Plus gardé hors connexion").catch(() => {});
      await refresh();
      renderFiles();
    },
    rename: () => renameDialog(path),
    delete: async () => {
      if (!(await confirmDialog("Supprimer", `Supprimer « ${esc(name)} » ? Vous pourrez le récupérer (Versions précédentes) pendant la durée de conservation.`, "Supprimer", "danger"))) return;
      await run(() => call("rm", { path }), "Supprimé").catch(() => {});
      renderFiles();
    },
  };
  await actions[action]?.();
}

async function downloadFile(path) {
  const local = await T.dialog.save({ defaultPath: baseName(path), title: "Enregistrer une copie" });
  if (!local) return;
  await run(() => invoke("download_file", { remote: path, local }), "Copie enregistrée").catch(() => {});
}

async function renameDialog(path) {
  const to = await modal("Renommer ou déplacer", `<label>Nouveau chemin<span class="hint">Par exemple /Photos/vacances.jpg</span><input name="to" value="${esc(path)}"></label>`, [
    { label: "Annuler" },
    { label: "Valider", kind: "primary", value: (m) => $("[name=to]", m).value.trim() },
  ]);
  if (!to || to === true || to === path) return;
  await run(() => call("mv", { from: path, to }), "C'est fait").catch(() => {});
  renderFiles();
}

async function shareDialog(path) {
  const members = otherMembers();
  if (!members.length) return modal("Partager", "<p>Il n'y a pas encore d'autre membre dans votre réseau. Invitez quelqu'un d'abord.</p>");
  await modal(`Partager « ${baseName(path)} »`, `
    <div class="form">
      <label>Avec<select name="to">${members.map((m) => `<option value="${m.user}">${esc(m.name)}</option>`).join("")}</select></label>
      <label class="choice"><input type="radio" name="write" value="no" checked><span><strong>Lecture seule</strong><br><span class="muted">La personne peut ouvrir et copier.</span></span></label>
      <label class="choice"><input type="radio" name="write" value="yes"><span><strong>Lecture et modification</strong><br><span class="muted">Ses ajouts comptent dans votre espace.</span></span></label>
      <label>Durée<select name="expires"><option value="">Sans limite</option><option value="24">1 jour</option><option value="168">1 semaine</option><option value="720">1 mois</option></select></label>
      <p class="muted small">Vous pourrez retirer ce partage à tout moment (page Partages). Ce qui a déjà été lu a pu être copié.</p>
    </div>`, [
    { label: "Annuler" },
    { label: "Partager", kind: "primary", value: async (m) => {
      const write = $("[name=write]:checked", m).value === "yes";
      const expires = $("[name=expires]", m).value;
      await run(() => call("share", { path, to: $("[name=to]", m).value, write, expires_hours: expires ? Number(expires) : null }), "Partage envoyé");
    } },
  ]);
}

async function versionsDialog(path) {
  const versions = await run(() => call("versions", { path })).catch(() => null);
  if (!versions) return;
  versions.sort((a, b) => b.time - a.time);
  const p = modal(`Versions de « ${baseName(path)} »`, `<table><thead><tr><th>Date</th><th>Taille</th><th></th></tr></thead><tbody>
    ${versions.map((v) => `<tr><td>${dateTime(v.time)}</td><td>${size(v.size)}</td><td class="actions">${v.current ? `<span class="tag ok">actuelle</span>` : `<button class="small" data-restore="${v.version}">Restaurer</button>`}</td></tr>`).join("")}
    </tbody></table><p class="muted small">Les anciennes versions sont gardées pendant la durée de conservation (Réglages).</p>`);
  const dialog = lastModal();
  for (const b of $$("[data-restore]", dialog)) {
    b.onclick = async () => {
      await run(() => call("restore", { path, version: b.dataset.restore }), "Version restaurée").catch(() => {});
      dialog.closeWith(undefined);
      if (page === "files") renderFiles();
    };
  }
  await p;
}

async function historyDialog(path) {
  const lines = await run(() => call("history", { path })).catch(() => null);
  if (!lines) return;
  await modal(`Historique de « ${baseName(path)} »`, lines.length
    ? `<table><tbody>${lines.slice().reverse().map((l) => `<tr><td>${dateTime(l.time)}</td><td>${esc(l.by)}</td><td>${esc(l.what)}</td></tr>`).join("")}</tbody></table>`
    : `<p class="muted">Rien pour l'instant.</p>`);
}

// ---------- Shares ----------

async function renderShares() {
  const shares = await call("shares").catch(() => ({ granted: [], received: [] }));
  const until = (ms) => (ms ? `jusqu'au ${date(ms)}` : "sans limite");
  $("#page").innerHTML = `
    <h1>Partages</h1>
    <p class="muted">Pour partager un fichier ou un dossier, ouvrez « Mes fichiers » et choisissez « Partager ». Dans l'Explorateur (Windows) ou le Finder (macOS), le clic droit dans rednet le propose aussi.</p>
    <h2>Ce que je partage</h2>
    <table><thead><tr><th>Élément</th><th>Avec</th><th>Droits</th><th>Durée</th><th></th></tr></thead><tbody>
    ${shares.granted.map((s) => `<tr><td>${esc(s.path)}</td><td>${esc(s.to)}</td><td>${s.write ? "modification" : "lecture"}</td><td>${until(s.expires)}</td><td class="actions"><button class="small danger" data-unshare="${s.share}">Retirer</button></td></tr>`).join("")}
    ${shares.granted.length ? "" : `<tr><td colspan="5" class="empty">Vous ne partagez rien pour l'instant.</td></tr>`}</tbody></table>
    <h2>Ce qu'on me partage</h2>
    <table><thead><tr><th>Élément</th><th>De</th><th>Droits</th><th>Durée</th><th></th></tr></thead><tbody>
    ${shares.received.map((s) => `<tr><td>${esc(s.name)}</td><td>${esc(s.from)}</td><td>${s.write ? "modification" : "lecture"}</td><td>${until(s.expires)}</td><td class="actions"><button class="small" data-open-shared="${esc(s.name)}">Ouvrir</button></td></tr>`).join("")}
    ${shares.received.length ? "" : `<tr><td colspan="5" class="empty">Personne ne vous a encore partagé quelque chose.</td></tr>`}</tbody></table>`;
  for (const b of $$("[data-unshare]")) {
    b.onclick = async () => {
      if (!(await confirmDialog("Retirer le partage", "La personne ne pourra plus lire les nouveaux contenus. Ce qu'elle a déjà lu a pu être copié.", "Retirer", "danger"))) return;
      await run(() => call("unshare", { id: b.dataset.unshare }), "Partage retiré").catch(() => {});
      renderShares();
    };
  }
  for (const b of $$("[data-open-shared]")) b.onclick = () => go("files", { path: `/Partagés avec moi/${b.dataset.openShared}` });
}

// ---------- Members ----------

function renderMembers() {
  const r = registry();
  const admin = isAdmin();
  const given = r.delegations.filter((d) => d.from === status.user);
  const received = r.delegations.filter((d) => d.to === status.user);
  $("#page").innerHTML = `
    <div class="page-head"><h1>Membres</h1>${admin ? `<button class="primary" id="invite">Inviter quelqu'un</button>` : ""}</div>
    <p class="muted">${admin ? "Vous êtes administrateur : vous invitez et gérez les membres." : "Seuls les administrateurs invitent de nouveaux membres."}</p>
    <table><thead><tr><th>Nom</th><th>Rôle</th><th>Statut</th><th>Ordinateurs</th><th></th></tr></thead><tbody>
    ${r.members.map((m) => `<tr><td>${esc(m.name)}${m.me ? ` <span class="tag">vous</span>` : ""}</td><td>${m.admin ? "Administrateur" : "Membre"}</td>
      <td>${statusLabel(m.status)}${m.verification_code ? `<br><span class="small muted">code ${m.verification_code}</span>` : ""}</td><td>${m.devices.map(esc).join(", ")}</td>
      <td class="actions">${admin && !m.me ? memberActions(m) : ""}</td></tr>`).join("")}
    </tbody></table>
    ${r.pending.length ? `<h2>Actions en attente</h2><p class="muted">Les actions lourdes attendent ${r.params.opposition_delay_hours} h : un autre administrateur peut les annuler.</p>
      <table><tbody>${r.pending.map((p) => `<tr><td>${pendingLabel(p)}</td><td>par ${esc(p.by_name)}</td><td>le ${dateTime(p.effective_at)}</td>
      <td class="actions">${admin && !p.mine ? `<button class="small" data-cancel="${p.op}">Annuler</button>` : ""}</td></tr>`).join("")}</tbody></table>` : ""}
    <h2>Donner de mon espace</h2>
    <p class="muted">Vous pouvez céder une partie de votre espace à un membre qui n'a pas d'ordinateur allumé en permanence.</p>
    <div class="buttons start"><button id="give">Donner de l'espace à un membre…</button></div>
    ${given.length ? `<table><tbody>${given.map((d) => `<tr><td>${size(d.bytes)} donnés à ${esc(d.to_name)}</td><td class="actions"><button class="small" data-take="${d.op}">Reprendre</button></td></tr>`).join("")}</tbody></table>` : ""}
    ${received.length ? `<p>Vous avez reçu : ${received.map((d) => `${size(d.bytes)} de ${esc(d.from_name)}`).join(", ")}.</p>` : ""}
    <div class="card danger-zone"><h3>Quitter le réseau</h3><p class="muted">Vos données restent disponibles pendant ${r.params.notice_days} jours, le temps de les récupérer, puis elles sont supprimées.</p>
      <button class="danger" id="leave">Annoncer mon départ…</button></div>`;
  $("#invite")?.addEventListener("click", inviteDialog);
  $("#give").onclick = giveDialog;
  $("#leave").onclick = async () => {
    if (!(await confirmDialog("Quitter le réseau", "Vous annoncez votre départ. Vos ordinateurs cessent de stocker pour les autres et vos données seront supprimées à la fin du préavis.", "Quitter", "danger"))) return;
    await run(() => call("leave"), "Départ annoncé").catch(() => {});
    refresh();
  };
  for (const b of $$("[data-cancel]")) b.onclick = () => run(() => call("cancel", { op: b.dataset.cancel }), "Action annulée").then(refresh).catch(() => {});
  for (const b of $$("[data-take]")) b.onclick = () => run(() => call("revoke_delegation", { delegation: b.dataset.take }), "Espace repris").then(refresh).catch(() => {});
  for (const b of $$("[data-member]")) b.onclick = () => memberAction(b.dataset.member, b.dataset.act);
  if (pageArg === "invite" && admin) { pageArg = null; inviteDialog(); }
}

function memberActions(m) {
  const s = String(m.status);
  const b = (act, label, kind = "") => `<button class="small ${kind}" data-member="${m.user}" data-act="${act}">${label}</button>`;
  if (m.verification_code) return b("confirm", "Confirmer…", "primary");
  if (s.startsWith("Left") || s.startsWith("Excluded")) return b("purge", "Supprimer ses données", "danger");
  if (!s.startsWith("Active")) return "";
  return (m.admin ? b("demote", "Retirer admin") : b("promote", "Nommer admin")) + b("exclude", "Exclure", "danger");
}

async function memberAction(user, act) {
  const m = registry().members.find((x) => x.user === user);
  const name = esc(m?.name);
  const delay = `${registry().params.opposition_delay_hours} h`;
  const plans = {
    confirm: [`Confirmer ${name}`, `Demandez à ${name} le code affiché sur son écran (par téléphone par exemple). Il doit être <strong>${esc(m?.verification_code)}</strong>. S'il est différent, ne confirmez pas : l'invitation a pu être interceptée.`, "Le code correspond", () => call("confirm", { user })],
    promote: [`Nommer ${name} administrateur`, `${name} pourra inviter et gérer les membres.`, "Nommer", () => call("set_role", { user, admin: true })],
    demote: ["Retirer le rôle d'administrateur", `${name} redeviendra simple membre dans ${delay}, sauf si un autre administrateur annule.`, "Retirer", () => call("set_role", { user, admin: false })],
    exclude: [`Exclure ${name}`, `${name} sera exclu dans ${delay}, sauf si un autre administrateur annule. Ses données sont gardées un temps, puis peuvent être supprimées.`, "Exclure", () => call("exclude", { user })],
    purge: [`Supprimer les données de ${name}`, `Les données de ${name} seront supprimées définitivement dans ${delay}, sauf si un autre administrateur annule.`, "Supprimer", () => call("purge", { user })],
  };
  const [title, text, label, action] = plans[act];
  if (!(await confirmDialog(title, text, label, act === "confirm" || act === "promote" ? "primary" : "danger"))) return;
  await run(action, "C'est fait").catch(() => {});
  refresh();
}

async function inviteDialog() {
  const values = await modal("Inviter quelqu'un", `
    <div class="form">
      <p>Vous allez créer un lien à usage unique, à envoyer à la personne (message, mail…). Elle le colle au premier lancement de rednet.</p>
      <label class="check"><input type="checkbox" name="confirm" checked> Vérifier avec un code (recommandé)</label>
      <p class="muted small">Vous comparerez un code à 6 chiffres avec la personne, pour être sûr que personne n'a intercepté le lien.</p>
      <label class="check"><input type="checkbox" name="admin"> En faire un administrateur</label>
      <label>Le lien est valable<select name="hours"><option value="24">1 jour</option><option value="48" selected>2 jours</option><option value="168">1 semaine</option></select></label>
    </div>`, [{ label: "Annuler" }, { label: "Créer le lien", kind: "primary", value: (m) => formValues(m) }]);
  if (!values) return;
  const result = await run(() => call("invite", { admin: values.admin, confirm: values.confirm, valid_hours: Number(values.hours) })).catch(() => null);
  if (!result) return;
  await modal("Lien d'invitation", `<p>Envoyez ce lien à la personne. Il ne sert qu'une fois.</p><div class="code">${esc(result.link)}</div>${copyButton(result.link)}
    <p class="muted">Elle installe rednet, choisit « J'ai reçu une invitation » et colle ce lien.${values.confirm ? " Elle apparaîtra ensuite ici « en attente » : vous comparerez son code avant de la confirmer." : ""}</p>`);
}

async function giveDialog() {
  const members = otherMembers();
  if (!members.length) return modal("Donner de l'espace", "<p>Il n'y a pas encore d'autre membre.</p>");
  const values = await modal("Donner de l'espace à un membre", `<div class="form">
    <label>À<select name="to">${members.map((m) => `<option value="${m.user}">${esc(m.name)}</option>`).join("")}</select></label>
    <label>Quantité (Go)<input name="gb" type="number" min="1" value="50"></label>
    <p class="muted small">Votre espace : ${size(status.quota?.quota_bytes)}. Vous pourrez le reprendre plus tard.</p></div>`,
  [{ label: "Annuler" }, { label: "Donner", kind: "primary", value: (m) => formValues(m) }]);
  if (!values) return;
  await run(() => call("delegate", { to: values.to, bytes: Math.round(Number(values.gb) * GB) }), "Espace donné").catch(() => {});
  refresh();
}

// ---------- Storage ----------

function renderStorage() {
  const r = registry();
  const node = myNode();
  const disks = status.disks ?? [];
  const myAbsences = r.absences.filter((a) => a.mine);
  const toApprove = isAdmin() ? r.absences.filter((a) => !a.approved && !a.mine) : [];
  const byMember = {};
  for (const n of r.nodes) {
    const k = n.owner_name ?? "?";
    byMember[k] ??= { space: 0, count: 0 };
    byMember[k].space += n.capacity_bytes;
    byMember[k].count += 1;
  }
  $("#page").innerHTML = `
    <h1>Stockage</h1>
    <p class="muted">Chaque membre donne de l'espace sur des ordinateurs souvent allumés. Votre espace utilisable grandit avec ce que vous donnez.</p>
    <h2>Cet ordinateur (${esc(computer.hostname)})</h2>
    ${node ? `
      <div class="card"><div class="row"><div class="stat"><span>Espace donné</span><strong>${size(node.capacity_bytes)}</strong></div>
        <div class="stat"><span>Utilisé pour les autres</span><strong>${size(status.stored_bytes)}</strong></div>
        <div class="stat"><span>Maison</span><strong>${esc(node.domain)}</strong></div></div></div>
      <table><thead><tr><th>Disque</th><th>Espace donné</th><th>Utilisé</th><th></th></tr></thead><tbody>
      ${disks.map((d) => `<tr><td>${d.main ? "Dossier de rednet" : esc(d.path)}</td><td>${size(d.capacity_bytes)}</td><td>${size(d.used_bytes)}</td>
        <td class="actions">${d.main ? `<button class="small" id="resize-main">Modifier</button>` : `<button class="small danger" data-remove-disk="${esc(d.path)}">Retirer</button>`}</td></tr>`).join("")}
      </tbody></table>
      <div class="buttons start"><button id="add-disk">Ajouter un disque…</button><button id="retire" class="danger">Ne plus stocker sur cet ordinateur…</button></div>
      <p class="muted small">Un autre ordinateur, où qu'il soit, peut aussi grossir votre espace : ajoutez-le à votre compte (Appareils et sécurité), puis donnez de l'espace depuis celui-ci.</p>
      <h2>Absences</h2>
      <p class="muted">Vous partez en vacances avec cet ordinateur éteint ? Prévenez le réseau : il ne réparera rien et ne vous pénalisera pas. Jusqu'à 14 jours, c'est automatique ; au-delà, un administrateur doit accepter (60 jours au plus). ${r.tolerated_absences ? `Le réseau accepte actuellement ${r.tolerated_absences} absence${r.tolerated_absences > 1 ? "s" : ""} à la fois.` : "Le réseau n'a pas encore assez d'ordinateurs de stockage pour accepter une absence."}</p>
      ${myAbsences.map((a) => `<div class="notice ${a.approved ? "info" : "warn"}"><span>Absent du ${date(a.from)} au ${date(a.until)}${a.approved ? "" : " — en attente d'un administrateur"}</span>
        <button class="small" data-end="${a.op}">${a.from <= Date.now() ? "Je suis de retour" : "Annuler"}</button></div>`).join("")}
      <button id="away" ${r.tolerated_absences ? "" : "disabled"}>Prévoir une absence…</button>`
    : `<div class="card"><p>Cet ordinateur ne donne pas encore d'espace. Faites-le s'il reste souvent allumé (un PC de salon, un NAS, un serveur) : vos fichiers seront mieux protégés et votre espace grandira.</p>
        <button class="primary" id="serve">Donner de l'espace avec cet ordinateur…</button></div>`}
    ${toApprove.length ? `<h2>Absences à accepter</h2><table><tbody>${toApprove.map((a) => `<tr><td>${esc(a.owner_name)} (${esc(a.domain)})</td><td>du ${date(a.from)} au ${date(a.until)}</td>
      <td class="actions"><button class="small primary" data-approve="${a.op}">Accepter</button></td></tr>`).join("")}</tbody></table>` : ""}
    <h2>Tout le réseau</h2>
    <table><thead><tr><th>Membre</th><th>Espace donné</th><th>Ordinateurs</th></tr></thead><tbody>
    ${Object.entries(byMember).map(([name, c]) => `<tr><td>${esc(name)}</td><td>${size(c.space)}</td><td>${c.count}</td></tr>`).join("")}
    ${r.nodes.length ? "" : `<tr><td colspan="3" class="empty">Personne ne donne encore d'espace.</td></tr>`}</tbody></table>
    ${r.nodes.length ? `<table><thead><tr><th>Ordinateur</th><th>Maison</th><th>Espace</th><th>Disponibilité</th><th>Connexion</th></tr></thead><tbody>
    ${r.nodes.map((n) => `<tr><td>${esc(n.device_name ?? "?")} <span class="muted">(${esc(n.owner_name ?? "?")})</span></td><td>${esc(n.domain)}</td><td>${size(n.capacity_bytes)}</td>
      <td>${n.away_until ? `absent jusqu'au ${date(n.away_until)}` : n.uptime_percent == null ? "en mesure…" : `${n.uptime_percent} %`}</td><td>${linkLabel(n.link)}</td></tr>`).join("")}
    </tbody></table>` : ""}`;
  $("#serve")?.addEventListener("click", serveDialog);
  $("#resize-main")?.addEventListener("click", serveDialog);
  $("#add-disk")?.addEventListener("click", addDiskDialog);
  $("#away")?.addEventListener("click", awayDialog);
  $("#retire")?.addEventListener("click", async () => {
    if (!(await confirmDialog("Ne plus stocker", "Les données que cet ordinateur garde pour les autres seront recopiées ailleurs. Votre espace utilisable diminuera d'autant.", "Arrêter", "danger"))) return;
    await run(() => call("retire_node"), "Cet ordinateur ne stocke plus").catch(() => {});
    refresh();
  });
  for (const b of $$("[data-remove-disk]")) {
    b.onclick = async () => {
      if (!(await confirmDialog("Retirer ce disque", "Ses données sont d'abord recopiées sur les autres disques de cet ordinateur.", "Retirer", "danger"))) return;
      await run(() => call("remove_disk", { path: b.dataset.removeDisk }), "Disque retiré").catch(() => {});
      refresh();
    };
  }
  for (const b of $$("[data-end]")) b.onclick = () => run(() => call("end_absence", { absence: b.dataset.end }), "C'est noté").then(refresh).catch(() => {});
  for (const b of $$("[data-approve]")) b.onclick = () => run(() => call("approve_absence", { absence: b.dataset.approve }), "Absence acceptée").then(refresh).catch(() => {});
}

const sizeField = (name) => `<label>Espace donné<span class="hint">Il reste réservé à rednet sur ce disque.</span>
  <select name="${name}"><option value="100">100 Go</option><option value="250">250 Go</option><option value="500" selected>500 Go</option><option value="1000">1 To</option><option value="2000">2 To</option><option value="4000">4 To</option><option value="custom">Autre…</option></select></label>
  <label class="custom-size" hidden>Quantité (Go)<input name="${name}-custom" type="number" min="1"></label>`;

function wireSize(root, name) {
  const select = $(`[name=${name}]`, root);
  select.onchange = () => { $(".custom-size", root).hidden = select.value !== "custom"; };
}
const sizeValue = (v, name) => Math.round(Number(v[name] === "custom" ? v[`${name}-custom`] : v[name]) * GB);

async function serveDialog() {
  const node = myNode();
  const p = modal("Donner de l'espace", `<div class="form">
    <p>Cet ordinateur gardera des morceaux chiffrés des fichiers des autres membres (illisibles pour vous).</p>
    <label>Votre maison<span class="hint">Un nom pour le lieu où est cet ordinateur. Vos ordinateurs d'une même maison portent le même nom : le réseau ne met pas tout au même endroit.</span>
      <input name="domain" value="${esc(node?.domain ?? `maison-${(me()?.name ?? "").toLowerCase()}`)}"></label>
    ${sizeField("size")}
    <p class="muted small">Idéal : un ordinateur allumé la plupart du temps. S'il s'éteint pour des vacances, prévenez le réseau (Stockage › Absences).</p></div>`,
  [{ label: "Annuler" }, { label: "Donner", kind: "primary", value: async (m) => {
    const v = formValues(m);
    await run(() => call("register_node", { domain: v.domain.trim(), capacity_bytes: sizeValue(v, "size") }), "Merci ! Cet ordinateur donne de l'espace");
  } }]);
  wireSize(lastModal(), "size");
  await p;
  refresh();
}

async function addDiskDialog() {
  const folder = await T.dialog.open({ directory: true, title: "Dossier sur le disque à ajouter" });
  if (!folder) return;
  const p = modal("Ajouter un disque", `<div class="form"><p>Dossier : <strong>${esc(folder)}</strong></p>${sizeField("size")}</div>`,
    [{ label: "Annuler" }, { label: "Ajouter", kind: "primary", value: async (m) => {
      const v = formValues(m);
      await run(() => call("add_disk", { path: folder, capacity_bytes: sizeValue(v, "size") }), "Disque ajouté : votre espace grandit");
    } }]);
  wireSize(lastModal(), "size");
  await p;
  refresh();
}

async function awayDialog() {
  const today = new Date().toISOString().slice(0, 10);
  await modal("Prévoir une absence", `<div class="form"><div class="row">
      <label>Du<input type="date" name="from" value="${today}" min="${today}"></label>
      <label>Au (retour)<input type="date" name="until" min="${today}"></label></div>
    <p class="muted small">Pendant l'absence, cet ordinateur peut rester éteint. Revenu plus tôt ? Cliquez sur « Je suis de retour ».</p></div>`,
  [{ label: "Annuler" }, { label: "Prévenir le réseau", kind: "primary", value: async (m) => {
    const v = formValues(m);
    if (!v.until) { toast("Choisissez la date de retour.", true); throw new Error(); }
    const from = new Date(`${v.from}T00:00`).getTime();
    const until = new Date(`${v.until}T00:00`).getTime();
    const days = Math.ceil((until - from) / DAY);
    await run(() => call("announce_absence", { from: Math.max(from, Date.now()), until }), days > 14 ? "Demande envoyée : un administrateur doit l'accepter" : "Absence enregistrée");
  } }]);
  refresh();
}

// ---------- Devices and security ----------

function renderSecurity() {
  const mine = me();
  $("#page").innerHTML = `
    <h1>Appareils et sécurité</h1>
    <h2>Mes ordinateurs</h2>
    <table><tbody>${(mine?.device_list ?? []).map((d) => `<tr><td>${esc(d.name)}${d.this ? ` <span class="tag">celui-ci</span>` : ""}</td>
      <td class="actions">${d.this ? "" : `<button class="small danger" data-revoke="${d.id}">Retirer…</button>`}</td></tr>`).join("")}</tbody></table>
    <div class="card"><h3>Ajouter un autre ordinateur à mon compte</h3>
      <p>Installez rednet sur l'autre ordinateur, puis choisissez « Ajouter cet ordinateur à mon compte ». Il vous demandera l'adresse ci-dessous et votre phrase de récupération. Il pourra aussi donner de l'espace : votre espace grandit d'autant.</p>
      <div class="code">${esc(status.address)}</div>${copyButton(status.address)}</div>
    <h2>Phrase de récupération</h2>
    <p class="muted">Vos 24 mots sont votre identité. Gardez-les dans un gestionnaire de mots de passe ou sur papier. Ils servent à récupérer vos fichiers si vous perdez tous vos ordinateurs, à ajouter ou retirer un ordinateur, et à supprimer vos anciennes versions.</p>
    <div class="card"><h3>Récupération par des membres de confiance</h3>
      <p class="muted">Confiez un morceau de votre phrase à plusieurs membres : il en faudra plusieurs ensemble pour la reconstituer, aucun ne peut le faire seul.</p>
      <button id="setup-recovery">Configurer…</button></div>
    <div class="card"><h3>Aider un membre qui a perdu sa phrase</h3>
      <p class="muted">Si un membre vous a confié un morceau de sa phrase, donnez-le-lui (de vive voix ou par un moyen sûr).</p>
      <button id="give-share">Afficher le morceau que je garde…</button></div>
    <div class="card"><h3>J'ai perdu ma phrase</h3>
      <p class="muted">Rassemblez les morceaux que vos membres de confiance vous donnent.</p>
      <button id="recover">Reconstituer ma phrase…</button></div>
    <div class="card danger-zone"><h3>Supprimer mes anciennes versions</h3>
      <p class="muted">Libère de l'espace en effaçant tout de suite les anciennes versions de vos fichiers (irréversible).</p>
      <button class="danger" id="purge-versions">Supprimer…</button></div>`;
  for (const b of $$("[data-revoke]")) {
    b.onclick = async () => {
      const words = await askMnemonic("Retirer cet ordinateur", "Il n'aura plus accès à vos fichiers. Utile pour un ordinateur perdu ou volé. Votre phrase de récupération confirme que c'est bien vous.");
      if (!words) return;
      await run(() => call("revoke_device", { device: b.dataset.revoke, mnemonic: words }), "Ordinateur retiré").catch(() => {});
      refresh();
    };
  }
  $("#setup-recovery").onclick = recoveryDialog;
  $("#give-share").onclick = giveShareDialog;
  $("#recover").onclick = recoverDialog;
  $("#purge-versions").onclick = async () => {
    const words = await askMnemonic("Supprimer mes anciennes versions", "Toutes les anciennes versions de vos fichiers seront effacées. Vos fichiers actuels ne changent pas.");
    if (!words) return;
    await run(() => call("purge_versions", { mnemonic: words }), "Anciennes versions supprimées").catch(() => {});
  };
}

async function recoveryDialog() {
  const members = otherMembers();
  if (members.length < 2) return modal("Récupération par des membres", "<p>Il faut au moins deux autres membres dans le réseau.</p>");
  const values = await modal("Récupération par des membres de confiance", `<div class="form">
    <p>Choisissez les membres qui garderont chacun un morceau :</p>
    ${members.map((m) => `<label class="check"><input type="checkbox" name="h-${m.user}" checked> ${esc(m.name)}</label>`).join("")}
    <label>Morceaux nécessaires pour reconstituer<input name="threshold" type="number" min="2" value="2"></label>
    <label>Votre phrase de récupération (24 mots)<textarea name="mnemonic" autocomplete="off" spellcheck="false"></textarea></label></div>`,
  [{ label: "Annuler" }, { label: "Enregistrer", kind: "primary", value: (m) => formValues(m) }]);
  if (!values) return;
  const holders = Object.keys(values).filter((k) => k.startsWith("h-") && values[k]).map((k) => k.slice(2));
  await run(() => call("set_recovery", { threshold: Number(values.threshold), holders, mnemonic: normalizeWords(values.mnemonic) }), "Récupération configurée").catch(() => {});
}

async function giveShareDialog() {
  const members = otherMembers();
  if (!members.length) return modal("Aider un membre", "<p>Il n'y a pas encore d'autre membre.</p>");
  const user = await modal("Aider un membre", `<label>Membre<select name="user">${members.map((m) => `<option value="${m.user}">${esc(m.name)}</option>`).join("")}</select></label>`,
    [{ label: "Annuler" }, { label: "Afficher", kind: "primary", value: (m) => $("[name=user]", m).value }]);
  if (!user || user === true) return;
  const r = await run(() => call("recovery_share", { user })).catch(() => null);
  if (r) await modal("Morceau à transmettre", `<p>Donnez ce morceau à la personne. Elle en a besoin de ${r.threshold} au total.</p><div class="code">${esc(r.share)}</div>${copyButton(r.share)}`);
}

async function recoverDialog() {
  const values = await modal("Reconstituer ma phrase", `<div class="form">
    <label>Morceaux reçus<span class="hint">Un par ligne.</span><textarea name="shares"></textarea></label>
    <label>Nombre de morceaux nécessaires<input name="threshold" type="number" min="2" value="2"></label></div>`,
  [{ label: "Annuler" }, { label: "Reconstituer", kind: "primary", value: (m) => formValues(m) }]);
  if (!values) return;
  const shares = values.shares.split(/\s+/).filter(Boolean);
  const r = await run(() => call("recover", { threshold: Number(values.threshold), shares })).catch(() => null);
  if (r) await modal("Votre phrase de récupération", `<p>Enregistrez-la tout de suite dans votre gestionnaire de mots de passe.</p>${wordsHtml(r.mnemonic)}${copyButton(r.mnemonic)}`);
}

const wordsHtml = (mnemonic) => `<div class="words">${mnemonic.split(" ").map((w) => `<span>${esc(w)}</span>`).join("")}</div>`;

// ---------- Settings ----------

async function renderSettings() {
  const drive = await invoke("drive");
  const s = status.settings ?? {};
  const r = registry();
  const admin = isAdmin();
  const autostart = await invoke("plugin:autostart|is_enabled").catch(() => false);
  const p = r.params;
  $("#page").innerHTML = `
    <h1>Réglages</h1>
    <h2>Disque rednet</h2>
    ${drive.platform === "macos"
      ? `<div class="card"><p>Vos fichiers apparaissent dans le Finder, sous « rednet » dans la barre latérale.</p>
          <p class="muted">S'ils n'y sont pas : Réglages Système › Général › Ouverture et extensions › Fournisseurs de fichiers, puis activez « rednet ».</p>
          <button id="mac-settings">Ouvrir les Réglages Système</button></div>`
      : `<div class="card">${drive.mounted
          ? `<p>Vos fichiers sont dans <strong>${esc(drive.mounted)}</strong>.</p><div class="buttons start"><button id="open-drive">Ouvrir</button><button id="unmount">Désactiver</button></div>`
          : `<form id="mount"><label>Dossier où voir vos fichiers<input name="path" value="${esc(drive.default)}"></label><div class="buttons start"><button class="primary">Activer le disque</button></div></form>`}</div>`}
    <label class="check"><input type="checkbox" id="autostart" ${autostart ? "checked" : ""}> Lancer rednet à l'ouverture de session</label>
    <h2>Mes réglages</h2>
    <form id="mine" class="card">
      <div class="row">
        <label>Cache sur cet ordinateur (Go)<span class="hint">Copie locale des fichiers récents, pour aller plus vite et travailler hors connexion.</span><input name="cache" type="number" min="1" value="${s.cache_bytes ? Math.round(s.cache_bytes / GB) : 10}"></label>
        <label>Garder les anciennes versions (jours)<span class="hint">Au moins ${p.retention_min_days} jours (règle du réseau). Vide : ${p.retention_default_days} jours.</span><input name="retention" type="number" min="${p.retention_min_days}"></label>
      </div>
      <div class="row">
        <label>Envoi max (ko/s)<span class="hint">Vide : sans limite.</span><input name="up" type="number" min="1" value="${s.up_bytes_per_sec ? Math.round(s.up_bytes_per_sec / 1000) : ""}"></label>
        <label>Réception max (ko/s)<input name="down" type="number" min="1" value="${s.down_bytes_per_sec ? Math.round(s.down_bytes_per_sec / 1000) : ""}"></label>
        <label>Sans limite de (heure)<input name="from" type="number" min="0" max="23" value="${s.unlimited_from ?? ""}"></label>
        <label>à (heure)<input name="to" type="number" min="0" max="23" value="${s.unlimited_to ?? ""}"></label>
      </div>
      <div class="buttons"><button class="primary">Enregistrer</button></div>
    </form>
    ${admin ? `<h2>Paramètres du réseau <span class="tag">administrateurs</span></h2>
    <p class="muted">Rendre le réseau moins sûr (moins de redondance, conservation plus courte…) attend ${p.opposition_delay_hours} h, le temps qu'un autre administrateur puisse annuler.</p>
    <form id="params" class="card">
      <div class="row">
        <label>Pannes supportées (% des ordinateurs)<input name="tolerated_loss_percent" type="number" min="1" max="90" value="${p.tolerated_loss_percent}"></label>
        <label>Pannes supportées (au moins)<input name="min_tolerated_losses" type="number" min="1" value="${p.min_tolerated_losses}"></label>
        <label>Disponibilité minimale d'un ordinateur de stockage (%)<input name="reliable_uptime_percent" type="number" min="1" max="100" value="${p.reliable_uptime_percent}"></label>
      </div>
      <div class="row">
        <label>Conservation minimale des versions (jours)<input name="retention_min_days" type="number" min="1" value="${p.retention_min_days}"></label>
        <label>Conservation par défaut (jours)<input name="retention_default_days" type="number" min="1" value="${p.retention_default_days}"></label>
        <label>Taille de l'espace public (Go)<input name="public_space_gb" type="number" min="1" value="${Math.round(p.public_space_max_bytes / GB)}"></label>
      </div>
      <div class="row">
        <label>Délai d'opposition (heures)<input name="opposition_delay_hours" type="number" min="1" value="${p.opposition_delay_hours}"></label>
        <label>Préavis de départ (jours)<input name="notice_days" type="number" min="1" value="${p.notice_days}"></label>
        <label>Ordinateur considéré perdu après (jours)<input name="dead_after_days" type="number" min="1" value="${p.dead_after_days}"></label>
        <label>Données d'un membre parti gardées (jours)<input name="keep_departed_days" type="number" min="1" value="${p.keep_departed_days}"></label>
      </div>
      <div class="buttons"><button class="primary">Enregistrer</button></div>
    </form>
    <h2>Relais <span class="tag">administrateurs</span></h2>
    <div class="card"><p>Quand deux ordinateurs ne peuvent pas se joindre directement, leur trafic (chiffré) passe par un relais. ${r.relays.length ? "Votre réseau utilise ses propres relais." : "Votre réseau utilise les relais publics."}</p>
      <form id="relays"><label>Relais du réseau<span class="hint">Une adresse par ligne, par exemple https://relais.example.org/?token=SECRET. Vide : relais publics.</span><textarea name="relays">${r.relays.map(esc).join("\n")}</textarea></label>
      <div class="buttons"><button class="primary">Enregistrer</button></div></form></div>` : ""}
    <h2>À propos</h2>
    <p class="muted small">Cet ordinateur : ${esc(status.device)}<br>Adresse : ${esc(status.address)}</p>`;
  $("#mac-settings")?.addEventListener("click", () => T.opener.openUrl("x-apple.systempreferences:com.apple.LoginItems-Settings.extension"));
  $("#open-drive")?.addEventListener("click", () => T.opener.openPath(drive.mounted));
  $("#unmount")?.addEventListener("click", async () => { await run(() => invoke("unmount_drive"), "Disque désactivé").catch(() => {}); renderSettings(); });
  $("#mount")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    await run(() => invoke("mount_drive", { path: formValues(e.target).path }), "Disque activé").catch(() => {});
    renderSettings();
  });
  $("#autostart").onchange = (e) => invoke(e.target.checked ? "plugin:autostart|enable" : "plugin:autostart|disable");
  $("#mine").addEventListener("submit", async (e) => {
    e.preventDefault();
    const v = formValues(e.target);
    const n = (x) => (x === "" ? null : Number(x));
    await run(async () => {
      await call("cache_size", { bytes: Math.round(Number(v.cache) * GB) });
      await call("bandwidth", { up_kbps: n(v.up), down_kbps: n(v.down), unlimited_from: n(v.from), unlimited_to: n(v.to) });
      if (v.retention) await call("retention", { days: Number(v.retention) });
    }, "Réglages enregistrés").catch(() => {});
    await refresh();
  });
  $("#params")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const v = formValues(e.target);
    const changes = {};
    for (const [k, x] of Object.entries(v)) if (k !== "public_space_gb") changes[k] = Number(x);
    changes.public_space_max_bytes = Math.round(Number(v.public_space_gb) * GB);
    await run(() => call("update_params", { changes }), "Paramètres envoyés").catch(() => {});
    await refresh();
  });
  $("#relays")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const relays = formValues(e.target).relays.split(/\s+/).filter(Boolean);
    await run(() => call("set_relays", { relays }), "Relais enregistrés").catch(() => {});
    await refresh();
  });
}

// ---------- Journal ----------

// The registry's journal is written in English by the service.
function auditText(what) {
  const rules = [
    [/^registry "(.*)" created$/, (m) => `Réseau « ${m[1]} » créé`],
    [/^"(.*)" joined$/, (m) => `${m[1]} a rejoint le réseau`],
    [/^device "(.*)" added$/, (m) => `Ordinateur « ${m[1]} » ajouté`],
    [/^storage node registered in "(.*)"$/, (m) => `Espace donné (maison « ${m[1]} »)`],
    [/^storage node away for (\d+) days, waiting for an admin$/, (m) => `Absence de ${m[1]} jours demandée`],
    [/^storage node away for (\d+) days$/, (m) => `Absence de ${m[1]} jours annoncée`],
  ];
  for (const [re, f] of rules) { const m = what.match(re); if (m) return f(m); }
  return {
    "absence ended": "Retour d'absence", "admin demoted": "Rôle d'administrateur retiré", "admin demotion requested": "Retrait d'un administrateur demandé",
    "admin granted": "Administrateur nommé", "delegation revoked": "Don d'espace repris", "departure announced": "Départ annoncé", "device revoked": "Ordinateur retiré",
    "exclusion requested": "Exclusion demandée", "invitation created": "Invitation créée", "long absence accepted": "Longue absence acceptée",
    "member confirmed": "Membre confirmé", "member data purged": "Données d'un membre supprimées", "member excluded": "Membre exclu",
    "pending action cancelled": "Action en attente annulée", "profile updated": "Profil modifié", "purge requested": "Suppression de données demandée",
    "quota delegated": "Espace donné à un membre", "sealed message sent": "Message privé envoyé (partage)", "settings changed": "Paramètres modifiés",
    "settings weakened": "Paramètres assouplis", "settings weakening requested": "Assouplissement des paramètres demandé",
    "social recovery configured": "Récupération par des membres configurée", "storage node retired": "Ordinateur de stockage retiré",
  }[what] ?? what;
}

async function renderJournal() {
  const audit = await call("audit").catch(() => []);
  $("#page").innerHTML = `<h1>Journal du réseau</h1>
    <p class="muted">Tout ce qui change dans le réseau (membres, rôles, réglages, stockage) est signé et inscrit ici. Personne ne peut le modifier.</p>
    <table><thead><tr><th>Date</th><th>Par</th><th>Quoi</th></tr></thead><tbody>
    ${audit.slice().reverse().map((a) => `<tr><td>${dateTime(a.time)}</td><td>${esc(a.by)}</td><td>${esc(auditText(a.what))}</td></tr>`).join("")}</tbody></table>`;
}

// ---------- Notifications ----------

const seen = new Set(JSON.parse(localStorage.getItem("seen") ?? "[]"));
let lastShares = 0;

async function notify() {
  const r = registry();
  const items = [];
  for (const p of r.pending.filter((p) => !p.mine)) items.push([`pending-${p.op}`, "Action en attente dans rednet", `${pendingLabel(p)}, effective le ${dateTime(p.effective_at)}`]);
  if (isAdmin()) {
    for (const m of r.members.filter((m) => m.verification_code)) items.push([`confirm-${m.user}`, "Nouveau membre", `${m.name} attend votre confirmation`]);
    for (const a of r.absences.filter((a) => !a.approved && !a.mine)) items.push([`absence-${a.op}`, "Absence à accepter", `${a.owner_name} sera absent jusqu'au ${date(a.until)}`]);
  }
  if (Date.now() - lastShares > 30_000) {
    lastShares = Date.now();
    const shares = await call("shares").catch(() => null);
    for (const s of shares?.received ?? []) items.push([`share-${s.share}`, "Nouveau partage", `${s.from} vous partage « ${s.name} »`]);
  }
  const fresh = items.filter(([key]) => !seen.has(key));
  if (!fresh.length) return;
  for (const [key] of fresh) seen.add(key);
  localStorage.setItem("seen", JSON.stringify([...seen]));
  if (!(await notifyAllowed())) return;
  for (const [, title, body] of fresh.slice(0, 3)) T.notification.sendNotification({ title, body });
}

async function notifyAllowed() {
  const n = T.notification;
  if (await n.isPermissionGranted()) return true;
  return (await n.requestPermission()) === "granted";
}

// Pages asked by Explorer (context menu) or Finder (File Provider actions).
async function openAsked({ page: asked, path }) {
  if (!registry()) return;
  // The network exists: a page asked from Explorer or Finder ends the assistant.
  if (!$("#wizard").hidden) {
    wizard.keepOpen = false;
    $("#wizard").hidden = true;
  }
  const win = T.window?.getCurrentWindow?.();
  if (win) { await win.unminimize().catch(() => {}); await win.show().catch(() => {}); await win.setFocus().catch(() => {}); }
  closeModals();
  const dialogs = { share: shareDialog, versions: versionsDialog, history: historyDialog };
  if (dialogs[asked]) {
    filesDir = path ? parent(path) : "/";
    go("files");
    if (path) dialogs[asked](path);
  } else go(asked);
}

// ---------- Setup assistant ----------

const wizard = { step: 0, choice: null, data: {}, result: null, keepOpen: false };

function showWizard() {
  $("#shell").hidden = true;
  if (!$("#wizard").hidden) return;
  $("#wizard").hidden = false;
  wizardRender();
}

function wizardSteps() {
  if (wizard.choice === "device") return ["welcome", "device", "space", "drive", "done"];
  return ["welcome", "identity", "words", "space", "drive", "done"];
}

function wizardRender() {
  const steps = wizardSteps();
  const name = steps[wizard.step];
  $("#wizard-steps").innerHTML = steps.map((_, i) => `<li class="${i <= wizard.step ? "done" : ""}"></li>`).join("");
  const body = $("#wizard-body");
  ({ welcome: wWelcome, identity: wIdentity, device: wDevice, words: wWords, space: wSpace, drive: wDrive, done: wDone })[name](body);
}

const wNext = () => { wizard.step++; wizardRender(); };
const wBack = () => { wizard.step = Math.max(0, wizard.step - 1); if (wizard.step === 0) wizard.keepOpen = false; wizardRender(); };

function wWelcome(body) {
  body.innerHTML = `<h1>Bienvenue</h1>
    <p>rednet garde vos fichiers en sécurité en les répartissant, chiffrés, entre les ordinateurs de personnes de confiance : famille, amis, association. Chacun donne un peu d'espace ; si un ordinateur tombe en panne, rien n'est perdu.</p>
    <div class="big-choices">
      <button class="big-choice" data-choice="create"><strong>Créer un nouveau réseau</strong><span>Vous êtes le premier ; vous inviterez ensuite vos proches.</span></button>
      <button class="big-choice" data-choice="join"><strong>J'ai reçu une invitation</strong><span>Quelqu'un vous a envoyé un lien qui commence par « rednet: ».</span></button>
      <button class="big-choice" data-choice="device"><strong>Ajouter cet ordinateur à mon compte</strong><span>Vous utilisez déjà rednet sur un autre ordinateur.</span></button>
    </div>`;
  for (const b of $$("[data-choice]", body)) b.onclick = () => { wizard.choice = b.dataset.choice; wizard.keepOpen = true; wNext(); };
}

function wIdentity(body) {
  const create = wizard.choice === "create";
  body.innerHTML = `<h1>${create ? "Votre réseau" : "Rejoindre le réseau"}</h1>
    <form id="w-form">
      ${create ? `<label>Nom du réseau<span class="hint">Par exemple « Famille Martin ».</span><input name="registry" required></label>`
        : `<label>Lien d'invitation<span class="hint">Collez le lien reçu, en entier.</span><textarea name="link" required placeholder="rednet:…"></textarea></label>`}
      <label>Votre prénom<span class="hint">Les autres membres le verront.</span><input name="user" required></label>
      <label>Nom de cet ordinateur<input name="device" required value="${esc(computer.hostname)}"></label>
      <div class="wizard-nav"><button type="button" id="w-back">Retour</button><button class="primary">${create ? "Créer le réseau" : "Rejoindre"}</button></div>
    </form>`;
  $("#w-back").onclick = wBack;
  $("#w-form").onsubmit = async (e) => {
    e.preventDefault();
    const v = formValues(e.target);
    wizard.data = v;
    const result = await run(() => (create
      ? call("create", { registry: v.registry.trim(), user: v.user.trim(), device: v.device.trim() })
      : call("join", { link: v.link.trim(), user: v.user.trim(), device: v.device.trim() }))).catch(() => null);
    if (!result) return;
    wizard.result = result;
    wNext();
  };
}

function wDevice(body) {
  body.innerHTML = `<h1>Ajouter cet ordinateur</h1>
    <p>Sur votre autre ordinateur, ouvrez rednet › Appareils et sécurité, et copiez « l'adresse » affichée.</p>
    <form id="w-form">
      <label>Adresse de votre autre ordinateur<textarea name="peer" required></textarea></label>
      <label>Votre phrase de récupération (24 mots)<span class="hint">Elle prouve que c'est bien votre compte. Elle n'est pas enregistrée sur cet ordinateur.</span><textarea name="mnemonic" required autocomplete="off" spellcheck="false"></textarea></label>
      <label>Nom de cet ordinateur<input name="device" required value="${esc(computer.hostname)}"></label>
      <div class="wizard-nav"><button type="button" id="w-back">Retour</button><button class="primary">Ajouter</button></div>
    </form>`;
  $("#w-back").onclick = wBack;
  $("#w-form").onsubmit = async (e) => {
    e.preventDefault();
    const v = formValues(e.target);
    const ok = await run(() => call("join_device", { peer: v.peer.trim(), mnemonic: normalizeWords(v.mnemonic), device: v.device.trim() }), "Ordinateur ajouté à votre compte").catch(() => null);
    if (ok) wNext();
  };
}

function wWords(body) {
  const words = wizard.result.mnemonic.split(" ");
  const checks = [2 + Math.floor(Math.random() * 5), 9 + Math.floor(Math.random() * 6), 17 + Math.floor(Math.random() * 7)];
  body.innerHTML = `<h1>Votre phrase de récupération</h1>
    <p>Ces 24 mots sont <strong>la clé de votre compte</strong>. Enregistrez-les maintenant dans votre gestionnaire de mots de passe (Bitwarden…) ou écrivez-les sur papier. Sans eux, vous ne pourrez pas récupérer vos fichiers si vous perdez cet ordinateur.</p>
    ${wordsHtml(wizard.result.mnemonic)}
    <div class="buttons start">${copyButton(wizard.result.mnemonic)}</div>
    ${wizard.result.verification_code ? `<div class="notice info"><span>Code de vérification à donner à la personne qui vous a invité (par téléphone par exemple) :</span></div><div class="big-code">${esc(wizard.result.verification_code)}</div>` : ""}
    <h3>Vérification</h3>
    <p class="muted">Pour être sûr que vous l'avez bien notée :</p>
    <form id="w-form"><div class="row">${checks.map((i) => `<label>Mot n° ${i + 1}<input name="w${i}" autocomplete="off" spellcheck="false"></label>`).join("")}</div>
      <div class="wizard-nav"><span></span><button class="primary">C'est noté, continuer</button></div></form>`;
  $("#w-form").onsubmit = (e) => {
    e.preventDefault();
    const v = formValues(e.target);
    const wrong = checks.filter((i) => v[`w${i}`].trim().toLowerCase() !== words[i]);
    if (wrong.length) { toast(`Le mot n° ${wrong[0] + 1} ne correspond pas. Vérifiez votre copie.`, true); return; }
    wNext();
  };
}

function wSpace(body) {
  const name = (wizard.data.user ?? me()?.name ?? "").toLowerCase();
  body.innerHTML = `<h1>Donner de l'espace ?</h1>
    <p>Si cet ordinateur reste <strong>souvent allumé</strong> (PC de salon, NAS, serveur), il peut garder des morceaux chiffrés des fichiers des autres. C'est ce qui protège tout le monde, et votre espace grandit avec ce que vous donnez.</p>
    <p class="muted">Un portable qu'on emporte partout n'est pas idéal : choisissez « Plus tard ». Vous pourrez le faire à tout moment (page Stockage).</p>
    <form id="w-form">
      <label>Votre maison<span class="hint">Le même nom pour tous vos ordinateurs d'un même lieu.</span><input name="domain" value="maison-${esc(name)}"></label>
      ${sizeField("size")}
      <div class="wizard-nav"><button type="button" id="w-later">Plus tard</button><button class="primary">Donner cet espace</button></div>
    </form>`;
  wireSize(body, "size");
  $("#w-later").onclick = wNext;
  $("#w-form").onsubmit = async (e) => {
    e.preventDefault();
    const v = formValues(e.target);
    const ok = await run(() => call("register_node", { domain: v.domain.trim(), capacity_bytes: sizeValue(v, "size") }), "Merci ! Cet ordinateur donne de l'espace").catch(() => null);
    if (ok) wNext();
  };
}

async function wDrive(body) {
  const drive = await invoke("drive");
  if (drive.platform === "macos") {
    body.innerHTML = `<h1>Vos fichiers dans le Finder</h1>
      <p>rednet apparaît dans la barre latérale du Finder. macOS demande une autorisation la première fois :</p>
      <ol><li>Cliquez sur « Ouvrir les Réglages Système ».</li><li>Dans « Fournisseurs de fichiers », activez <strong>rednet</strong>.</li><li>Si macOS demande si rednet peut accéder aux données d'autres apps, répondez « Autoriser ».</li></ol>
      <div class="wizard-nav"><button id="w-settings">Ouvrir les Réglages Système</button><button class="primary" id="w-next">Continuer</button></div>`;
    $("#w-settings").onclick = () => T.opener.openUrl("x-apple.systempreferences:com.apple.LoginItems-Settings.extension");
  } else if (drive.mounted) {
    body.innerHTML = `<h1>Vos fichiers sur cet ordinateur</h1>
      <p>Votre disque rednet est actif : vos fichiers sont dans <strong>${esc(drive.mounted)}</strong>${drive.platform === "windows" ? ", et « rednet » apparaît dans le volet de gauche de l'Explorateur" : ""}.</p>
      <div class="wizard-nav"><span></span><button class="primary" id="w-next">Continuer</button></div>`;
  } else {
    body.innerHTML = `<h1>Vos fichiers sur cet ordinateur</h1>
      <p>Vos fichiers rednet apparaissent comme un dossier normal. Ils ne sont téléchargés que quand vous les ouvrez${drive.platform === "windows" ? " ; l'Explorateur affiche « rednet » dans le volet de gauche" : ""}.</p>
      <label>Dossier<input id="w-path" value="${esc(drive.mounted ?? drive.default)}"></label>
      <div class="wizard-nav"><button id="w-skip">Plus tard</button><button class="primary" id="w-next">Activer</button></div>`;
    $("#w-skip").onclick = wNext;
  }
  $("#w-next").onclick = async () => {
    const path = $("#w-path")?.value;
    if (path) await run(() => invoke("mount_drive", { path }), "Disque rednet activé").catch(() => {});
    wNext();
  };
}

function wDone(body) {
  const creator = wizard.choice === "create";
  const waiting = wizard.result?.verification_code;
  body.innerHTML = `<h1>C'est prêt !</h1>
    <p>${creator ? "Votre réseau est créé. Invitez maintenant vos proches : plus il y a d'ordinateurs qui donnent de l'espace, plus vos fichiers sont en sécurité."
      : waiting ? "Donnez votre code de vérification à la personne qui vous a invité : elle doit vous confirmer avant que tout fonctionne."
      : "Vos fichiers sont maintenant protégés par le réseau."}</p>
    <p class="muted">rednet reste actif dans la barre des tâches, même fenêtre fermée.</p>
    <div class="wizard-nav"><span></span><button class="primary" id="w-finish">${creator ? "Inviter quelqu'un" : "Terminer"}</button></div>`;
  $("#w-finish").onclick = async () => {
    wizard.keepOpen = false;
    $("#wizard").hidden = true;
    await refresh();
    go(creator ? "members" : "home", creator ? "invite" : null);
  };
}

// ---------- Start ----------

for (const b of $$("#nav button")) b.onclick = () => go(b.dataset.page);

(async () => {
  computer = await invoke("computer").catch(() => computer);
  await refresh();
  const asked = await invoke("launch_page").catch(() => null);
  if (asked) openAsked(asked);
  T.event.listen("open-page", (e) => openAsked(e.payload));
  setInterval(refresh, 5000);
  // Finder's actions go through the service: look for them often.
  setInterval(async () => {
    if (!registry()) return;
    const pages = await call("take_ui_requests").catch(() => []);
    for (const p of pages) openAsked(p);
  }, 1500);
})();
