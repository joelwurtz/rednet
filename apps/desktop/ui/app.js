// rednet desktop UI: every action is a request to the daemon, forwarded by
// the Tauri backend (see src-tauri/src/main.rs).
const { invoke } = window.__TAURI__.core;
const $ = (s) => document.querySelector(s);

const call = (request) => invoke("daemon", { request });

function banner(text, ok = false) {
  const b = $("#banner");
  b.textContent = text;
  b.className = ok ? "ok" : "";
  b.hidden = !text;
  if (ok) setTimeout(() => (b.hidden = true), 4000);
}

async function guard(action, success) {
  try {
    const result = await action();
    if (success) banner(success, true);
    return result;
  } catch (e) {
    banner(String(e));
  }
}

// Member statuses, as reported by the daemon (e.g. "Leaving { until: … }").
function statusLabel(raw) {
  const kind = raw.split(" ")[0];
  return { Active: "Actif", Pending: "En attente", Leaving: "Départ annoncé", Left: "Parti", Excluded: "Exclu", Purged: "Supprimé" }[kind] ?? raw;
}

// How a storage node is reached: directly, or through a relay (slower,
// worth a port forward on that node's router).
function linkLabel(link) {
  if (!link) return "pas de connexion ouverte";
  if (link.route === "self") return "cette machine";
  const rtt = link.rtt_ms != null ? ` (${link.rtt_ms} ms)` : "";
  return link.route === "direct" ? `directe${rtt}` : `via relais${rtt}`;
}

function size(bytes) {
  const units = ["o", "Ko", "Mo", "Go", "To"];
  let i = 0;
  while (bytes >= 1024 && i < units.length - 1) { bytes /= 1024; i++; }
  return `${bytes.toFixed(i ? 1 : 0)} ${units[i]}`;
}

function show(tab) {
  document.querySelectorAll("main section").forEach((s) => (s.hidden = s.id !== tab));
  document.querySelectorAll("nav button").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
}

function row(cells, action) {
  const tr = document.createElement("tr");
  for (const c of cells) {
    const td = document.createElement("td");
    td.textContent = c ?? "";
    tr.appendChild(td);
  }
  const td = document.createElement("td");
  if (action) {
    const b = document.createElement("button");
    b.textContent = action.label;
    b.onclick = action.run;
    td.appendChild(b);
  }
  tr.appendChild(td);
  return tr;
}

// Whether the banner currently says the daemon is unreachable.
let daemonDown = false;

async function refresh() {
  let status;
  try {
    status = await call({ cmd: "status" });
  } catch (e) {
    banner(`Le service rednet ne répond pas : ${e}`);
    daemonDown = true;
    return;
  }
  if (daemonDown) {
    banner("");
    daemonDown = false;
  }
  const registry = status.registry;
  $("#no-registry").hidden = !!registry;
  $("#registry-state").hidden = !registry;
  $("#join-forms").hidden = !!registry;
  $("#invite-form").hidden = !registry;
  if (!registry) return;
  $("#registry-name").textContent = registry.name;
  if (status.quota) {
    $("#quota").textContent = size(status.quota.quota_bytes);
    $("#usage").textContent = `${size(status.quota.used_bytes)} utilisés`;
  }
  const r = registry.redundancy;
  $("#redundancy").textContent = r ? `${r.usable_percent} % utile` : "—";
  $("#tolerance").textContent = r ? `${r.tolerated_losses} pannes tolérées${r.degraded ? " (dégradé)" : ""}` : "";
  $("#stored").textContent = size(status.stored_bytes);
  $("#hosted").textContent = `${status.hosted_objects} objets hébergés`;
  $("#single-admin").hidden = !registry.single_admin_warning;

  const members = $("#members tbody");
  members.replaceChildren(
    ...registry.members.map((m) =>
      row(
        [m.name, m.role === "Admin" ? "Admin" : "Membre", statusLabel(m.status) + (m.verification_code ? ` — code ${m.verification_code}` : ""), m.devices.join(", ")],
        m.verification_code
          ? { label: "Confirmer", run: () => guard(() => call({ cmd: "confirm", user: m.user }), "Membre confirmé").then(refresh) }
          : null,
      ),
    ),
  );
  $("#nodes tbody").replaceChildren(
    ...registry.nodes.map((n) =>
      row([n.domain, size(n.capacity_bytes), n.uptime_percent == null ? "en mesure…" : `${n.uptime_percent} %`, linkLabel(n.link)]),
    ),
  );
  $("#pending tbody").replaceChildren(
    ...registry.pending.map((p) =>
      row([p.action, new Date(p.effective_at).toLocaleString()], {
        label: "Annuler",
        run: () => guard(() => call({ cmd: "cancel", op: p.op }), "Action annulée").then(refresh),
      }),
    ),
  );
}

function revealMnemonic(result) {
  $("#mnemonic").hidden = false;
  $("#mnemonic pre").textContent = result.mnemonic;
  if (result.verification_code) {
    $("#code").hidden = false;
    $("#code").textContent = `Code de vérification à communiquer à l'administrateur : ${result.verification_code}`;
  }
}

function form(id, handler) {
  $(id).addEventListener("submit", async (event) => {
    event.preventDefault();
    await handler(Object.fromEntries(new FormData(event.target)), event.target);
    refresh();
  });
}

form("#create", async (f) => {
  const result = await guard(() => call({ cmd: "create", registry: f.registry, user: f.user, device: f.device }), "Registre créé");
  if (result) revealMnemonic(result);
});
form("#join", async (f) => {
  const result = await guard(() => call({ cmd: "join", link: f.link.trim(), user: f.user, device: f.device }), "Demande envoyée");
  if (result) revealMnemonic(result);
});
form("#invite", async (_, el) => {
  const result = await guard(() =>
    call({ cmd: "invite", admin: el.admin.checked, confirm: el.confirm.checked, valid_hours: Number(el.valid_hours.value) }),
  );
  if (result) {
    $("#invite-link").hidden = false;
    $("#invite-link").textContent = result.link;
  }
});
form("#serve", (f) =>
  guard(() => call({ cmd: "register_node", domain: f.domain, capacity_bytes: Number(f.capacity) * 1024 ** 3 }), "Espace enregistré"),
);
form("#bandwidth", (f) => {
  const n = (v) => (v === "" ? null : Number(v));
  return guard(
    () => call({ cmd: "bandwidth", up_kbps: n(f.up), down_kbps: n(f.down), unlimited_from: n(f.from), unlimited_to: n(f.to) }),
    "Bande passante enregistrée",
  );
});
form("#cache", (f) => guard(() => call({ cmd: "cache_size", bytes: Number(f.size) * 1024 ** 3 }), "Cache enregistré"));
form("#retention", (f) => guard(() => call({ cmd: "retention", days: Number(f.days) }), "Rétention enregistrée"));
form("#mount", async (f) => {
  await guard(() => invoke("mount_drive", { path: f.path }), "Disque monté");
  refreshDrive();
});
$("#unmount").onclick = async () => {
  await guard(() => invoke("unmount_drive"), "Disque démonté");
  refreshDrive();
};

async function refreshDrive() {
  const drive = await invoke("drive");
  const mac = drive.platform === "macos";
  $("#mac-drive").hidden = !mac;
  $("#mount").hidden = mac || !!drive.mounted;
  $("#unmount").hidden = mac || !drive.mounted;
  $("#drive-state").hidden = mac;
  $("#drive-state").textContent = drive.mounted ? `Vos fichiers sont dans ${drive.mounted}.` : "Le disque n'est pas monté.";
  $("#mount").path.value ||= drive.default;
}

const autostart = $("#autostart");
invoke("plugin:autostart|is_enabled").then((on) => (autostart.checked = on)).catch(() => {});
autostart.onchange = () => invoke(autostart.checked ? "plugin:autostart|enable" : "plugin:autostart|disable");

document.querySelectorAll("nav button").forEach((b) => (b.onclick = () => show(b.dataset.tab)));
document.querySelectorAll("[data-goto]").forEach((b) => (b.onclick = () => show(b.dataset.goto)));
refresh();
refreshDrive();
setInterval(refresh, 5000);
