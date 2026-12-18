const state = {
  step: 1,
  provider: "openai",
  providers: [],
  user: null,
  timer: 0,
};

const $ = (id) => document.getElementById(id);

function playBoot() {
  const boot = $("boot");
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (reduce) {
    boot.classList.add("in");
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    requestAnimationFrame(() => boot.classList.add("in"));
    window.setTimeout(resolve, 720);
  });
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    credentials: "same-origin",
    ...options,
    headers: {
      "content-type": "application/json",
      ...(options.headers || {}),
    },
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || response.statusText);
  return data;
}

function show(id) {
  for (const node of ["boot", "setup", "login", "app"]) $(node).hidden = node !== id;
}

function has(cap) {
  return Boolean(state.user && state.user.capabilities && state.user.capabilities.includes(cap));
}

function enter(user) {
  state.user = user;
  $("who").textContent = user.name || user.email;
  $("userInitial").textContent = (user.name || user.email || "S").trim().charAt(0).toUpperCase();
  $("attach-form").hidden = !has("attach_service");
  $("ai-form").hidden = !has("manage_ai");
  $("user-form").hidden = !has("manage_users");
  $("token-form").hidden = !has("manage_users");
  document.querySelector('[data-panel="users"]').hidden = !has("manage_users");
  show("app");
  loadMonitor();
}

async function boot() {
  await playBoot();
  const status = await api("/api/setup-status");
  if (status.needs_setup) {
    state.providers = await api("/api/providers");
    renderProviders();
    show("setup");
    return;
  }
  try {
    const me = await api("/api/me");
    enter(me.user);
  } catch {
    show("login");
  }
}

function renderProviders() {
  const root = $("providers");
  root.replaceChildren();
  state.providers.forEach((provider) => {
    const button = document.createElement("button");
    button.type = "button";
    button.setAttribute("role", "radio");
    button.dataset.id = provider.id;
    button.setAttribute("aria-checked", provider.id === state.provider ? "true" : "false");
    button.textContent = provider.name;
    button.addEventListener("click", () => selectProvider(provider));
    root.append(button);
  });
  const current = state.providers.find((provider) => provider.id === state.provider) || state.providers[0];
  if (current) selectProvider(current);
}

function selectProvider(provider) {
  state.provider = provider.id;
  const form = $("setup-form");
  form.model.value = provider.default_model || "";
  form.base_url.value = provider.default_base_url || "";
  form.api_key.required = Boolean(provider.needs_key);
  for (const button of $("providers").querySelectorAll("button")) {
    button.setAttribute("aria-checked", button.dataset.id === provider.id ? "true" : "false");
  }
}

function setStep(step) {
  state.step = step;
  $("step-label").textContent = `0${step} / 04`;
  const ledes = [
    "Create the administrator. This account grants every capability.",
    "Pick a provider. The key is encrypted on this machine and is not shown again.",
    "Point the proxy at a backend. You can skip this and attach one later.",
    "Watch a git checkout. New commits raise an alert. Scans stay manual.",
  ];
  $("step-lede").textContent = ledes[step - 1];
  for (const section of $("setup-form").querySelectorAll("section")) {
    section.hidden = Number(section.dataset.step) !== step;
  }
  $("back").hidden = step === 1;
  $("next").textContent = step === 4 ? "Install" : "Continue";
}

$("back").addEventListener("click", () => {
  $("setup-error").textContent = "";
  if (state.step > 1) setStep(state.step - 1);
});

$("next").addEventListener("click", async () => {
  const form = $("setup-form");
  const error = $("setup-error");
  error.textContent = "";
  const section = form.querySelector(`section[data-step="${state.step}"]`);
  const fields = [...section.querySelectorAll("input")];
  if (fields.some((field) => !field.checkValidity())) {
    form.reportValidity();
    return;
  }
  if (state.step < 4) {
    setStep(state.step + 1);
    return;
  }
  $("next").disabled = true;
  try {
    const data = await api("/api/setup", {
      method: "POST",
      body: JSON.stringify({
        email: form.email.value,
        name: form.name.value,
        password: form.password.value,
        provider: state.provider,
        model: form.model.value,
        base_url: form.base_url.value,
        api_key: form.api_key.value,
        upstream: form.upstream.value,
        service_name: form.service_name.value,
        repo_path: form.repo_path.value,
      }),
    });
    enter(data.user);
  } catch (err) {
    error.textContent = err.message;
  } finally {
    $("next").disabled = false;
  }
});

$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const error = $("login-error");
  error.textContent = "";
  try {
    const data = await api("/api/login", {
      method: "POST",
      body: JSON.stringify({ email: form.email.value, password: form.password.value }),
    });
    enter(data.user);
  } catch (err) {
    error.textContent = err.message;
  }
});

$("logout").addEventListener("click", async () => {
  window.clearInterval(state.timer);
  await api("/api/logout", { method: "POST" }).catch(() => {});
  state.user = null;
  show("login");
});

const TITLES = {
  monitor: "Monitor",
  alerts: "Alerts",
  investigations: "Investigations",
  findings: "Findings",
  users: "Team",
};

for (const button of document.querySelectorAll(".nav-item")) {
  button.addEventListener("click", (event) => {
    event.preventDefault();
    for (const item of document.querySelectorAll(".nav-item")) item.classList.toggle("active", item === button);
    const name = button.dataset.panel;
    $("topbarTitle").textContent = TITLES[name] || "Symbiote";
    for (const panel of document.querySelectorAll(".panel")) panel.hidden = panel.id !== `panel-${name}`;
    if (name === "monitor") loadMonitor();
    if (name === "alerts") loadAlerts();
    if (name === "investigations") loadInvestigations();
    if (name === "findings") loadFindings();
    if (name === "users") loadUsers();
  });
}

function item(title, meta, tags, actions) {
  const node = document.createElement("article");
  node.className = "item";
  const head = document.createElement("header");
  const strong = document.createElement("strong");
  strong.textContent = title;
  head.append(strong);
  const tagRow = document.createElement("span");
  tagRow.className = "tag " + (tags[0] || "");
  tagRow.textContent = tags.filter(Boolean).join(" · ");
  head.append(tagRow);
  node.append(head);
  if (meta) {
    const p = document.createElement("p");
    p.className = "hint";
    p.textContent = meta;
    node.append(p);
  }
  if (actions) node.append(actions);
  return node;
}

function button(label, action) {
  const node = document.createElement("button");
  node.type = "button";
  node.className = "btn-sm";
  node.textContent = label;
  node.addEventListener("click", action);
  return node;
}

async function loadMonitor() {
  window.clearInterval(state.timer);
  const draw = async () => {
    const services = await api("/api/services").catch(() => []);
    const events = await api("/api/events").catch(() => []);
    const serviceRoot = $("services");
    serviceRoot.replaceChildren();
    if (!services.length) serviceRoot.append(item("No backend attached", "The proxy answers 503 until one is attached.", ["alert"]));
    for (const service of services) {
      const health = service.last_ok == null ? "unchecked" : service.last_ok ? "ok" : "failure";
      const actions = document.createElement("div");
      actions.className = "actions";
      if (has("approve_patch")) {
        actions.append(button(service.auto_apply ? "Auto-apply on" : "Auto-apply off", async () => {
          await api(`/api/services/${encodeURIComponent(service.name)}/auto-apply`, {
            method: "POST",
            body: JSON.stringify({ enabled: !service.auto_apply }),
          });
          draw();
        }));
      }
      if (has("scan") && service.repo_path) {
        actions.append(button("Scan repo", async () => {
          await api("/api/scans", { method: "POST", body: JSON.stringify({ service: service.name }) });
          loadFindings();
        }));
      }
      serviceRoot.append(item(
        service.name,
        `${service.upstream}${service.repo_path ? " · " + service.repo_path : ""}`,
        [health, service.proxied ? "proxied" : ""],
        actions.childElementCount ? actions : null,
      ));
    }
    const timeline = $("timeline");
    timeline.replaceChildren();
    if (!events.length) timeline.append(item("Quiet", "No requests recorded yet.", ["ok"]));
    for (const event of events.slice(0, 40)) {
      const actions = document.createElement("div");
      actions.className = "actions";
      if (has("investigate") && (event.mark === "block" || event.mark === "failure")) {
        actions.append(button("Investigate", () => investigate(event.id)));
      }
      timeline.append(item(
        `${event.method} ${event.path}`,
        `${event.service} · ${event.occurred_at}`,
        [event.mark, event.rule || ""],
        actions.childElementCount ? actions : null,
      ));
    }
  };
  await draw();
  state.timer = window.setInterval(draw, 4000);
}

async function loadAlerts() {
  const alerts = await api("/api/alerts").catch(() => []);
  const root = $("alerts");
  root.replaceChildren();
  if (!alerts.length) root.append(item("No alerts", "Blocks, failures, and new commits show up here.", ["ok"]));
  for (const alert of alerts) {
    const actions = document.createElement("div");
    actions.className = "actions";
    if (has("scan") && (alert.rule === "new_commit" || alert.rule === "new_surface")) {
      actions.append(button("Scan", async () => {
        await api("/api/scans", { method: "POST", body: JSON.stringify({ alert_id: alert.id }) });
        loadFindings();
      }));
    }
    if (has("scan") || has("investigate") || has("manage_users") || has("approve_patch") || has("attach_service") || has("manage_ai")) {
      if (alert.status === "open") {
        actions.append(button("Acknowledge", () => setAlert(alert.id, "acknowledged")));
        actions.append(button("Resolve", () => setAlert(alert.id, "resolved")));
      }
    }
    root.append(item(alert.message, `${alert.service} · ${alert.status}`, [alert.severity, alert.rule], actions.childElementCount ? actions : null));
  }
}

async function setAlert(id, status) {
  await api(`/api/alerts/${encodeURIComponent(id)}/status`, {
    method: "POST",
    body: JSON.stringify({ status }),
  });
  loadAlerts();
}

async function investigate(eventId) {
  await api("/api/investigations", { method: "POST", body: JSON.stringify({ event_id: eventId }) });
  document.querySelector('[data-panel="investigations"]').click();
}

async function loadInvestigations() {
  const rows = await api("/api/investigations").catch(() => []);
  const root = $("investigations");
  root.replaceChildren();
  if (!rows.length) root.append(item("No investigations", "Mark a blocked request or a failure, then start one.", ["ok"]));
  for (const row of rows) {
    root.append(item(`${row.provider} · ${row.model}`, row.reply, ["alert"]));
  }
}

async function loadFindings() {
  const data = await api("/api/findings").catch(() => ({ findings: [], proposals: [] }));
  const findings = $("findings");
  findings.replaceChildren();
  if (!data.findings.length) findings.append(item("No findings", "A scan compares lockfiles with OSV. It does not send attack traffic.", ["ok"]));
  for (const finding of data.findings) {
    findings.append(item(
      `${finding.osv_id} · ${finding.package}`,
      `${finding.installed_version} → ${finding.fixed_version || "no fix listed"} · ${finding.repo_path}`,
      [finding.severity],
    ));
  }
  const patches = $("patches");
  patches.replaceChildren();
  if (!data.proposals.length) patches.append(item("No proposals", "A fix is a lockfile pin. Application source is not rewritten.", ["ok"]));
  for (const proposal of data.proposals) {
    const actions = document.createElement("div");
    actions.className = "actions";
    if (has("approve_patch") && proposal.status === "proposed") {
      actions.append(button("Apply", async () => {
        await api(`/api/patches/${encodeURIComponent(proposal.id)}/apply`, { method: "POST" });
        loadFindings();
      }));
      actions.append(button("Reject", async () => {
        await api(`/api/patches/${encodeURIComponent(proposal.id)}/reject`, { method: "POST" });
        loadFindings();
      }));
    }
    patches.append(item(
      `${proposal.package} ${proposal.from_version} → ${proposal.to_version}`,
      proposal.note || proposal.lockfile,
      [proposal.status],
      actions.childElementCount ? actions : null,
    ));
  }
}

async function loadUsers() {
  if (!has("manage_users")) return;
  const users = await api("/api/users");
  const root = $("users");
  root.replaceChildren();
  for (const user of users) {
    const actions = document.createElement("div");
    actions.className = "actions";
    actions.append(button("Operator", () => grant(user.email, "operator")));
    actions.append(button("Viewer", () => grant(user.email, "viewer")));
    root.append(item(user.email, user.capabilities.join(", "), [user.active ? "ok" : "failure"], actions));
  }
}

async function grant(email, preset) {
  await api(`/api/users/${encodeURIComponent(email)}/capabilities`, {
    method: "POST",
    body: JSON.stringify({ preset }),
  });
  loadUsers();
}

$("attach-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const error = form.querySelector(".error");
  error.textContent = "";
  try {
    await api("/api/services", {
      method: "POST",
      body: JSON.stringify({ name: form.name.value, upstream: form.upstream.value, repo: form.repo.value }),
    });
    form.reset();
    loadMonitor();
  } catch (err) {
    error.textContent = err.message;
  }
});

$("ai-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const error = form.querySelector(".error");
  error.textContent = "";
  try {
    await api("/api/ai", {
      method: "POST",
      body: JSON.stringify({
        provider: form.provider.value,
        model: form.model.value,
        base_url: form.base_url.value,
        api_key: form.api_key.value,
      }),
    });
    form.api_key.value = "";
  } catch (err) {
    error.textContent = err.message;
  }
});

$("user-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const error = form.querySelector(".error");
  error.textContent = "";
  try {
    await api("/api/users", {
      method: "POST",
      body: JSON.stringify({
        name: form.name.value,
        email: form.email.value,
        password: form.password.value,
        preset: form.preset.value,
      }),
    });
    form.reset();
    loadUsers();
  } catch (err) {
    error.textContent = err.message;
  }
});

$("token-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const error = form.querySelector(".error");
  error.textContent = "";
  $("token-out").textContent = "";
  try {
    const data = await api("/api/mcp-tokens", {
      method: "POST",
      body: JSON.stringify({ email: form.email.value }),
    });
    $("token-out").textContent = data.token;
  } catch (err) {
    error.textContent = err.message;
  }
});

document.documentElement.setAttribute("data-theme", localStorage.getItem("theme_preset") || "dark");
for (const button of document.querySelectorAll(".theme-btn")) {
  button.addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("theme_preset", next);
  });
}

setStep(1);
boot().catch((err) => {
  $("boot-status").textContent = err.message;
});
