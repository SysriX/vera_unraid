/* VERA views (firewalls, users, audit log, WireGuard) – shared by the VERA app and the VERA plugin for MIRA.
 * Needs the host helpers h, leeren, hinweis, versuch, dialog, bestaetigen, feld, haken, eingabe, auswahl,
 * lesenForm, tabelle, marke, punkt, datum, pwFeld (identical in VERA and MIRA) and wireguard.js.
 *
 * veraViews(ctx) – ctx:
 *   api(method, path, data, extra)  path relative to the VERA root, e.g. "/api/firewalls"
 *   link(path)                      URL the browser may open directly (downloads)
 *   shareUrl(token)                 public link for a share token
 *   can(level)                      "read" | "write" | "admin"
 *   rerender()                      redraw the current view
 *   meId                            id of the VERA user (null when used through MIRA)
 */
"use strict";

function veraViews(ctx) {
  const st = { firewalls: [] };
  const loadFirewalls = async () => { st.firewalls = (await ctx.api("GET", "/api/firewalls")).firewalls; return st.firewalls; };

  const wgHost = () => ({
    base: "/api/wg",
    api: ctx.api, link: ctx.link, shareUrl: ctx.shareUrl,
    firewalls: () => st.firewalls.filter(f => f.enabled).map(f => ({ id: f.id, name: f.name })),
    can: ctx.can,
    noFirewall: el => el.append(h("div", { class: "karte leer" }, h("p", {}, "Noch keine OPNsense eingerichtet."),
      ctx.can("admin") ? h("button", { class: "p", onclick: () => firewallDialog() }, "OPNsense hinzufügen") : h("p", {}, "Ein Admin muss die Firewall anlegen."))),
  });

  async function firewallDialog(fw) {
    const n = !fw;
    fw = fw || { enabled: true, verify_tls: false };
    const f = h("div", {},
      h("div", { class: "raster" },
        feld("Name *", eingabe("name", fw.name, { placeholder: "z. B. OPNsense Haus" })),
        feld("Adresse *", eingabe("url", fw.url, { placeholder: "https://<IP_OPNsense>" }), "Weboberfläche der OPNsense; Port nur, wenn nicht 443"),
        feld("API-Key *", eingabe("api_key", "", { type: "password", autocomplete: "off", placeholder: fw.has_api_key ? "•••••• (unverändert)" : "" })),
        feld("API-Secret *", eingabe("api_secret", "", { type: "password", autocomplete: "new-password", placeholder: fw.has_api_secret ? "•••••• (unverändert)" : "" })),
        feld("Standortname", eingabe("site_name", fw.site_name, { placeholder: "z. B. Haus" }), "erscheint in Konfigurationen"),
        feld("Öffentliche Adresse für Geräte", eingabe("endpoint_host", fw.endpoint_host, { placeholder: "vpn.<Domain>" }), "DNS-Name/IP, unter der WireGuard von außen erreichbar ist"),
        feld("Standard: erlaubte Netze für Geräte", eingabe("client_allowed_ips", fw.client_allowed_ips, { placeholder: "192.168.0.0/24, 192.168.10.0/24" })),
        feld("Standard: DNS für Geräte", eingabe("client_dns", fw.client_dns))),
      haken("Zertifikat der OPNsense prüfen", fw.verify_tls, "aus lassen bei selbstsigniertem Zertifikat", "verify_tls").el,
      haken("Aktiv", fw.enabled, null, "enabled").el,
      h("details", {}, h("summary", { class: "klein-t" }, "So legst du den API-Schlüssel an"),
        h("ol", { class: "klein-t" },
          h("li", {}, "OPNsense › System › Zugang › Benutzer: eigenen Benutzer anlegen (z. B. vera-api), Passwort zufällig."),
          h("li", {}, "Rechte: „VPN: WireGuard“ – für Standortverbindungen zusätzlich „Firewall: Rules: API“ und „Firewall: Alias: Edit“ (bzw. „Firewall: Automation“)."),
          h("li", {}, "Beim Benutzer unter „API-Schlüssel“ auf + klicken – die heruntergeladene Datei enthält key und secret."))));
    const buttons = [["Abbrechen", null],
      ["Verbindung testen", async () => {
        const d = lesenForm(f); if (!n) d.id = fw.id;
        const r = await versuch(() => ctx.api("POST", "/api/firewalls/test", d)); hinweis(r.status); return false;
      }],
      ["Speichern", async () => {
        const d = lesenForm(f);
        if (!d.api_key) delete d.api_key; if (!d.api_secret) delete d.api_secret;
        return await versuch(() => n ? ctx.api("POST", "/api/firewalls", d) : ctx.api("PUT", `/api/firewalls/${fw.id}`, d), "Gespeichert");
      }, "p"]];
    if (!n) buttons.unshift(["Entfernen", async () => {
      if (!(await bestaetigen(`„${fw.name}“ aus VERA entfernen? Auf der OPNsense wird nichts gelöscht – nur die Einträge hier.`, "Entfernen"))) return false;
      await versuch(() => ctx.api("DELETE", `/api/firewalls/${fw.id}`), "Entfernt");
    }, "gefahr"]);
    const r = await dialog(n ? "OPNsense hinzufügen" : `OPNsense ${fw.name}`, f, buttons);
    if (r) { await loadFirewalls(); ctx.rerender(); }
  }

  const views = {};

  views.wireguard = { titel: "WireGuard", zeigen: async (main, q) => {
    await loadFirewalls();
    window.WG_HOST = wgHost();
    return wgView(main, q);
  } };

  views.firewalls = { titel: "Firewalls", zeigen: async main => {
    await loadFirewalls();
    const a = ctx.can("admin");
    leeren(main, h("div", { class: "karte" },
      h("h2", {}, "OPNsense-Zugänge", h("span", { class: "rechts" }, a ? h("button", { class: "p klein", onclick: () => firewallDialog() }, "+ OPNsense") : null)),
      h("p", { class: "leise klein-t" }, "Je Firewall: Adresse und API-Schlüssel (System › Zugang › Benutzer › API-Schlüssel). Schlüssel werden verschlüsselt gespeichert und nie wieder angezeigt."),
      tabelle([
        { t: "", w: f => punkt(!f.enabled ? "" : f.status.startsWith("ok") ? "ok" : f.status.startsWith("fehler") ? "bad" : "warn") },
        { t: "Name", w: f => h("div", {}, h("b", {}, f.name), f.site_name && f.site_name !== f.name ? h("div", { class: "leise klein-t" }, f.site_name) : null) },
        { t: "Adresse", w: f => f.url },
        { t: "Endpoint", w: f => f.endpoint_host || marke("fehlt", "warn") },
        { t: "Status", w: f => h("span", { class: "klein-t" }, f.status.replace(/^(ok|fehler): /, "") || "noch nicht geprüft", f.checked_at ? h("div", { class: "leise" }, datum(f.checked_at)) : null) },
        { t: "", w: f => h("button", { class: "klein", onclick: async e => {
          e.stopPropagation();
          try { const r = await ctx.api("POST", `/api/firewalls/${f.id}/test`); hinweis(r.status); } catch (er) { hinweis(er.message, true); }
          ctx.rerender();
        } }, "Prüfen") }],
        st.firewalls, { klick: a ? f => firewallDialog(f) : null, leer: "Noch keine Firewall" })));
  } };

  views.users = { titel: "Benutzer", level: "admin", zeigen: async main => {
    const d = await ctx.api("GET", "/api/users");
    const roles = [["read", "Lesen (nur ansehen, Konfiguration ohne Schlüssel)"], ["write", "Bearbeiten (Geräte anlegen, Konfigurationen ausgeben)"], ["admin", "Admin (Firewalls, Standorte, Benutzer)"]];
    const userDialog = async u => {
      const n = !u; u = u || { role: "read", enabled: true };
      const f = h("div", {}, h("div", { class: "raster" },
        feld("Benutzername", eingabe("username", u.username, { disabled: !n })), feld("Anzeigename", eingabe("display_name", u.display_name)),
        feld("Rolle", auswahl("role", roles, u.role)), pwFeld("password", n ? "Passwort" : "Neues Passwort", n ? "mindestens 12 Zeichen" : "leer = unverändert")),
        haken("Aktiv", u.enabled, null, "enabled").el);
      const kn = [["Abbrechen", null], ["Speichern", async () => {
        const x = lesenForm(f); if (!x.password) delete x.password;
        return await versuch(() => n ? ctx.api("POST", "/api/users", x) : ctx.api("PUT", `/api/users/${u.id}`, x), "Gespeichert");
      }, "p"]];
      if (!n && u.id !== ctx.meId) kn.unshift(["Löschen", async () => {
        if (!(await bestaetigen(`Benutzer ${u.username} löschen?`, "Löschen"))) return false;
        await versuch(() => ctx.api("DELETE", `/api/users/${u.id}`), "Gelöscht");
      }, "gefahr"]);
      if (await dialog(n ? "Neuer Benutzer" : `Benutzer ${u.username}`, f, kn)) ctx.rerender();
    };
    leeren(main, h("div", { class: "karte" },
      h("h2", {}, "Benutzer", h("span", { class: "rechts" }, h("button", { class: "p klein", onclick: () => userDialog() }, "+ Benutzer"))),
      tabelle([{ t: "", w: u => punkt(u.enabled ? "ok" : "") }, { t: "Benutzer", w: u => u.username }, { t: "Name", w: u => u.display_name },
        { t: "Rolle", w: u => marke({ read: "Lesen", write: "Bearbeiten", admin: "Admin" }[u.role]) }, { t: "Zuletzt", w: u => datum(u.last_login) }],
        d.users, { klick: userDialog })));
  } };

  views.tokens = { titel: "Verbundene Apps", level: "admin", zeigen: async main => {
    const d = await ctx.api("GET", "/api/connect/tokens");
    leeren(main, h("div", { class: "karte" },
      h("h2", {}, "Verbundene Apps"),
      h("p", { class: "leise klein-t" }, "Apps wie MIRA, die über einen eigenen API-Schlüssel auf VERA zugreifen. Der Schlüssel entsteht beim Verbinden (Anmeldung mit einem VERA-Admin) – das Passwort wird dabei nicht gespeichert. Widerrufen sperrt den Zugriff sofort."),
      tabelle([{ t: "", w: x => punkt(x.enabled ? "ok" : "") }, { t: "App", w: x => h("b", {}, x.name) },
        { t: "Rolle", w: x => marke({ read: "Lesen", write: "Bearbeiten", admin: "Admin" }[x.role]) },
        { t: "Angelegt", w: x => h("span", { class: "klein-t" }, datum(x.created_at), " · ", x.created_by) },
        { t: "Zuletzt benutzt", w: x => h("span", { class: "klein-t" }, x.last_used ? `${datum(x.last_used)} · ${x.last_ip}` : "–") },
        { t: "", w: x => h("button", { class: "klein gefahr", onclick: async e => {
          e.stopPropagation();
          if (!(await bestaetigen(`Zugriff für „${x.name}“ widerrufen? Die App muss danach neu verbunden werden.`, "Widerrufen"))) return;
          await versuch(() => ctx.api("DELETE", `/api/connect/tokens/${x.id}`), "Widerrufen"); ctx.rerender();
        } }, "Widerrufen") }],
      d.tokens, { leer: "Noch keine App verbunden" })));
  } };

  // ---------------------------------------------------------------- VERA-Connect computers
  const CLIENT_STATE = { pending: ["wartet auf Freigabe", "warn"], approved: ["freigegeben", "ok"], blocked: ["gesperrt", "bad"] };
  const TUNNEL_STATE = { home: ["im Heimnetz (pausiert)", "ok"], up: ["verbunden", "ok"], down: ["keine Verbindung", "bad"], user_off: ["vom Benutzer getrennt", "warn"],
    missing: ["Tunnel fehlt", "bad"], installing: ["wird eingerichtet", "warn"], waiting: ["wartet", "warn"] };

  async function approveDialog(c) {
    await loadFirewalls();
    const fws = st.firewalls.filter(f => f.enabled);
    if (!fws.length) { hinweis("Erst eine OPNsense unter „Firewalls“ anlegen", true); return; }
    const body = h("div", {});
    const fwSel = auswahl("firewall_id", fws.map(f => [f.id, f.name]), c.firewall_id || fws[0].id);
    const mode = auswahl("mode", [["new", "Neuen Zugang für diesen Rechner anlegen (empfohlen)"], ["existing", "Vorhandenen Zugang verwenden"]], "new");
    const draw = async () => {
      const ov = await ctx.api("GET", `/api/wg/${fwSel.value}/overview?status=0`);
      const inst = ov.instances.filter(i => i.role === "clients" && i.present);
      const peers = ov.peers.filter(p => p.kind !== "site");
      const fw = st.firewalls.find(f => f.id === Number(fwSel.value)) || {};
      if (mode.value === "new") {
        leeren(body, h("div", { class: "raster" },
          feld("Instanz", auswahl("instance_id", inst.map(i => [i.id, `${i.name} (${i.tunnel_address})`]), inst[0] && inst[0].id)),
          feld("Name des Zugangs", eingabe("name", c.hostname)),
          feld("Besitzer", eingabe("owner", c.username)),
          feld("Tunnel-IP", eingabe("tunnel_address", "", { placeholder: "leer = nächste freie" })),
          feld("Name des Tunnels in Windows", eingabe("tunnel", c.tunnel || fw.site_name || fw.name || "VERA"), "Buchstaben, Ziffern, - _ . = +; max. 32")));
      } else {
        const ok = peers.filter(p => p.has_private_key);
        leeren(body, h("div", { class: "raster" },
          feld("Zugang", auswahl("peer_id", ok.map(p => [p.id, `${p.name} (${p.tunnel_address})`]), c.peer_id),
            ok.length < peers.length ? `${peers.length - ok.length} Zugänge ohne gespeicherten privaten Schlüssel sind nicht wählbar` : null),
          feld("Name des Tunnels in Windows", eingabe("tunnel", c.tunnel || fw.site_name || fw.name || "VERA"))));
      }
    };
    fwSel.addEventListener("change", draw); mode.addEventListener("change", draw);
    await draw();
    const f = h("div", {},
      h("p", { class: "klein-t" }, h("b", {}, c.hostname), ` · ${c.domain || "keine Domäne"} · angemeldet: ${c.username || "–"} · ${c.os}`),
      h("p", { class: "leise klein-t" }, `Rechner-Kennung ${c.machine_id.slice(0, 16)}… · Geräteschlüssel ${c.key_fingerprint} · zuerst gesehen ${datum(c.first_seen)} von ${c.last_ip}`),
      h("div", { class: "raster" }, feld("OPNsense", fwSel), feld("Zugang", mode)), body);
    const r = await dialog(`${c.hostname || "Rechner"} freigeben`, f, [["Abbrechen", null],
      ["Freigeben", () => versuch(() => ctx.api("POST", `/api/clients/${c.id}/approve`, { ...lesenForm(f), firewall_id: Number(fwSel.value), mode: mode.value }), "Freigegeben – der Rechner holt sich die Konfiguration gleich"), "p"]]);
    if (r) ctx.rerender();
  }

  // ---- device identity ("Geräte-Ausweis"): hardware fingerprint, pinned key, credential signed by VERA
  let fpLabels = {};
  const STORAGE = { dpapi: "DPAPI (Datei, an diesen Rechner gebunden)", tpm: "TPM (nicht exportierbar)", file: "Datei" };
  const MATCH = { same: "gleiche Hardware", partial: "ähnliche Hardware (ein Teil getauscht)", different: "andere Hardware" };

  function idHints(c) {
    const x = [];
    if (c.suggested_id && c.status === "pending") x.push(marke(`${c.match_quality === "same" ? "gleiche" : "ähnliche"} Hardware wie ${c.suggested_name || "#" + c.suggested_id}`, "warn"));
    if (c.pending_key) x.push(marke("neuer Geräteschlüssel wartet", "warn"));
    if (c.key_revoked) x.push(marke("Schlüssel gesperrt", "bad"));
    return x.length ? h("div", { class: "leiste" }, ...x) : null;
  }

  function fpTable(fp, other) {
    const keys = Object.keys(fpLabels).filter(k => (fp || {})[k] || (other || {})[k]);
    if (!keys.length) return h("p", { class: "leise klein-t" }, "Keine Hardware-Werte gemeldet (VERA-Connect vor 1.4).");
    const cols = [{ t: "Merkmal", w: k => fpLabels[k] }, { t: other ? "bisher" : "Wert", w: k => h("code", { class: "klein-t" }, (other || fp)[k] || "–") }];
    if (other) cols.push({ t: "neu", w: k => h("code", { class: "klein-t" + ((fp[k] || "") !== (other[k] || "") ? " rot" : "") }, fp[k] || "–") });
    return tabelle(cols, keys);
  }

  async function replaceDialog(c, all) {
    const targets = (all || []).filter(o => o.id !== c.id && o.status !== "pending");
    if (!targets.length) { hinweis("Es gibt keinen bekannten Rechner zum Umtragen", true); return false; }
    const sel = auswahl("target", targets.map(o => [o.id, `${o.hostname || o.machine_id.slice(0, 12)} (${o.username || "–"})${o.id === c.suggested_id ? " – gleiche Hardware" : ""}`]),
      c.suggested_id || targets[0].id);
    const cmp = h("div", {});
    const draw = () => { const t = targets.find(o => o.id === Number(sel.value)) || {}; leeren(cmp, fpTable(c.fingerprint || {}, t.fingerprint || {})); };
    sel.addEventListener("change", draw); draw();
    const r = await dialog(`${c.hostname || "Rechner"} umtragen`, h("div", {},
      h("p", { class: "klein-t" }, "Der wartende Rechner (neue Hardware oder neu installiertes Windows) übernimmt den gewählten Eintrag: WireGuard-Zugang, Tunnel, Sicherungen und Verlauf bleiben erhalten. Der alte Geräteschlüssel wird gesperrt."),
      feld("Übernimmt den Eintrag von", sel), h("h4", {}, "Hardware-Vergleich"), cmp),
      [["Abbrechen", null], ["Umtragen", () => versuch(() => ctx.api("POST", `/api/clients/${c.id}/replace`, { target: Number(sel.value) }), "Umgetragen – Ausweis ausgestellt"), "p"]]);
    if (r) ctx.rerender();
    return r;
  }

  async function acceptKeyDialog(c) {
    const r = await dialog(`Neuen Geräteschlüssel von ${c.hostname} übernehmen?`, h("div", {},
      h("p", { class: "klein-t" }, `Seit ${datum(c.pending_since)} meldet sich dieser Rechner (gleiche Rechner-Kennung) mit einem neuen Schlüssel ${c.pending_key} – z. B. nach Neuinstallation von VERA-Connect. Bis zur Übernahme gilt weiter der alte Schlüssel ${c.key_fingerprint}.`),
      h("p", { class: "klein-t" }, "Hardware: ", marke(MATCH[c.pending_match] || "unbekannt", c.pending_match === "same" ? "ok" : "warn")),
      fpTable(c.pending_fp || {}, c.fingerprint || {}),
      h("p", { class: "leise klein-t" }, "Übernehmen sperrt den alten Schlüssel und stellt einen neuen Ausweis aus. Ablehnen sperrt den neuen Schlüssel.")),
      [["Abbrechen", null],
       ["Ablehnen", () => versuch(() => ctx.api("POST", `/api/clients/${c.id}/discard_key`), "Neuer Schlüssel abgelehnt"), "gefahr"],
       ["Übernehmen", () => versuch(() => ctx.api("POST", `/api/clients/${c.id}/accept_key`), "Schlüssel übernommen"), "p"]]);
    if (r) ctx.rerender();
    return r;
  }

  const OWN_STATE = { home: ["im Heimnetz (pausiert)", "ok"], up: ["verbunden", "ok"], idle: ["aktiv", "ok"], connecting: ["verbindet", "warn"], down: ["keine Verbindung", "bad"],
    missing: ["fehlt", "bad"], off: ["getrennt", ""] };

  async function profilesBox(c, box) {
    const a = ctx.can("admin");
    let d;
    try { d = await ctx.api("GET", `/api/clients/${c.id}/profiles`); } catch (e) { leeren(box, h("p", { class: "rot klein-t" }, String(e.message || e))); return; }
    const del = async p => {
      if (!(await bestaetigen(`Tunnel-Profil „${p.name}“ aus VERA löschen? Auf dem Rechner bleibt der Tunnel bestehen.`, "Löschen"))) return;
      await versuch(() => ctx.api("DELETE", `/api/clients/${c.id}/profiles/${p.id}`), "Gelöscht");
      profilesBox(c, box);
    };
    leeren(box,
      h("p", { class: "leise klein-t" }, "Tunnel, die VERA-Connect auf diesem Rechner mit „in VERA speichern“ markiert hat (z. B. übernommene WireGuard-Tunnel) – in VERA verschlüsselt abgelegt. Der Rechner kann sie nach einer Neuinstallation zurückholen; ein anderer Rechner nur mit dem Passwort eines VERA-Administrators."),
      tabelle([
        { t: "Name", w: p => h("span", {}, p.name, p.auto ? h("span", { class: "leise klein-t" }, " · automatisch") : null) },
        { t: "Adresse", w: p => h("span", { class: "klein-t" }, p.address || "–") },
        { t: "Gegenstelle", w: p => h("span", { class: "klein-t" }, p.endpoint || "–") },
        { t: "Herkunft", w: p => h("span", { class: "klein-t" }, p.origin || "–") },
        { t: "Stand", w: p => h("span", { class: "klein-t" }, p.updated_local) },
        { t: "", w: p => a ? h("button", { class: "klein gefahr", onclick: e => { e.stopPropagation(); del(p); } }, "Löschen") : "" }],
        d.profiles, { leer: "Keine Tunnel-Profile in VERA" }));
  }

  async function backupsBox(c, box, others) {
    const a = ctx.can("admin");
    let d;
    try { d = await ctx.api("GET", `/api/clients/${c.id}/backups`); } catch (e) { leeren(box, h("p", { class: "rot klein-t" }, String(e.message || e))); return; }
    const copy = async b => {
      const sel = auswahl("target", others.map(o => [o.id, `${o.hostname || o.machine_id.slice(0, 12)} (${o.username || "–"})`]), others[0] && others[0].id);
      const r = await dialog("Sicherung auf anderen Rechner übertragen", h("div", {},
        h("p", { class: "klein-t" }, `Sicherung vom ${b.created_local} (${(b.meta.tunnels || []).join(", ") || "keine eigenen Tunnel"}) bekommt der gewählte Rechner zusätzlich. Wiederherstellen kann er sie nur mit dem Kennwort, das beim Sichern vergeben wurde.`),
        feld("Ziel-Rechner", sel)), [["Abbrechen", null],
        ["Übertragen", () => versuch(() => ctx.api("POST", `/api/clients/${c.id}/backups/${b.id}/copy`, { target: Number(sel.value) }), "Übertragen"), "p"]]);
      if (r) backupsBox(c, box, others);
    };
    const del = async b => {
      if (!(await bestaetigen(`Sicherung vom ${b.created_local} löschen?`, "Löschen"))) return;
      await versuch(() => ctx.api("DELETE", `/api/clients/${c.id}/backups/${b.id}`), "Gelöscht");
      backupsBox(c, box, others);
    };
    leeren(box,
      h("p", { class: "leise klein-t" }, `VERA-Connect sichert eigene Tunnel und Einstellungen verschlüsselt (Kennwort nur auf dem Rechner bekannt). Es bleiben die letzten ${d.keep} Sicherungen je Rechner.`),
      tabelle([
        { t: "Zeitpunkt", w: b => h("span", {}, b.created_local, b.origin ? h("div", { class: "leise klein-t" }, b.origin) : null) },
        { t: "Eigene Tunnel", w: b => (b.meta.tunnels || []).join(", ") || "–" },
        { t: "Version", w: b => h("span", { class: "klein-t" }, b.meta.client_version || "") },
        { t: "Kommentar", w: b => b.meta.comment || "" },
        { t: "Größe", w: b => groesse(b.size) },
        { t: "", w: b => a ? h("span", { class: "leiste" },
          others.length ? h("button", { class: "klein", onclick: e => { e.stopPropagation(); copy(b); } }, "Übertragen …") : null,
          h("button", { class: "klein gefahr", onclick: e => { e.stopPropagation(); del(b); } }, "Löschen")) : "" }],
        d.backups, { leer: "Noch keine Sicherungen" }));
  }

  function clientDetails(c, all) {
    const rep = c.report || {};
    const ts = c.status !== "approved" ? ["–", ""] : TUNNEL_STATE[rep.tunnel_state] || [rep.tunnel_state || "–", ""];
    const a = ctx.can("admin");
    const kn = [["Schließen", null]];
    if (a && c.status !== "approved" && !c.key_revoked) kn.unshift(["Freigeben …", () => { approveDialog(c); return true; }, c.suggested_id ? "" : "p"]);
    if (a && c.status === "pending") kn.unshift(["Umtragen …", () => { replaceDialog(c, all); return true; }, c.suggested_id ? "p" : ""]);
    if (a && c.pending_key) kn.unshift(["Neuen Schlüssel prüfen …", () => { acceptKeyDialog(c); return true; }, "p"]);
    if (a && c.status === "approved") kn.unshift(["Zuordnung ändern …", () => { approveDialog(c); return true; }]);
    if (a && c.status !== "blocked") kn.unshift(["Sperren …", async () => {
      const rev = h("input", { type: "checkbox" });
      const ok = await dialog(`${c.hostname} sperren?`, h("div", {},
        h("p", { class: "klein-t" }, "Der Rechner bekommt keine Konfiguration mehr und entfernt seinen Tunnel."),
        h("label", { class: "klein-t" }, rev, " Geräteschlüssel dauerhaft sperren (Sperrliste) – der Rechner muss VERA-Connect neu anmelden, der neue Schlüssel wird dann übernommen und neu freigegeben")),
        [["Abbrechen", null], ["Sperren", () => versuch(() => ctx.api("POST", `/api/clients/${c.id}/block`, { revoke: rev.checked }), "Gesperrt"), "gefahr"]]);
      if (ok) ctx.rerender();
      return ok;
    }, "gefahr"]);
    if (a) kn.unshift(["Entfernen", async () => {
      if (!(await bestaetigen(`${c.hostname} aus der Liste entfernen? Meldet er sich wieder, steht er erneut zur Freigabe an. Der WireGuard-Zugang bleibt bestehen.`, "Entfernen"))) return false;
      await versuch(() => ctx.api("DELETE", `/api/clients/${c.id}`), "Entfernt"); ctx.rerender();
    }, "gefahr"]);
    const pbox = h("div", {}, h("p", { class: "leise klein-t" }, "Lade …"));
    const bbox = h("div", {}, h("p", { class: "leise klein-t" }, "Lade …"));
    dialog(`Rechner ${c.hostname}`, h("div", {},
      h("div", { class: "raster" },
        feld("Status", h("div", {}, marke(...CLIENT_STATE[c.status]), c.note ? h("div", { class: "klein-t" }, c.note) : null)),
        feld("Tunnel", h("div", {}, marke(...ts), rep.last_handshake ? h("div", { class: "klein-t leise" }, "letzter Handshake " + datum(new Date(rep.last_handshake * 1000).toISOString())) : null)),
        feld("Benutzer", h("div", {}, c.username || "–")), feld("Domäne", h("div", {}, c.domain || "–")),
        feld("Windows", h("div", {}, c.os || "–")), feld("Versionen", h("div", {}, `VERA-Connect ${c.client_version || "?"} · WireGuard ${c.wg_version || "–"}`)),
        feld("WireGuard-Zugang", h("div", {}, c.peer_name || "–", c.tunnel ? ` · Tunnel „${c.tunnel}“` : "")),
        feld("Zuletzt gemeldet", h("div", {}, `${datum(c.last_seen)} · ${c.last_ip}`))),
      rep.rx !== undefined ? h("p", { class: "klein-t leise" }, `Daten: ↓ ${groesse(rep.rx || 0)} · ↑ ${groesse(rep.tx || 0)}`) : null,
      (rep.tunnels || []).length > 1 || (rep.tunnels || []).some(t => t.source !== "vera") ? h("div", {},
        h("h4", {}, "Tunnel auf dem Rechner"),
        tabelle([{ t: "Name", w: t => h("span", {}, t.default ? "★ " : "", t.name) }, { t: "Herkunft", w: t => t.source === "vera" ? "VERA" : "eigener (Import/QR/von Hand)" },
          { t: "Zustand", w: t => t.on ? marke(...(OWN_STATE[t.state] || [t.state, ""])) : marke("getrennt", "") }], rep.tunnels)) : null,
      rep.error ? h("pre", {}, rep.error) : null,
      h("p", { class: "leise klein-t" }, `Kennung ${c.machine_id}` + (c.approved_by ? ` · freigegeben von ${c.approved_by} am ${datum(c.approved_at)}` : "")),
      h("h4", {}, "Geräte-Ausweis"),
      idHints(c),
      h("div", { class: "raster" },
        feld("Geräteschlüssel", h("div", {}, h("code", {}, c.key_fingerprint || "–"), c.key_revoked ? h("div", { class: "rot klein-t" }, "gesperrt") : null)),
        feld("Schlüsselspeicher", h("div", {}, STORAGE[c.key_storage] || c.key_storage || "–")),
        feld("Ausweis", h("div", {}, c.credential_at ? `ausgestellt ${datum(c.credential_at)}` : h("span", { class: "leise" }, "noch keiner (erst nach Freigabe)"))),
        c.pending_key ? feld("Neuer Schlüssel wartet", h("div", {}, h("code", {}, c.pending_key), h("div", { class: "klein-t" }, `seit ${datum(c.pending_since)} · ${MATCH[c.pending_match] || "?"}`))) : null),
      fpTable(c.fingerprint || {}),
      h("h4", {}, `Tunnel-Profile in VERA${c.profiles ? ` (${c.profiles})` : ""}`), pbox,
      h("h4", {}, `Sicherungen von VERA-Connect${c.backups ? ` (${c.backups})` : ""}`), bbox,
      h("h4", {}, "Verlauf"),
      tabelle([{ t: "Zeit", w: x => datum(x.t) }, { t: "Ereignis", w: x => x.e }], c.history.slice(0, 15), { leer: "–" })), kn);
    backupsBox(c, bbox, (all || []).filter(o => o.id !== c.id && o.status === "approved"));
    profilesBox(c, pbox);
  }

  async function installerCard() {
    const i = await ctx.api("GET", "/api/clients/installer/settings");
    const f = h("div", {},
      h("div", { class: "raster" },
        feld("Adresse von VERA *", eingabe("vera_url", i.vera_url || i.suggest_vera_url, { placeholder: "https://vera.<Domain>" }), "so erreichen die Rechner VERA (von außen: nur /client/ nötig)"),
        feld("Update-Server (UMA)", eingabe("update_url", i.update_url, { placeholder: "https://update.<Domain> – leer = keine Selbst-Updates" })),
        feld("UMA-Signaturschlüssel", eingabe("update_key", i.update_key, { placeholder: "optional – UMA › Programme › Signaturschlüssel" }), "leer = wird beim ersten Kontakt gemerkt"),
        feld("UMA-Anmeldeschlüssel", eingabe("uma_enroll_key", i.uma_enroll_key, { placeholder: "optional – uk_… aus UMA" }), "gibt die Rechner in UMA sofort frei; leer = sie warten dort auf Freigabe"),
        feld("Name des Tunnels", eingabe("tunnel", i.tunnel, { placeholder: "optional – sonst aus der Freigabe" }))),
      h("p", { class: "leise klein-t" }, i.enroll_key_set ? "Der Anmelde-Schlüssel wird automatisch mit eingebaut." : "Kein Anmelde-Schlüssel gesetzt – jeder Rechner mit diesem Installer erscheint zur Freigabe."));
    const old = i.base && i.base.version && (i.base.version.split(".").map(Number).reduce((x, n) => x * 1000 + n, 0) < 1001005);
    const base = i.base ? h("span", {}, `Grund-EXE: VERA-Connect ${i.base.version || "?"} · ${groesse(i.base.size)} · ${i.base.origin} · ${datum(i.base.time)}`,
      old ? h("div", { class: "rot" }, "Diese Version kennt eingebaute Einstellungen noch nicht (erst ab 1.1.5) – bitte eine neuere laden.") : null)
      : "Noch keine Grund-EXE – zuerst „Von GitHub laden“ oder eine EXE hochladen.";
    const up = h("input", { type: "file", accept: ".exe", style: { display: "none" }, onchange: async e => {
      if (!e.target.files[0]) return;
      await versuch(() => ctx.api("PUT", "/api/clients/installer/base", e.target.files[0]), "Grund-EXE übernommen"); ctx.rerender();
    } });
    const save = () => ctx.api("PUT", "/api/clients/installer/settings", lesenForm(f));
    return h("div", { class: "karte" },
      h("h2", {}, "Installer mit eingebauten Einstellungen"),
      h("p", { class: "leise klein-t" }, "Erzeugt eine VERA-Connect-Setup.exe, in der Adresse von VERA und Update-Server schon stecken: Doppelklick genügt, keine Fragen, keine Parameter. Parameter wie URL=… haben weiterhin Vorrang."),
      f,
      h("p", { class: "klein-t" }, base),
      h("div", { class: "leiste" },
        h("button", { class: "klein", onclick: async () => { await versuch(() => ctx.api("POST", "/api/clients/installer/refresh"), "Aktuelle Version von GitHub geladen"); ctx.rerender(); } }, "Von GitHub laden"),
        h("button", { class: "klein", onclick: () => up.click() }, "Eigene EXE hochladen"), up,
        h("button", { class: "klein", onclick: async () => { await versuch(save, "Gespeichert"); } }, "Speichern"),
        h("button", { class: "p klein", disabled: !i.base, onclick: async () => {
          await versuch(save);
          const x = h("a", { href: ctx.link("/api/clients/installer"), download: "" }); document.body.append(x); x.click(); x.remove();
        } }, "Installer herunterladen")));
  }

  views.clients = { titel: "Rechner", zeigen: async main => {
    const d = await ctx.api("GET", "/api/clients");
    fpLabels = d.fp_labels || {};
    const a = ctx.can("admin");
    const pending = d.clients.filter(c => c.status === "pending");
    const keyLine = a ? h("div", { class: "leiste" },
      h("span", { class: "klein-t" }, "Anmelde-Schlüssel: ", d.enroll_key ? h("code", {}, d.enroll_key) : h("span", { class: "leise" }, "keiner (jeder Rechner kann sich zur Freigabe melden)")),
      h("button", { class: "klein", onclick: async () => { await versuch(() => ctx.api("PUT", "/api/clients/settings", { enroll_key: "new" }), "Neuer Anmelde-Schlüssel"); ctx.rerender(); } }, d.enroll_key ? "Neu erzeugen" : "Erzeugen"),
      d.enroll_key ? h("button", { class: "klein", onclick: async () => { await versuch(() => ctx.api("PUT", "/api/clients/settings", { enroll_key: "" }), "Anmelde-Schlüssel entfernt"); ctx.rerender(); } }, "Entfernen") : null,
      haken("Benutzer darf den Tunnel trennen", d.allow_disconnect, null, "allow_disconnect").el,
      h("span", { class: "klein-t" }, "Sicherungen je Rechner behalten:"),
      h("input", { type: "number", min: 1, max: 200, value: d.backup_keep || 20, style: { width: "5em" }, onchange: async e => {
        await versuch(() => ctx.api("PUT", "/api/clients/settings", { backup_keep: Number(e.target.value) }), "Gespeichert");
      } })) : null;
    if (keyLine) keyLine.querySelector("input[type=checkbox]").addEventListener("change", async e => {
      await versuch(() => ctx.api("PUT", "/api/clients/settings", { allow_disconnect: e.target.checked }), "Gespeichert");
    });
    const details = c => clientDetails(c, d.clients);
    const cols = [
      { t: "", w: c => punkt(CLIENT_STATE[c.status][1]) },
      { t: "Rechner", w: c => h("div", {}, h("b", {}, c.hostname || c.machine_id.slice(0, 12)), h("div", { class: "leise klein-t" }, c.domain || "")) },
      { t: "Benutzer", w: c => c.username || "–" },
      { t: "Status", w: c => h("div", {}, marke(...CLIENT_STATE[c.status]), c.note ? h("div", { class: "klein-t" }, c.note) : null, idHints(c)) },
      { t: "Tunnel", w: c => c.status === "approved" ? marke(...(TUNNEL_STATE[(c.report || {}).tunnel_state] || ["–", ""])) : "" },
      { t: "Zugang", w: c => c.peer_name || "–" },
      { t: "Versionen", w: c => h("span", { class: "klein-t" }, `${c.client_version || "?"} · WG ${c.wg_version || "–"}`) },
      { t: "Tunnel/Profile/Sicherungen", w: c => h("span", { class: "klein-t" }, `${((c.report || {}).tunnels || []).length || (c.tunnel ? 1 : 0)} · ${c.profiles || 0} · ${c.backups || 0}`) },
      { t: "Zuletzt", w: c => h("span", { class: "klein-t" }, datum(c.last_seen), h("div", { class: "leise" }, c.last_ip)) },
      { t: "", w: c => !a ? "" : h("span", { class: "leiste" },
        c.status === "pending" && c.suggested_id ? h("button", { class: "p klein", onclick: e => { e.stopPropagation(); replaceDialog(c, d.clients); } }, "Umtragen …") : null,
        c.status === "pending" && !c.key_revoked ? h("button", { class: (c.suggested_id ? "" : "p ") + "klein", onclick: e => { e.stopPropagation(); approveDialog(c); } }, "Freigeben") : null,
        c.pending_key ? h("button", { class: "p klein", onclick: e => { e.stopPropagation(); acceptKeyDialog(c); } }, "Neuen Schlüssel prüfen …") : null) }];
    leeren(main,
      pending.length ? h("div", { class: "karte" }, h("h2", {}, `Freizugebende Rechner (${pending.length})`),
        h("p", { class: "leise klein-t" }, "Diese Rechner haben VERA-Connect installiert und warten. Nach der Freigabe holen sie sich ihre WireGuard-Konfiguration und verbinden sich. Erkennt VERA die Hardware eines bekannten Rechners wieder (z. B. Windows neu installiert), steht „gleiche Hardware wie …“ dabei – dann besser „Umtragen“: Zugang, Tunnel und Sicherungen bleiben erhalten. Freigegeben wird nie automatisch."),
        tabelle(cols, pending, { klick: details })) : null,
      h("div", { class: "karte" }, h("h2", {}, "Rechner mit VERA-Connect"),
        h("p", { class: "leise klein-t" }, "Windows-Rechner holen sich ihre Konfiguration selbst, halten den Tunnel aufrecht und aktualisieren WireGuard. Von außen muss nur der Pfad /client/ erreichbar sein."),
        keyLine, tabelle(cols, d.clients.filter(c => c.status !== "pending"), { klick: details, leer: "Noch keine Rechner" })));
    if (a) main.append(await installerCard());
  } };

  // ------------------------------------------------------------------ VPN history (who was connected when, how long, how much)
  const hst = { hours: 24, dev: null };
  const esc = s => String(s ?? "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const dauer = sek => {
    sek = Math.max(0, Math.round(sek || 0));
    const d = Math.floor(sek / 86400), hh = Math.floor(sek % 86400 / 3600), m = Math.floor(sek % 3600 / 60);
    return d ? `${d} T ${hh} h` : hh ? `${hh} h ${m} min` : m ? `${m} min` : `${sek} s`;
  };
  const zeit = (iso, mitTag = true) => {
    const d = new Date(iso);
    return d.toLocaleString("de-DE", mitTag ? { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" } : { hour: "2-digit", minute: "2-digit" });
  };
  const GERAET = x => x.hostname ? `${x.hostname}${x.user ? " · " + x.user : ""}` : "";

  function infoKarte(x) {
    return `<div class="vk-titel">${esc(x.name)}</div>` +
      (x.owner ? `<div><span>Besitzer</span>${esc(x.owner)}</div>` : "") +
      (GERAET(x) ? `<div><span>Rechner</span>${esc(GERAET(x))}</div>` : "") +
      `<div><span>Firewall</span>${esc(x.firewall || "–")}</div>` +
      `<div><span>Von</span>${esc(zeit(x.start))}</div>` +
      `<div><span>Bis</span>${x.active ? '<b class="ok-t">verbunden</b>' : esc(zeit(x.end))}</div>` +
      `<div><span>Dauer</span>${esc(dauer(x.duration))}</div>` +
      `<div><span>Daten</span>↓ ${esc(groesse(x.rx))} · ↑ ${esc(groesse(x.tx))}</div>` +
      (x.last_traffic && !x.active ? `<div><span>letzte Daten</span>${esc(zeit(x.last_traffic))}</div>` : "") +
      (x.endpoint ? `<div><span>von Adresse</span>${esc(x.endpoint)}</div>` : "") +
      (x.reason ? `<div class="vk-grund vk-g-${esc(x.reason.art)}"><b>Ende: ${esc(x.reason.text)}${x.end_final ? "" : " (vorläufig)"}</b><br>${esc(x.reason.info)}</div>` : "");
  }
  const zustand = st => st ? h("span", { class: "vk-zust vk-g-" + (st.art || ""), title: st.info || "" }, st.text) : "–";

  // a box that follows the mouse over an element (data-i = index into items)
  function schwebeKarte(el, items, render) {
    const tip = h("div", { class: "vk-karte" });
    el.style.position = "relative";
    el.append(tip);
    el.addEventListener("mousemove", e => {
      const t = e.target.closest("[data-i]");
      if (!t || !el.contains(t)) { tip.style.display = "none"; return; }
      tip.innerHTML = render(items[Number(t.dataset.i)]);
      tip.style.display = "block";
      const r = el.getBoundingClientRect();
      let x = e.clientX - r.left + 14, y = e.clientY - r.top + 14;
      if (x + tip.offsetWidth > r.width) x = e.clientX - r.left - tip.offsetWidth - 14;
      if (y + tip.offsetHeight > r.height + 40) y = e.clientY - r.top - tip.offsetHeight - 10;
      tip.style.left = Math.max(0, x) + "px";
      tip.style.top = Math.max(0, y) + "px";
    });
    el.addEventListener("mouseleave", () => { tip.style.display = "none"; });
  }

  // line chart: data per step (↓ / ↑) + connected devices (dashed, right axis)
  function linienDiagramm(d) {
    const W = 1000, H = 260, L = 64, R = 40, T = 16, B = 30;
    const s = d.series, n = Math.max(1, s.length - 1);
    const maxB = Math.max(1, ...s.map(p => Math.max(p.rx, p.tx)));
    const maxA = Math.max(1, ...s.map(p => p.active)) <= 4 ? 4 : Math.ceil(Math.max(...s.map(p => p.active)) / 4) * 4;
    const x = i => L + (W - L - R) * i / n, yB = v => T + (H - T - B) * (1 - v / maxB), yA = v => T + (H - T - B) * (1 - v / maxA);
    const pfad = (k, y) => s.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(p[k]).toFixed(1)}`).join("");
    const stufe = s.map((p, i) => `${i ? "H" + x(i).toFixed(1) + "V" : "M" + x(i).toFixed(1) + ","}${yA(p.active).toFixed(1)}`).join("");
    let g = "";
    for (let k = 0; k <= 4; k++) {
      const yy = T + (H - T - B) * k / 4;
      g += `<line x1="${L}" x2="${W - R}" y1="${yy}" y2="${yy}" class="vk-gitter"/>` +
        `<text x="${L - 6}" y="${yy + 4}" text-anchor="end" class="vk-achse">${esc(groesse(maxB * (4 - k) / 4))}</text>` +
        (Number.isInteger(maxA * (4 - k) / 4) ? `<text x="${W - R + 6}" y="${yy + 4}" class="vk-achse">${maxA * (4 - k) / 4}</text>` : "");
    }
    const ticks = 6;
    for (let k = 0; k <= ticks; k++) {
      const i = Math.round(n * k / ticks);
      g += `<text x="${x(i)}" y="${H - 8}" text-anchor="middle" class="vk-achse">${esc(zeit(s[i].t, d.step < 86400 && (d.step >= 3600 || k === 0 || k === ticks)))}</text>`;
    }
    const spalten = s.map((p, i) => `<rect data-i="${i}" x="${(x(i) - (W - L - R) / n / 2).toFixed(1)}" y="${T}" width="${((W - L - R) / n).toFixed(1)}" height="${H - T - B}" class="vk-spalte"/>`).join("");
    const svg = `<svg viewBox="0 0 ${W} ${H}" class="vk-svg">${g}
      <path d="${pfad("rx", yB)}" class="vk-rx"/><path d="${pfad("tx", yB)}" class="vk-tx"/><path d="${stufe}" class="vk-aktiv"/>${spalten}</svg>`;
    const box = h("div", { class: "vk-diagramm" });
    box.innerHTML = svg;
    const je = d.step === 300 ? "je 5 Minuten" : d.step === 3600 ? "je Stunde" : "je Tag";
    schwebeKarte(box, s, p => `<div class="vk-titel">${esc(new Date(p.t).toLocaleString("de-DE", { weekday: "short", day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }))}</div>` +
      `<div><span>↓ empfangen</span>${esc(groesse(p.rx))}</div><div><span>↑ gesendet</span>${esc(groesse(p.tx))}</div>` +
      `<div><span>verbunden</span>${p.active} Gerät${p.active === 1 ? "" : "e"}</div>`);
    return h("div", {}, box, h("div", { class: "vk-legende" },
      h("span", { class: "vk-l-rx" }, `↓ empfangen ${je}`), h("span", { class: "vk-l-tx" }, `↑ gesendet ${je}`),
      h("span", { class: "vk-l-aktiv" }, "verbundene Geräte (rechte Achse)")));
  }

  // timeline: one row per device, a bar per session; hover = info card, click = history of the device
  function zeitstrahl(sessions, devices, von, bis, klick) {
    const W = 1000, L = 210, R = 12, RH = 26, T = 8;
    const a = new Date(von).getTime(), b = new Date(bis).getTime(), span = Math.max(1, b - a);
    const x = t => L + (W - L - R) * Math.min(1, Math.max(0, (t - a) / span));
    const rows = devices.map(dv => `${dv.firewall_id}:${dv.peer_id}`);
    const H = T + rows.length * RH + 24;
    let g = "";
    devices.forEach((dv, r) => {
      const y = T + r * RH;
      g += `<rect x="0" y="${y}" width="${W}" height="${RH}" class="${r % 2 ? "vk-zeile2" : "vk-zeile"}"/>` +
        `<text x="8" y="${y + 17}" class="vk-name" data-dev="${r}">${esc(dv.name.slice(0, 22))}${dv.owner ? `<tspan class="vk-achse"> ${esc(dv.owner.slice(0, 14))}</tspan>` : ""}</text>`;
    });
    sessions.forEach((x_, i) => {
      const r = rows.indexOf(`${x_.firewall_id}:${x_.peer_id}`);
      if (r < 0) return;
      const s0 = new Date(x_.start).getTime(), s1 = x_.end ? new Date(x_.end).getTime() : b;
      const x0 = x(s0), x1 = Math.max(x0 + 3, x(s1));
      g += `<rect data-i="${i}" x="${x0.toFixed(1)}" y="${T + r * RH + 5}" width="${(x1 - x0).toFixed(1)}" height="${RH - 10}" rx="3" class="${x_.active ? "vk-balken-an" : "vk-balken"}"/>`;
    });
    for (let k = 0; k <= 6; k++) {
      const t = a + span * k / 6;
      g += `<line x1="${x(t)}" x2="${x(t)}" y1="${T}" y2="${H - 22}" class="vk-gitter"/>` +
        `<text x="${x(t)}" y="${H - 6}" text-anchor="middle" class="vk-achse">${esc(zeit(new Date(t).toISOString(), span > 86400000 || k === 0))}</text>`;
    }
    const box = h("div", { class: "vk-diagramm" });
    box.innerHTML = `<svg viewBox="0 0 ${W} ${H}" class="vk-svg">${g}</svg>`;
    schwebeKarte(box, sessions, infoKarte);
    box.addEventListener("click", e => {
      const t = e.target.closest("[data-i]"), n = e.target.closest("[data-dev]");
      if (t) { const s = sessions[Number(t.dataset.i)]; klick(s.firewall_id, s.peer_id); }
      else if (n) { const dv = devices[Number(n.dataset.dev)]; klick(dv.firewall_id, dv.peer_id); }
    });
    return box;
  }

  function sitzungsTabelle(sessions, klick, mitGeraet = true) {
    const cols = [
      { t: "", w: x => punkt(x.active ? "ok" : "") },
      mitGeraet ? { t: "Gerät", w: x => h("div", {}, h("b", {}, x.name), x.owner ? h("div", { class: "leise klein-t" }, x.owner) : null) } : null,
      mitGeraet ? { t: "Rechner", w: x => h("span", { class: "klein-t" }, GERAET(x) || "–") } : null,
      { t: "Von", w: x => h("span", { class: "klein-t" }, zeit(x.start)) },
      { t: "Bis", w: x => x.active ? marke("verbunden", "ok") : h("div", {}, h("span", { class: "klein-t" }, zeit(x.end)),
          x.reason ? h("div", { class: "klein-t vk-g-" + x.reason.art, title: x.reason.info }, x.reason.text + (x.end_final ? "" : " (vorläufig)")) : null) },
      { t: "Dauer", w: x => dauer(x.duration) },
      { t: "↓ empfangen", w: x => groesse(x.rx) }, { t: "↑ gesendet", w: x => groesse(x.tx) },
      { t: "von Adresse", w: x => h("span", { class: "klein-t leise" }, x.endpoint || "–") }].filter(Boolean);
    return tabelle(cols, sessions, { klick: klick ? x => klick(x.firewall_id, x.peer_id) : undefined, leer: "Keine Sitzungen" });
  }

  const zahl = (t, w, art = "") => h("div", { class: "vk-zahl " + art }, h("div", { class: "vk-wert" }, w), h("div", { class: "leise klein-t" }, t));

  async function geraetVerlauf(main) {
    const [fw, peer] = hst.dev;
    const d = await ctx.api("GET", `/api/history/device?fw=${fw}&peer=${peer}&days=90`);
    const dv = d.device, tt = d.totals;
    const zurueck = h("button", { class: "klein", onclick: () => { hst.dev = null; ctx.rerender(); } }, "← Übersicht");
    // data per day (last 90 days): stacked bars ↓ / ↑ with hover
    const tage = [], heute = new Date();
    for (let i = 89; i >= 0; i--) {
      const t = new Date(heute.getFullYear(), heute.getMonth(), heute.getDate() - i);
      const k = `${t.getFullYear()}-${String(t.getMonth() + 1).padStart(2, "0")}-${String(t.getDate()).padStart(2, "0")}`;
      tage.push(d.days.find(x => x.day === k) || { day: k, rx: 0, tx: 0, seconds: 0 });
    }
    const W = 1000, H = 180, L = 64, T = 10, B = 24, bw = (W - L - 10) / tage.length;
    const max = Math.max(1, ...tage.map(x => x.rx + x.tx));
    let g = "";
    for (let k = 0; k <= 3; k++) {
      const yy = T + (H - T - B) * k / 3;
      g += `<line x1="${L}" x2="${W - 10}" y1="${yy}" y2="${yy}" class="vk-gitter"/><text x="${L - 6}" y="${yy + 4}" text-anchor="end" class="vk-achse">${esc(groesse(max * (3 - k) / 3))}</text>`;
    }
    tage.forEach((x, i) => {
      const hr = (H - T - B) * x.rx / max, ht = (H - T - B) * x.tx / max, xx = L + i * bw;
      g += `<rect x="${xx + 1}" y="${H - B - hr}" width="${bw - 2}" height="${hr}" class="vk-bar-rx"/>` +
        `<rect x="${xx + 1}" y="${H - B - hr - ht}" width="${bw - 2}" height="${ht}" class="vk-bar-tx"/>` +
        `<rect data-i="${i}" x="${xx}" y="${T}" width="${bw}" height="${H - T - B}" class="vk-spalte"/>`;
      if (i % 15 === 0 || i === tage.length - 1) g += `<text x="${xx + bw / 2}" y="${H - 6}" text-anchor="middle" class="vk-achse">${x.day.slice(8)}.${x.day.slice(5, 7)}.</text>`;
    });
    const balken = h("div", { class: "vk-diagramm" });
    balken.innerHTML = `<svg viewBox="0 0 ${W} ${H}" class="vk-svg">${g}</svg>`;
    schwebeKarte(balken, tage, x => `<div class="vk-titel">${esc(new Date(x.day + "T12:00").toLocaleDateString("de-DE", { weekday: "long", day: "2-digit", month: "2-digit", year: "numeric" }))}</div>` +
      `<div><span>↓ empfangen</span>${esc(groesse(x.rx))}</div><div><span>↑ gesendet</span>${esc(groesse(x.tx))}</div><div><span>verbunden</span>${esc(dauer(x.seconds))}</div>`);
    // last 14 days: one row per day, sessions over 0–24 h
    const tageZeilen = [];
    for (let i = 13; i >= 0; i--) tageZeilen.push(new Date(heute.getFullYear(), heute.getMonth(), heute.getDate() - i));
    const RW = 1000, RL = 90, RH = 22, rH = tageZeilen.length * RH + 24;
    let r = "";
    tageZeilen.forEach((t0, ri) => {
      const a = t0.getTime(), b = a + 86400000, y = ri * RH;
      r += `<rect x="0" y="${y}" width="${RW}" height="${RH}" class="${ri % 2 ? "vk-zeile2" : "vk-zeile"}"/><text x="6" y="${y + 15}" class="vk-achse">${esc(t0.toLocaleDateString("de-DE", { weekday: "short", day: "2-digit", month: "2-digit" }))}</text>`;
      d.sessions.forEach((x, i) => {
        const s0 = new Date(x.start).getTime(), s1 = x.end ? new Date(x.end).getTime() : Date.now();
        if (s1 < a || s0 > b) return;
        const x0 = RL + (RW - RL - 8) * (Math.max(s0, a) - a) / 86400000, x1 = RL + (RW - RL - 8) * (Math.min(s1, b) - a) / 86400000;
        r += `<rect data-i="${i}" x="${x0.toFixed(1)}" y="${y + 4}" width="${Math.max(3, x1 - x0).toFixed(1)}" height="${RH - 8}" rx="3" class="${x.active ? "vk-balken-an" : "vk-balken"}"/>`;
      });
    });
    for (let hh = 0; hh <= 24; hh += 3) {
      const xx = RL + (RW - RL - 8) * hh / 24;
      r += `<line x1="${xx}" x2="${xx}" y1="0" y2="${rH - 20}" class="vk-gitter"/><text x="${xx}" y="${rH - 6}" text-anchor="middle" class="vk-achse">${hh} Uhr</text>`;
    }
    const tagesStrahl = h("div", { class: "vk-diagramm" });
    tagesStrahl.innerHTML = `<svg viewBox="0 0 ${RW} ${rH}" class="vk-svg">${r}</svg>`;
    schwebeKarte(tagesStrahl, d.sessions, infoKarte);
    leeren(main,
      h("div", { class: "karte" },
        h("div", { class: "leiste" }, zurueck, h("h2", { style: { margin: 0 } }, dv.name),
          dv.owner ? h("span", { class: "leise" }, dv.owner) : null,
          dv.hostname ? marke(`VERA-Connect: ${dv.hostname}${dv.user ? " · " + dv.user : ""}`, "") : null,
          h("span", { class: "leise klein-t" }, `${dv.firewall} · ${dv.address || ""} · Keepalive ${dv.keepalive ? dv.keepalive + " s" : "aus"}`)),
        dv.state ? h("div", { class: "vk-jetzt vk-g-" + (dv.state.art || "") }, h("b", {}, "Jetzt: " + dv.state.text),
          dv.state.info ? h("div", { class: "klein-t" }, dv.state.info) : null) : null,
        !dv.keepalive && !dv.hostname ? h("p", { class: "leise klein-t" }, "Ohne Keepalive macht WireGuard nur bei Datenverkehr einen Handshake – ein ruhender Tunnel erscheint hier dann als „nicht verbunden“. Mit Keepalive (z. B. 25 s in der Konfiguration des Geräts) ist er durchgehend sichtbar.") : null,
        h("div", { class: "vk-zahlen" },
          zahl("Sitzungen", tt.sessions), zahl("zusammen verbunden", dauer(tt.seconds)),
          zahl("↓ empfangen", groesse(tt.rx), "vk-z-rx"), zahl("↑ gesendet", groesse(tt.tx), "vk-z-tx"),
          zahl("erste Sitzung", tt.first ? zeit(tt.first) : "–"), zahl("letzte Sitzung", tt.last ? zeit(tt.last) : "–"))),
      h("div", { class: "karte" }, h("h3", {}, "Daten je Tag (90 Tage)"), balken,
        h("div", { class: "vk-legende" }, h("span", { class: "vk-l-rx" }, "↓ empfangen"), h("span", { class: "vk-l-tx" }, "↑ gesendet"))),
      h("div", { class: "karte" }, h("h3", {}, "Wann verbunden (14 Tage)"), tagesStrahl),
      h("div", { class: "karte" }, h("h3", {}, `Alle Sitzungen (${d.sessions.length})`), sitzungsTabelle(d.sessions, null, false)));
  }

  views.history = { titel: "Verlauf", zeigen: async main => {
    if (hst.dev) return geraetVerlauf(main);
    const d = await ctx.api("GET", `/api/history/overview?hours=${hst.hours}`);
    const zu = (fw, peer) => { hst.dev = [fw, peer]; ctx.rerender(); };
    const tt = d.totals;
    const bereich = h("div", { class: "leiste" }, [[24, "24 Stunden"], [168, "7 Tage"], [720, "30 Tage"], [2160, "90 Tage"]].map(([k, t]) =>
      h("button", { class: "klein" + (hst.hours === k ? " p" : ""), onclick: () => { hst.hours = k; ctx.rerender(); } }, t)));
    const fehler = Object.values(d.errors || {});
    const aufbewahrung = ctx.can("admin") ? h("span", { class: "klein-t leise" }, "Aufbewahrung ",
      h("input", { type: "number", min: 7, max: 3650, value: d.keep_days, style: { width: "5em" }, onchange: async e => {
        await versuch(() => ctx.api("PUT", `/api/history/settings?days=${Number(e.target.value)}`), "Gespeichert");
      } }), " Tage") : h("span", { class: "klein-t leise" }, `Aufbewahrung ${d.keep_days} Tage`);
    leeren(main,
      h("div", { class: "karte" },
        h("div", { class: "leiste" }, bereich, h("span", { style: { flex: 1 } }), aufbewahrung),
        h("div", { class: "vk-zahlen" },
          zahl("gerade verbunden", tt.active_now, tt.active_now ? "vk-z-an" : ""), zahl("Geräte im Zeitraum", tt.devices),
          zahl("Sitzungen", tt.sessions), zahl("↓ empfangen", groesse(tt.rx), "vk-z-rx"), zahl("↑ gesendet", groesse(tt.tx), "vk-z-tx")),
        fehler.length ? h("p", { class: "rot klein-t" }, "Firewall nicht erreichbar: " + fehler.join(" · ")) : null,
        h("p", { class: "leise klein-t" }, `VERA fragt jede ${d.sample_every >= 120 ? Math.round(d.sample_every / 60) + ". Minute" : "Minute"} alle Firewalls ab: verbunden heißt frischer Handshake (WireGuard erneuert ihn alle 2 Minuten, solange Verkehr läuft). Daten = Zuwachs der Zähler. ↓ = vom Gerät empfangen, ↑ = zum Gerät gesendet (Sicht der Firewall).`)),
      h("div", { class: "karte" }, h("h3", {}, "Datenverkehr und verbundene Geräte"), linienDiagramm(d)),
      h("div", { class: "karte" }, h("h3", {}, "Wer war wann verbunden"),
        h("p", { class: "leise klein-t" }, "Maus über einen Balken: Sitzung im Detail mit dem Grund, warum sie endete · Klick auf Balken oder Namen: ganzer Verlauf des Geräts"),
        d.devices.length ? zeitstrahl(d.sessions, d.devices, d.from, d.to, zu) : h("p", { class: "leise" }, "Im Zeitraum war niemand verbunden.")),
      h("div", { class: "karte" }, h("h3", {}, "Geräte"),
        tabelle([
          { t: "", w: x => punkt(x.active ? "ok" : "") },
          { t: "Gerät", w: x => h("div", {}, h("b", {}, x.name), x.owner ? h("div", { class: "leise klein-t" }, x.owner) : null) },
          { t: "Rechner", w: x => h("span", { class: "klein-t" }, GERAET(x) || "–") },
          { t: "Zustand", w: x => zustand(x.state) },
          { t: "Sitzungen", w: x => d.sessions.filter(s => s.firewall_id === x.firewall_id && s.peer_id === x.peer_id).length },
          { t: "verbunden", w: x => dauer(d.sessions.filter(s => s.firewall_id === x.firewall_id && s.peer_id === x.peer_id).reduce((a, s) => a + s.duration, 0)) },
          { t: "↓ empfangen", w: x => groesse(x.rx) }, { t: "↑ gesendet", w: x => groesse(x.tx) }],
          d.devices, { klick: x => zu(x.firewall_id, x.peer_id), leer: "Keine Geräte" })),
      h("div", { class: "karte" }, h("h3", {}, "Sitzungen"), sitzungsTabelle(d.sessions.slice().reverse().slice(0, 300), zu)));
  } };

  views.audit = { titel: "Protokoll", level: "write", zeigen: async main => {
    const d = await ctx.api("GET", "/api/audit?limit=500");
    leeren(main, h("div", { class: "karte" }, tabelle([
      { t: "", w: r => punkt(r.ok ? "ok" : "bad") }, { t: "Zeit", w: r => datum(r.time) }, { t: "Benutzer", w: r => r.username },
      { t: "Aktion", w: r => r.action }, { t: "Ziel", w: r => r.target }, { t: "Details", w: r => h("span", { class: "klein-t leise" }, r.details) },
      { t: "IP", w: r => h("span", { class: "klein-t" }, r.ip) }], d.rows, { leer: "Noch keine Einträge" })));
  } };

  return { views, loadFirewalls, firewallDialog, state: st };
}
