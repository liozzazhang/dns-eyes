/**
 * dns-eyes portal — client-side auth and utilities.
 *
 * Uses Alpine.js for reactive state and HTMX for server-driven updates.
 * JWT stored in localStorage so sessions persist across tabs.
 * Token expiry is enforced server-side via JWT exp claim.
 */

const AUTH_KEY = "dns_eyes_token";
const AUTH_ROLE_KEY = "dns_eyes_role";
const PERMISSIONS_KEY = "dns_eyes_permissions";
const GRID_SNAPSHOT_KEY = "dns_eyes_grid_snapshot_id";

const Portal = {
  getToken() {
    return localStorage.getItem(AUTH_KEY);
  },

  getRole() {
    return localStorage.getItem(AUTH_ROLE_KEY) || "viewer";
  },

  setAuth(token, role) {
    localStorage.setItem(AUTH_KEY, token);
    localStorage.setItem(AUTH_ROLE_KEY, role);
    // Permissions belong to the previous identity — drop them so the nav is
    // rebuilt from the new session's grants.
    this.clearPermissions();
    // Reset the redirect-debounce so a fresh session can detect 401
    // again later.  Without this, a logout-then-login flow within the
    // same page-load would never redirect on the next 401.
    this._redirecting = false;
  },

  clearAuth() {
    localStorage.removeItem(AUTH_KEY);
    localStorage.removeItem(AUTH_ROLE_KEY);
    this._permissions = null;
    // Wipe per-tab session state on logout/session-expiry so the next
    // login starts from a known-clean slate.  Otherwise stale UI
    // bookkeeping (sidebar tree expand state, scroll position, etc.)
    // from the previous, now-invalid, session can resurface and
    // corrupt the freshly-logged-in page render.  We only touch keys
    // we own (``dns_eyes_*`` and ``dns-eyes:*``) — never wholesale
    // ``sessionStorage.clear()`` which could clobber other apps on
    // the same origin.
    try {
      const keys = [];
      for (let i = 0; i < sessionStorage.length; i++) {
        const k = sessionStorage.key(i);
        if (k && (k.startsWith("dns_eyes_") || k.startsWith("dns-eyes:"))) {
          keys.push(k);
        }
      }
      keys.forEach(k => sessionStorage.removeItem(k));
    } catch (_) { /* noop */ }
  },

  getGridSnapshotId() {
    try {
      const url = new URL(window.location.href);
      return url.searchParams.get("snapshot_id") || localStorage.getItem(GRID_SNAPSHOT_KEY) || "";
    } catch (_) {
      return localStorage.getItem(GRID_SNAPSHOT_KEY) || "";
    }
  },

  setGridSnapshotId(snapshotId, { updateUrl = true } = {}) {
    if (snapshotId) localStorage.setItem(GRID_SNAPSHOT_KEY, snapshotId);
    else localStorage.removeItem(GRID_SNAPSHOT_KEY);

    if (updateUrl) {
      const url = new URL(window.location.href);
      if (snapshotId) url.searchParams.set("snapshot_id", snapshotId);
      else url.searchParams.delete("snapshot_id");
      window.history.replaceState({}, "", url.toString());
    }
  },

  withGridSnapshot(path, snapshotId = null) {
    const sid = snapshotId !== null ? snapshotId : this.getGridSnapshotId();
    if (!sid) return path;
    const url = new URL(path, window.location.origin);
    url.searchParams.set("snapshot_id", sid);
    return url.origin === window.location.origin
      ? `${url.pathname}${url.search}${url.hash}`
      : url.toString();
  },

  rewriteGridLinks(root = document, snapshotId = null) {
    const sid = snapshotId !== null ? snapshotId : this.getGridSnapshotId();
    root.querySelectorAll('a[href^="/portal/grid"]').forEach((a) => {
      const rawHref = a.getAttribute("href");
      if (!rawHref) return;
      a.setAttribute("href", this.withGridSnapshot(rawHref, sid));
    });
  },

  isLoggedIn() {
    // Treat a token as "not logged in" if it's missing, malformed, or
    // its ``exp`` claim has already passed.  Without the local exp
    // check, every page load of a stale session would optimistically
    // render the layout, kick off N parallel ``apiFetch`` calls that
    // each receive 401, and trigger N concurrent redirect-to-login
    // attempts — a known race that occasionally leaves the page in a
    // half-mounted state where overlays / loading flags never resolve.
    const t = this.getToken();
    if (!t) return false;
    try {
      const parts = t.split(".");
      if (parts.length !== 3) {
        this.clearAuth();
        return false;
      }
      // base64url-decode the payload (handle the URL-safe alphabet).
      const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
      const payload = JSON.parse(atob(b64));
      if (typeof payload.exp === "number" && payload.exp * 1000 < Date.now()) {
        this.clearAuth();
        return false;
      }
    } catch (_) {
      // Malformed token → drop it; force a clean re-login.
      this.clearAuth();
      return false;
    }
    return true;
  },

  isAdmin() {
    return this.getRole() === "admin";
  },

  isOperator() {
    return this.getRole() === "operator";
  },

  canManageJobs() {
    // Falls back to the legacy global role when permissions haven't been
    // fetched yet (first page load of a session): Alpine evaluates x-if
    // synchronously during init, and hiding every action button until an
    // async fetch lands would look like a broken page.
    if (this._permissions) return this.can("jobs", "admin");
    return this.isLoggedIn() && (this.isAdmin() || this.isOperator());
  },

  // ── Per-module permissions ──────────────────────────────────────────
  // Cached per page load (sessionStorage) so nav rendering doesn't wait on
  // a round trip on every navigation. This only drives what the UI *shows*;
  // every request is still authorized server-side, so a stale cache can
  // never grant access — at worst it shows a link that then 403s.
  _permissions: null,
  _permissionsPromise: null,

  async loadPermissions({ force = false } = {}) {
    if (!force) {
      if (this._permissions) return this._permissions;
      if (this._permissionsPromise) return this._permissionsPromise;
      try {
        const cached = sessionStorage.getItem(PERMISSIONS_KEY);
        if (cached) {
          this._permissions = JSON.parse(cached);
          return this._permissions;
        }
      } catch (_) { /* fall through to fetch */ }
    }
    this._permissionsPromise = (async () => {
      const resp = await this.apiFetch("/api/auth/permissions");
      if (!resp || !resp.ok) return null;
      const data = await resp.json();
      this._permissions = data;
      try {
        sessionStorage.setItem(PERMISSIONS_KEY, JSON.stringify(data));
      } catch (_) { /* private mode / quota — cache is optional */ }
      return data;
    })();
    try {
      return await this._permissionsPromise;
    } finally {
      this._permissionsPromise = null;
    }
  },

  /** Synchronous check against whatever is cached. Call after loadPermissions(). */
  can(module, level = "readonly") {
    const perms = this._permissions;
    if (!perms || !perms.modules) return false;
    const ranks = { none: 0, readonly: 1, admin: 2 };
    return (ranks[perms.modules[module]] || 0) >= (ranks[level] || 0);
  },

  /** Like `can(module, "admin")`, but falls back to the legacy global role
   *  while permissions are still unknown — see canManageJobs(). Intended for
   *  Alpine `x-show` on write controls, which the server also enforces. */
  canAdmin(module) {
    if (this._permissions) return this.can(module, "admin");
    return this.isLoggedIn() && this.isAdmin();
  },

  async landingPath() {
    const perms = await this.loadPermissions({ force: true });
    return perms ? perms.landing_path : null;
  },

  clearPermissions() {
    this._permissions = null;
    try {
      sessionStorage.removeItem(PERMISSIONS_KEY);
    } catch (_) { /* noop */ }
  },

  /** Populate the in-memory cache from sessionStorage, synchronously.
   *
   * Runs at script load so `can()` is usable inside Alpine `x-if` on the
   * very first evaluation, before any fetch resolves.
   */
  hydratePermissions() {
    try {
      const cached = sessionStorage.getItem(PERMISSIONS_KEY);
      if (cached) this._permissions = JSON.parse(cached);
    } catch (_) { /* stale or unavailable cache — refetched below */ }
  },

  /** Client-side page guard. The server enforces the same rule; this only
   *  avoids rendering a page the user cannot use. */
  async requireModule(module, level = "admin", fallback = "/portal/") {
    const perms = await this.loadPermissions({ force: true });
    if (perms && this.can(module, level)) return true;
    if (!perms) return true;  // permissions unavailable — let the server decide
    window.location.href = fallback;
    return false;
  },

  loginRequired: true,

  // Set when a 401 has already triggered a navigation to the login
  // page.  Subsequent 401s during the same page lifetime no-op so we
  // don't pile up location.href assignments and rendering work for a
  // page we're abandoning anyway.
  _redirecting: false,

  async apiFetch(path, options = {}) {
    const token = this.getToken();
    const headers = {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    };
    if (token) {
      headers["Authorization"] = "Bearer " + token;
    }
    let resp;
    try {
      resp = await fetch(path, { ...options, headers });
    } catch (e) {
      // Network error after navigation has already started, or genuine
      // offline — return null so callers fall through their error path
      // instead of crashing in their `.ok` / `.json()` chain.
      return null;
    }
    if (resp.status === 401 && this.loginRequired) {
      // Debounce: only the first 401 triggers the redirect.  Without
      // this, parallel fetches (sidebar tree + page x-init + etc.)
      // each call ``window.location.href`` and clearAuth, racing with
      // each other and with in-flight async work that may set Alpine
      // ``loading`` / ``show*`` flags after the page has already been
      // told to navigate.
      if (!this._redirecting) {
        this._redirecting = true;
        this.clearAuth();
        window.location.href = "/portal/login";
      }
      return null;
    }
    return resp;
  },

  async fetchAllGridMembers(snapshotId = null, pageSize = 5000) {
    const items = [];
    let offset = 0;
    while (true) {
      const path = this.withGridSnapshot(
        `/api/grid/members?limit=${pageSize}&offset=${offset}`,
        snapshotId,
      );
      const resp = await this.apiFetch(path);
      if (!resp || !resp.ok) break;
      const batch = await resp.json();
      if (!Array.isArray(batch) || batch.length === 0) break;
      items.push(...batch);
      if (batch.length < pageSize) break;
      offset += pageSize;
    }
    return items;
  },

  toast(message, type = "info") {
    let container = document.getElementById("toast-container");
    if (!container) {
      container = document.createElement("div");
      container.id = "toast-container";
      container.className = "toast-container";
      document.body.appendChild(container);
    }
    const el = document.createElement("div");
    el.className = "toast " + type;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => { el.remove(); }, 4000);
  },

  // Persistent syncing toast — returns a dismiss() function.
  // Call dismiss() when the operation completes (before showing the result toast).
  syncToast(message) {
    let container = document.getElementById("toast-container");
    if (!container) {
      container = document.createElement("div");
      container.id = "toast-container";
      container.className = "toast-container";
      document.body.appendChild(container);
    }
    const el = document.createElement("div");
    el.className = "toast syncing";
    el.innerHTML =
      `<span class="toast-spin"></span><span>${message}</span>`;
    container.appendChild(el);
    return () => { el.remove(); };
  },

  _scopeLabel(scope) {
    return { all: "Full Grid", members: "Members", licenses: "Licenses",
             zones: "Zones", nsgroups: "NS Groups" }[scope] || scope;
  },

  formatDate(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    return d.toLocaleString("en-US", {
      year: "numeric", month: "short", day: "numeric",
      hour: "2-digit", minute: "2-digit", timeZoneName: "short",
    });
  },

  formatRelative(iso) {
    if (!iso) return "—";
    const diff = Date.now() - new Date(iso).getTime();
    const absDiff = Math.abs(diff);
    const future = diff < 0;
    const mins = Math.floor(absDiff / 60000);
    if (mins < 1) return future ? "< 1m" : "just now";
    if (mins < 60) return future ? "in " + mins + "m" : mins + "m ago";
    const hrs = Math.floor(mins / 60);
    if (hrs < 24) return future ? "in " + hrs + "h" : hrs + "h ago";
    const days = Math.floor(hrs / 24);
    return future ? "in " + days + "d" : days + "d ago";
  },

  /** Lightweight YAML syntax highlighter — returns an HTML string.
   *  Works line-by-line; preserves comments and user formatting.
   *  Requires the caller to render via x-html / innerHTML into a <pre>. */
  yamlHighlight(text) {
    if (!text) return "";
    const esc = s => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    return text.split("\n").map(line => {
      const e = esc(line);
      // Full-line comment
      if (/^\s*#/.test(line)) return `<span class="hl-cmt">${e}</span>`;
      // key: value
      const km = line.match(/^(\s*)([\w\-\.\/]+)(\s*:\s*)(.*)$/);
      if (km) {
        const [, indent, key, sep, val] = km;
        let vh = esc(val);
        if (val.trim() !== "") {
          if (/^\s*#/.test(val))
            vh = `<span class="hl-cmt">${esc(val)}</span>`;
          else if (/^(true|false|yes|no|null|~)(\s*#.*)?$/i.test(val.trim()))
            vh = `<span class="hl-bool">${esc(val)}</span>`;
          else if (/^-?[\d]+(\.\d+)?(\s*#.*)?$/.test(val.trim()))
            vh = `<span class="hl-num">${esc(val)}</span>`;
          else
            vh = `<span class="hl-str">${esc(val)}</span>`;
        }
        return `${esc(indent)}<span class="hl-key">${esc(key)}</span>${esc(sep)}${vh}`;
      }
      // List item  — "  - value"
      const lm = line.match(/^(\s*)(- )(.*)$/);
      if (lm) return `${esc(lm[1])}<span class="hl-dash">- </span>${esc(lm[3])}`;
      return e;
    }).join("\n");
  },

  /**
   * Lightweight styled confirmation dialog. Returns Promise<boolean>.
   * Usage: if (await Portal.confirmDialog('Delete this?')) { ... }
   */
  confirmDialog(message, opts = {}) {
    const {
      title = 'Confirm action',
      confirmText = 'Delete',
      confirmClass = 'btn-danger',
      cancelText = 'Cancel',
    } = opts;
    return new Promise(resolve => {
      const overlay = document.createElement('div');
      overlay.style.cssText = 'position:fixed;inset:0;z-index:9999;background:rgba(0,0,0,0.65);display:flex;align-items:center;justify-content:center;';
      overlay.innerHTML = `
        <div style="background:var(--bg-card);border:1px solid var(--border);border-radius:8px;width:400px;max-width:92vw;overflow:hidden;box-shadow:0 8px 32px rgba(0,0,0,0.55);">
          <div style="padding:14px 20px;border-bottom:1px solid var(--border);font-weight:700;font-size:0.95rem;">${title}</div>
          <div style="padding:16px 20px;font-size:0.88rem;color:var(--text-muted);line-height:1.55;">${message}</div>
          <div style="padding:12px 20px;display:flex;justify-content:flex-end;gap:8px;border-top:1px solid var(--border);">
            <button class="btn btn-sm" id="_cdl_cancel">${cancelText}</button>
            <button class="btn btn-sm ${confirmClass}" id="_cdl_confirm">${confirmText}</button>
          </div>
        </div>`;
      document.body.appendChild(overlay);
      const cleanup = result => { document.body.removeChild(overlay); resolve(result); };
      overlay.querySelector('#_cdl_cancel').addEventListener('click', () => cleanup(false));
      overlay.querySelector('#_cdl_confirm').addEventListener('click', () => cleanup(true));
      overlay.addEventListener('click', e => { if (e.target === overlay) cleanup(false); });
      setTimeout(() => overlay.querySelector('#_cdl_confirm').focus(), 50);
    });
  },

  // ── CSV Export ───────────────────────────────────────────────────
  // fields: [{key, label, get?: (row) => string}]
  // rows:   array of plain objects
  csvExport(filename, fields, rows) {
    const esc = v => {
      if (v === null || v === undefined) return '';
      const s = String(v);
      return '"' + s.replace(/"/g, '""') + '"';
    };
    const header = fields.map(f => esc(f.label)).join(',');
    const lines = rows.map(row =>
      fields.map(f => {
        const raw = typeof f.get === 'function' ? f.get(row) : (row[f.key] ?? '');
        if (Array.isArray(raw)) return esc(raw.join('; '));
        return esc(raw);
      }).join(',')
    );
    const csv = '\uFEFF' + [header, ...lines].join('\r\n'); // BOM for Excel
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = Object.assign(document.createElement('a'), { href: url, download: filename });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 200);
  },

  // ── Export modal mixin (spread into Alpine.js components) ────────
  // NOTE: Getters are intentionally plain methods here — JS spread ({...obj})
  // evaluates getters once at init time, destroying reactivity.  Alpine.js
  // requires the binding template to call them as functions: exportNoneSelected()
  exportMixin() {
    return {
      exportOpen: false,
      exportFields: [],
      _exportRows: [],
      exportFilename: 'grid-export.csv',
      _exporting: false,

      openExport(filename, fields, rows) {
        this.exportFilename = filename;
        // Shallow-copy each field so Alpine.js tracks the selected property reactively
        this.exportFields = fields.map(f => ({ key: f.key, label: f.label, get: f.get, selected: true }));
        this._exportRows = rows;
        this.exportOpen = true;
      },

      doExport() {
        const active = this.exportFields.filter(f => f.selected);
        if (!active.length) { Portal.toast('Select at least one field.', 'warning'); return; }
        this._exporting = true;
        try {
          Portal.csvExport(this.exportFilename, active, this._exportRows);
          Portal.toast(`CSV downloaded: ${this._exportRows.length} rows, ${active.length} fields`, 'success');
          this.exportOpen = false;
        } catch (e) {
          Portal.toast('Export failed: ' + e.message, 'error');
        } finally {
          this._exporting = false;
        }
      },

      exportToggleAll(val) {
        // Reassign to new array so Alpine.js detects the change
        this.exportFields = this.exportFields.map(f => ({ ...f, selected: val }));
      },

      // Plain methods (not getters) — called as exportSelectedCount() in templates
      exportSelectedCount() { return (this.exportFields || []).filter(f => f.selected).length; },
      exportNoneSelected()  { return (this.exportFields || []).every(f => !f.selected); },
    };
  },

  gridSnapshotMixin() {
    return {
      snapshots: [],
      selectedSnapshotId: "",
      _syncingSection: null,

      async syncSection(scope) {
        if (this._syncingSection) return;
        this._syncingSection = scope;
        const dismiss = Portal.syncToast(`Syncing ${Portal._scopeLabel(scope)}…`);
        try {
          const resp = await Portal.apiFetch(
            `/api/grid/sync?scope=${encodeURIComponent(scope)}`,
            { method: "POST" },
          );
          dismiss();
          if (resp && resp.ok) {
            const data = await resp.json();
            Portal.toast(data.detail || `${Portal._scopeLabel(scope)} sync complete`, "success");
            if (typeof this.load === "function") await this.load();
          } else {
            let msg = "no response";
            if (resp) {
              try {
                const err = await resp.json();
                msg = err.detail || JSON.stringify(err);
              } catch {
                msg = await resp.text().catch(() => `HTTP ${resp.status}`);
              }
            }
            Portal.toast(`Sync failed: ${msg}`, "error");
          }
        } catch (e) {
          dismiss();
          Portal.toast(`Sync error: ${e.message}`, "error");
        } finally {
          this._syncingSection = null;
        }
      },

      async initSnapshotPicker() {
        const resp = await Portal.apiFetch("/api/grid/snapshots?limit=50");
        if (resp && resp.ok) {
          this.snapshots = await resp.json();
        } else {
          this.snapshots = [];
        }

        const requested = Portal.getGridSnapshotId();
        const hasRequested = requested && this.snapshots.some(s => s.snapshot_id === requested);
        this.selectedSnapshotId = hasRequested ? requested : (this.snapshots[0]?.snapshot_id || "");
        Portal.setGridSnapshotId(this.selectedSnapshotId, { updateUrl: !!this.selectedSnapshotId });
        setTimeout(() => Portal.rewriteGridLinks(document, this.selectedSnapshotId), 0);
      },

      async changeSnapshot(snapshotId = null) {
        this.selectedSnapshotId = snapshotId ?? this.selectedSnapshotId;
        Portal.setGridSnapshotId(this.selectedSnapshotId, { updateUrl: true });
        if (typeof this.load === "function") await this.load();
        setTimeout(() => Portal.rewriteGridLinks(document, this.selectedSnapshotId), 0);
      },

      gridApi(path) {
        return Portal.withGridSnapshot(path, this.selectedSnapshotId);
      },

      snapshotLabel(s) {
        if (!s) return "—";
        const rel = Portal.formatRelative(s.collected_at);
        const ver = s.source_version ? ` · ${s.source_version}` : "";
        return `${s.snapshot_id} · ${rel}${ver}`;
      },
    };
  },
};

// Before any page script runs, so `Portal.can()` answers synchronously from
// the previous page load's cache.
Portal.hydratePermissions();

document.addEventListener("DOMContentLoaded", () => {
  document.addEventListener("htmx:configRequest", (evt) => {
    const token = Portal.getToken();
    if (token) {
      evt.detail.headers["Authorization"] = "Bearer " + token;
    }
  });
});

/* Shared health tooltip helpers (used on overview & dcs pages) */
function _esc(s) { const d = document.createElement("div"); d.textContent = s; return d.innerHTML; }

function _buildHealthTipHtml(dc) {
  const skip = new Set(["run_id", "run_status", "run_at", "source", "error"]);
  const details = dc._details || {};
  const entries = Object.entries(details).filter(([k]) => !skip.has(k));
  if (!entries.length) return "";
  const failed = entries.filter(([, v]) => v !== "success");
  const passed = entries.filter(([, v]) => v === "success");
  let h = '<div class="ht-summary"><span class="ht-ok">' + dc._checks_passed + ' passed</span>';
  if (failed.length) h += '<span class="ht-fail">' + failed.length + ' failed</span>';
  h += '</div>';
  if (failed.length) {
    h += '<div class="ht-header">Failed Checks</div>';
    for (const [k, v] of failed) h += '<div class="ht-row"><span class="ht-check">' + _esc(k) + '</span><span class="ht-fail">' + _esc(String(v)) + '</span></div>';
  }
  if (!failed.length && passed.length) {
    h += '<div style="margin-top:6px;" class="ht-header">All Checks Passed</div>';
  }
  h += '<a class="ht-link" href="/portal/check-results">View all check results →</a>';
  return h;
}

let _tipHideTimer = null;

function showHealthTip(ev, dc) {
  const tip = document.getElementById("health-tip");
  if (!tip) return;
  if (_tipHideTimer) { clearTimeout(_tipHideTimer); _tipHideTimer = null; }
  const html = _buildHealthTipHtml(dc);
  if (!html) { tip.style.display = "none"; return; }
  tip.innerHTML = html;
  tip.style.display = "block";
  const rect = ev.currentTarget.getBoundingClientRect();
  let top = rect.top - tip.offsetHeight - 6;
  if (top < 8) top = rect.bottom + 6;
  let left = rect.left;
  if (left + 360 > window.innerWidth) left = window.innerWidth - 370;
  if (left < 8) left = 8;
  tip.style.top = top + "px";
  tip.style.left = left + "px";
}

function hideHealthTip() {
  if (_tipHideTimer) clearTimeout(_tipHideTimer);
  _tipHideTimer = setTimeout(() => {
    const tip = document.getElementById("health-tip");
    if (tip) tip.style.display = "none";
    _tipHideTimer = null;
  }, 150);
}

document.addEventListener("DOMContentLoaded", () => {
  const tip = document.getElementById("health-tip");
  if (tip) {
    tip.addEventListener("mouseenter", () => {
      if (_tipHideTimer) { clearTimeout(_tipHideTimer); _tipHideTimer = null; }
    });
    tip.addEventListener("mouseleave", () => { hideHealthTip(); });
  }
});
