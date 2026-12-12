window.HMS = (function () {
  const DAYS = {
    1: "Monday",
    2: "Tuesday",
    3: "Wednesday",
    4: "Thursday",
    5: "Friday",
    6: "Saturday",
    7: "Sunday",
  };

  async function apiFetch(url, options) {
    const opts = Object.assign({ credentials: "same-origin" }, options || {});
    const headers = Object.assign(
      { "X-Requested-With": "XMLHttpRequest" },
      opts.headers || {}
    );
    if (opts.body && !(opts.body instanceof FormData) && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    opts.headers = headers;

    const response = await fetch(url, opts);
    let data = {};
    try {
      data = await response.json();
    } catch {
      data = {};
    }
    if (!response.ok) {
      const err = new Error(data.error || data.message || "Request failed");
      err.status = response.status;
      throw err;
    }
    return data;
  }

  async function requireRole(expectedRole) {
    try {
      const user = await apiFetch("/api/auth/me", { method: "GET" });
      const actualRole = String(user.role_name || user.role || "").toUpperCase();
      if (actualRole !== String(expectedRole).toUpperCase()) {
        window.location.href = "login.html";
        return null;
      }
      return user;
    } catch {
      window.location.href = "login.html";
      return null;
    }
  }

  async function logout() {
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
    } catch {
      // Ignore network errors during logout redirect.
    }
    window.location.href = "login.html";
  }

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [key, val] of Object.entries(attrs)) {
        if (val === undefined || val === null) continue;
        if (key === "className") {
          node.className = val;
        } else if (key.startsWith("on") && typeof val === "function") {
          node.addEventListener(key.slice(2).toLowerCase(), val);
        } else {
          node.setAttribute(key, String(val));
        }
      }
    }
    for (const child of children) {
      if (child === undefined || child === null) continue;
      if (typeof child === "string" || typeof child === "number") {
        node.appendChild(document.createTextNode(String(child)));
      } else {
        node.appendChild(child);
      }
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function setMessage(node, text, isOk) {
    node.textContent = text || "";
    node.classList.toggle("ok", Boolean(isOk));
  }

  function statusBadge(status) {
    const s = String(status || "").toUpperCase();
    let cls = "badge";
    if (["CONFIRMED", "COMPLETED", "PAID", "SUCCESS", "ACTIVE", "AVAILABLE"].includes(s)) {
      cls += " ok";
    } else if (["SCHEDULED", "PARTIALLY_PAID", "PENDING"].includes(s)) {
      cls += " warn";
    } else if (["CANCELLED", "NO_SHOW", "VOID", "INACTIVE", "UNAVAILABLE", "UNPAID", "FAILED"].includes(s)) {
      cls += " danger";
    }
    return el("span", { className: cls }, s);
  }

  function initTabs(containerSelector) {
    const root = document.querySelector(containerSelector || "main");
    if (!root) return;
    const buttons = root.querySelectorAll(".tab-btn");
    const panels = root.querySelectorAll(".panel");
    buttons.forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.getAttribute("data-tab");
        buttons.forEach((b) => b.classList.toggle("active", b === btn));
        panels.forEach((p) => p.classList.toggle("active", p.id === target));
      });
    });
  }

  function fmtTime(t) {
    return String(t || "").slice(0, 5);
  }

  function dayName(day) {
    return DAYS[Number(day)] || String(day);
  }

  return {
    apiFetch,
    requireRole,
    logout,
    el,
    clear,
    setMessage,
    statusBadge,
    initTabs,
    fmtTime,
    dayName,
  };
})();
