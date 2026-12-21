/**
 * SecureLink.js v1.1
 * A lightweight script to enforce link policies in HTML5 and XHTML emails.
 * Developed by Email 5.
 *
 * Covers:
 *  HTML <a> elements:
 *    - Allows http:, https:, mailto:, tel: and same-document fragments
 *    - Enforces target="_blank" and rel="noopener noreferrer" on web links
 *    - Restores managed attributes when the link changes
 *    - Resolves relative paths only against a client-supplied base
 *
 *  Runtime protection:
 *    - MutationObserver watches new nodes and link attribute changes
 *    - Audit log exposed on window.SecureLink.blocked
 *    - Optional notifications to the immediate parent at an exact HTTPS origin
 *    - The email client controls the sandbox and external navigation
 */

(function () {
    "use strict";

    // -------------------------------------------------------------------------
    // Configuration
    // -------------------------------------------------------------------------

    // Set these values in the trusted viewer, never from the email.
    const CONFIG = {
        parentOrigin: "",
        relativeBase: "",
        maxLogEntries: 100,
    };

    const ALLOWED_SCHEMES = ["http:", "https:", "mailto:", "tel:"];
    const UNSAFE_SCHEMES  = ["javascript:", "data:", "file:"];
    const HTML = "http://www.w3.org/1999/xhtml";
    const installed = Symbol.for("email5.SecureLink.installed");
    if (window.SecureLink && window.SecureLink[installed]) return;

    // -------------------------------------------------------------------------
    // Public API / audit log
    // -------------------------------------------------------------------------

    const blocked = [];
    const limit = Number.isSafeInteger(CONFIG.maxLogEntries) && CONFIG.maxLogEntries >= 0
        ? CONFIG.maxLogEntries : 100;
    let parentOrigin = "";
    if (window.parent !== window && CONFIG.parentOrigin) {
        try {
            const parent = new URL(CONFIG.parentOrigin);
            if (parent.protocol === "https:" && parent.origin === CONFIG.parentOrigin) {
                parentOrigin = parent.origin;
            }
        } catch (_) { /* Invalid origins disable notifications. */ }
    }

    window.SecureLink = {
        blocked,
        _log(type, value, element) {
            if (limit) {
                blocked.push({ type, value, element });
                if (blocked.length > limit) blocked.splice(0, blocked.length - limit);
            }
            if (parentOrigin) {
                try {
                    window.parent.postMessage({ secureLink: true, type, value }, parentOrigin);
                } catch (_) { /* Reporting must not interrupt link processing. */ }
            }
        },
    };
    Object.defineProperty(window.SecureLink, installed, { value: true });

    // -------------------------------------------------------------------------
    // URL validation
    // -------------------------------------------------------------------------

    // Require a non-empty authority without whitespace across browser parsers.
    const absoluteWeb = /^https?:\/\/[^/\\?#\s]+(?:[/?#]|$)/i;
    let base = null;
    if (absoluteWeb.test(CONFIG.relativeBase)) {
        try {
            const url = new URL(CONFIG.relativeBase);
            if (url.protocol === "https:" && !url.username && !url.password) base = url;
        } catch (_) { /* Relative paths remain disabled. */ }
    }

    function classify(href) {
        if (href === null) return { kind: "missing" };
        const value = href.replace(/^[\t\n\f\r ]+|[\t\n\f\r ]+$/g, "");
        if (!value) return { kind: "empty" };
        const scheme = /^[a-z][a-z0-9+.-]*:/i.exec(value)?.[0].toLowerCase();
        if (UNSAFE_SCHEMES.includes(scheme)) return { error: "unsafe scheme" };
        if (scheme && !ALLOWED_SCHEMES.includes(scheme)) return { error: "unsupported scheme" };
        if (/[\u0000-\u001f\u007f]/.test(value)) return { error: "invalid URL" };

        try {
            if (value.startsWith("#")) {
                // In srcdoc, a fragment can resolve against the embedding page.
                const url = new URL(value, document.baseURI);
                return url.href.split("#", 1)[0] === document.URL.split("#", 1)[0]
                    ? { kind: "local" } : { error: "non-local fragment" };
            }
            if (!scheme) {
                if (!base || /^[/\\]{2}/.test(value)) return { error: "unsupported scheme" };
                const url = new URL(value, base);
                if (url.origin !== base.origin || url.username || url.password) {
                    return { error: "invalid URL" };
                }
                return { kind: "web", resolved: url.href };
            }
            // Validate absolute destinations without reserializing signed links.
            const url = new URL(value);
            if (url.protocol !== scheme) return { error: "invalid URL" };
            if (scheme === "mailto:" || scheme === "tel:") return { kind: "contact" };
            if (absoluteWeb.test(value) && url.hostname) return { kind: "web" };
        } catch (_) { /* Invalid URL. */ }
        return { error: "invalid URL" };
    }

    // -------------------------------------------------------------------------
    // <a> element processing
    // -------------------------------------------------------------------------

    const managed = new WeakMap();
    const relations = ["noopener", "noreferrer"];

    // Each batch processes an anchor once and writes each attribute at most once.
    // Track those writes so a later component assignment can reclaim the attribute.
    function write(a, state, name, value) {
        if (a.getAttribute(name) === value) return;
        if (!state.writes) state.writes = new Set();
        state.writes.add(name);
        if (value === null) a.removeAttribute(name);
        else a.setAttribute(name, value);
    }

    function manageAttribute(a, state, name, required) {
        const current = a.getAttribute(name);
        const saved = state[name];
        const original = saved && saved.applied === current ? saved.original : current;
        const next = required === undefined ? original : required;
        if (next === original) delete state[name];
        else state[name] = { original, applied: next };
        write(a, state, name, next);
    }

    function manageRel(a, state, web) {
        const saved = state.rel;
        if (!web && !saved) return;
        const current = a.getAttribute("rel");
        if (saved && saved.applied === current) {
            if (!web) {
                write(a, state, "rel", saved.original);
                delete state.rel;
            }
            return;
        }

        const tokens = (current || "").split(/[\t\n\f\r ]+/).filter(Boolean);
        const existing = new Set(tokens.map(t => t.toLowerCase()));
        const retained = [];
        let original = current;
        if (saved) {
            // Preserve independent edits such as relList.add("sponsored").
            const author = tokens.slice();
            for (const token of saved.added) {
                const index = author.lastIndexOf(token);
                if (index < 0) continue;
                author.splice(index, 1);
                retained.push(token);
            }
            if (retained.length) original = author.join(" ") || (saved.original === null ? null : "");
        }
        const missing = web ? relations.filter(t => !existing.has(t)) : [];
        const applied = missing.length ? [current, ...missing].filter(Boolean).join(" ") : current;
        if (web && (missing.length || retained.length)) {
            state.rel = { original, applied, added: retained.concat(missing) };
        } else {
            delete state.rel;
        }
        write(a, state, "rel", web ? applied : original);
    }

    function processAnchor(a) {
        if (!a.isConnected || a.ownerDocument !== document) return;
        const href = a.getAttribute("href");
        let state = managed.get(a);
        if (!state && href === null) return;
        if (!state) managed.set(a, state = {});
        const link = classify(href);
        const web = link.kind === "web";

        if (link.error || link.kind === "empty") {
            write(a, state, "href", null);
        } else if (link.resolved) {
            write(a, state, "href", link.resolved);
        }
        if (href !== null) {
            manageAttribute(a, state, "aria-disabled", link.error ? "true" : undefined);
        }
        let target = web ? "_blank" : undefined;
        if (link.kind === "local") {
            const original = state.target ? state.target.original : a.getAttribute("target");
            if (original || document.querySelector("base[target]")) target = "_self";
        }
        manageAttribute(a, state, "target", target);
        manageRel(a, state, web);
        if (link.error) window.SecureLink._log("<a href> " + link.error, href, a);
    }

    // -------------------------------------------------------------------------
    // Full subtree scan
    // -------------------------------------------------------------------------

    function isAnchor(node) {
        return node.namespaceURI === HTML && node.localName === "a";
    }

    function processSubtree(root, anchors) {
        if (isAnchor(root)) anchors.add(root);
        for (const a of root.getElementsByTagNameNS(HTML, "a")) anchors.add(a);
    }

    // -------------------------------------------------------------------------
    // MutationObserver — catch dynamically added or modified content
    // -------------------------------------------------------------------------

    const observer = new MutationObserver(mutations => {
        const roots = new Set();
        const anchors = new Set();
        for (const mutation of mutations) {
            if (mutation.type === "childList") {
                for (const node of mutation.addedNodes) {
                    if (node.nodeType === Node.ELEMENT_NODE && node.isConnected) roots.add(node);
                }
                continue;
            }
            const a = mutation.target;
            if (!isAnchor(a)) continue;
            const name = mutation.attributeName;
            const state = managed.get(a);
            if (state?.writes?.delete(name)) {
                if (!state.writes.size) delete state.writes;
                continue;
            }
            if (state && (name === "target" || name === "aria-disabled")) delete state[name];
            if (name === "rel" && state?.rel && state.rel.applied === a.getAttribute("rel")) {
                delete state.rel;
            }
            anchors.add(a);
        }
        for (const root of roots) {
            let parent = root.parentElement;
            while (parent && !roots.has(parent)) parent = parent.parentElement;
            if (!parent) processSubtree(root, anchors);
        }
        anchors.forEach(processAnchor);
    });

    // Observe before the initial scan, including when loaded inside <head>.
    observer.observe(document, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ["href", "target", "rel", "aria-disabled"],
    });
    const initial = new Set();
    processSubtree(document, initial);
    initial.forEach(processAnchor);
    initial.clear();

    window.addEventListener("pagehide", event => {
        blocked.length = 0;
        if (!event.persisted) observer.disconnect();
    });
})();
