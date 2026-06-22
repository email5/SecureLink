/**
 * SecureLink.js
 * A comprehensive script to enforce safe link navigation in HTML5 emails.
 * Ensures all external links open in a new window outside the iframe,
 * and blocks unsafe URL schemes.
 * Developed by Email 5.
 *
 * Covers:
 *  <a> elements:
 *    - Blocks unsafe schemes: javascript:, data:, file:
 *    - Allows: http:, https:, mailto:, tel:
 *    - Enforces target="_blank" on http/https links (opens outside iframe)
 *    - Enforces rel="noopener noreferrer" on http/https links
 *    - All other schemes removed
 *
 *  Runtime protection:
 *    - MutationObserver watches new nodes and href/target/rel attribute changes
 *    - Audit log exposed on window.SecureLink.blocked
 *    - Parent frame notified via configurable postMessage origin
 */

(function () {
    "use strict";

    // -------------------------------------------------------------------------
    // Configuration
    // -------------------------------------------------------------------------

    const CONFIG = {
        parentOrigin: "*",   // Set to the email client's origin in production (e.g. "https://mail.example.com")
    };

    // Schemes that are safe to keep — all others are removed
    const ALLOWED_SCHEMES = ["http:", "https:", "mailto:", "tel:"];

    // Schemes that are explicitly unsafe and logged separately
    const UNSAFE_SCHEMES  = ["javascript:", "data:", "file:"];

    // -------------------------------------------------------------------------
    // Public API / audit log
    // -------------------------------------------------------------------------

    window.SecureLink = {
        blocked: [],        // { type, value, element } — readable by parent frame
        _log(type, value, element) {
            const entry = { type, value, element };
            this.blocked.push(entry);
            console.log(`[SecureLink] Blocked ${type}: ${value}`);
            try {
                window.parent.postMessage({ secureLink: true, type, value }, CONFIG.parentOrigin);
            } catch (_) {}
        },
    };

    // -------------------------------------------------------------------------
    // <a> element processing
    // -------------------------------------------------------------------------

    function processAnchor(a) {
        const href = a.getAttribute("href");

        if (!href) return;

        const lower = href.trim().toLowerCase();

        // Block explicitly unsafe schemes
        if (UNSAFE_SCHEMES.some(s => lower.startsWith(s))) {
            window.SecureLink._log("<a href> unsafe scheme", href, a);
            a.removeAttribute("href");
            a.setAttribute("aria-disabled", "true");
            return;
        }

        // Remove any href using a scheme not in the allowed list
        if (!ALLOWED_SCHEMES.some(s => lower.startsWith(s))) {
            window.SecureLink._log("<a href> unsupported scheme", href, a);
            a.removeAttribute("href");
            a.setAttribute("aria-disabled", "true");
            return;
        }

        // For http/https only: enforce target="_blank" and rel="noopener noreferrer"
        // mailto: and tel: are intentionally excluded — they don't open browser tabs
        if (lower.startsWith("http:") || lower.startsWith("https:")) {
            // Enforce target="_blank" so the link opens outside the iframe
            if (a.getAttribute("target") !== "_blank") {
                a.setAttribute("target", "_blank");
            }

            // Enforce rel="noopener noreferrer"
            // Build the rel value carefully to preserve any existing allowed values
            const existingRel = (a.getAttribute("rel") || "")
                .split(/\s+/)
                .filter(Boolean);
            const hasNoopener   = existingRel.includes("noopener");
            const hasNoreferrer = existingRel.includes("noreferrer");

            if (!hasNoopener || !hasNoreferrer) {
                const merged = new Set([...existingRel, "noopener", "noreferrer"]);
                a.setAttribute("rel", Array.from(merged).join(" "));
            }
        }
    }

    // -------------------------------------------------------------------------
    // Full subtree scan
    // -------------------------------------------------------------------------

    function processSubtree(root) {
        const q = (root && root.querySelectorAll) ? root : document;
        q.querySelectorAll("a").forEach(processAnchor);
    }

    // -------------------------------------------------------------------------
    // Initial pass — run immediately, then again on DOMContentLoaded
    // -------------------------------------------------------------------------

    if (document.body) {
        processSubtree(document);
    }

    document.addEventListener("DOMContentLoaded", () => processSubtree(document));

    // -------------------------------------------------------------------------
    // MutationObserver — catch dynamically added or modified content
    // -------------------------------------------------------------------------

    const observer = new MutationObserver(mutations => {
        mutations.forEach(mutation => {

            // New nodes
            if (mutation.type === "childList") {
                mutation.addedNodes.forEach(node => {
                    if (node.nodeType !== Node.ELEMENT_NODE) return;

                    if (node.tagName.toUpperCase() === "A") {
                        processAnchor(node);
                    } else {
                        processSubtree(node);
                    }
                });
            }

            // Attribute mutations on existing <a> elements
            if (mutation.type === "attributes") {
                const el  = mutation.target;
                const tag = el.tagName.toUpperCase();
                if (tag === "A") {
                    processAnchor(el);
                }
            }
        });
    });

    function startObserver() {
        observer.observe(document.documentElement, {
            childList:      true,
            subtree:        true,
            attributes:     true,
            attributeFilter: ["href", "target", "rel"],
        });
    }

    if (document.body) {
        startObserver();
    } else {
        document.addEventListener("DOMContentLoaded", startObserver);
    }

    console.log("[SecureLink] Active.");

})();
