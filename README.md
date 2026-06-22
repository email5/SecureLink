# SecureLink.js

**SecureLink.js** is a lightweight client-side enforcement script for HTML5 emails. It ensures safe link navigation by blocking unsafe URL schemes and enforcing secure behavior for external links.

HTML5 emails can include links that trigger unsafe navigation, execute inline JavaScript, or break out of sandboxed environments. SecureLink.js helps enforce consistent, secure link behavior at runtime.

Developed by **Email 5** as part of the **Open Email Standards** security layer.

---

## Features

### Link Security

- Blocks unsafe URL schemes:
  - `javascript:`
  - `data:`
  - `file:`
- Allows safe schemes:
  - `http:`
  - `https:`
  - `mailto:`
  - `tel:`

### External Link Enforcement

- Forces `target="_blank"` on `http` and `https` links
- Ensures `rel="noopener noreferrer"` is present
- Prevents links from opening inside the email iframe

### Behavior Rules

- `mailto:` and `tel:` links are preserved without modification
- Unsupported schemes are removed
- Unsafe links are disabled using `aria-disabled`

### Runtime Protection

- Uses `MutationObserver` to monitor DOM changes
- Handles dynamically added or modified links
- Maintains an audit log at `window.SecureLink.blocked`
- Optional `postMessage` integration with parent frame

---

## Requirements and Compatibility

SecureLink.js requires a JavaScript-enabled rendering environment with:

- `MutationObserver`
- `querySelectorAll`
- standard DOM APIs

It is designed for sandboxed HTML5 email environments and is not intended for legacy email clients without JavaScript support.

---

## Configuration

Edit the `CONFIG` object inside the script:

```javascript
const CONFIG = {
  parentOrigin: "*"
};
```

Production deployments should restrict `parentOrigin` to the trusted origin of the hosting email client.

---

## Usage

Include the script in the email rendering environment:

```html
<script src="SecureLink.js"></script>
```

### Example (iframe context)

```html
<iframe
  sandbox="allow-scripts"
  srcdoc='
    <!doctype html>
    <html>
      <head>
        <script src="SecureLink.js"></script>
      </head>
      <body>
        <a href="https://example.com">External link</a>
        <a href="javascript:alert(1)">Unsafe link</a>
      </body>
    </html>
  '>
</iframe>
```

---

## How It Works

SecureLink.js scans all `<a>` elements and:

1. Validates the URL scheme
2. Removes or disables unsafe links
3. Enforces secure navigation behavior for external links
4. Monitors runtime changes continuously

Blocked events are stored in:

```javascript
window.SecureLink.blocked
```

---

## Security Notes

SecureLink.js is a runtime enforcement layer and should be used alongside:

- HTML sanitization
- URL validation policies
- sandboxed iframe rendering
- strict script restrictions

It complements other Email 5 security modules by focusing specifically on link behavior.

---

## Part of Open Email Standards

SecureLink.js is part of the Email 5 client-side enforcement layer, alongside:

- ImageBlocker.js
- DownloadBlocker.js
- RedirectBlocker.js

---

## Version

Current release: `v1.0`

---

## License

This project is licensed under the **MIT License**.
