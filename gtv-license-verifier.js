/**
 * GTV Lanka Digital Software Solutions (GTV Lanka Private Limited) — Reusable Client Setup & Verifier Module
 * Safe to include in any client application (contains ONLY the Public Key).
 * Never include gtv-vendor-master-keypair-PRIVATE.json or license-generator.html in client deployments.
 */

const GTV_VENDOR_PUBLIC_JWK = {
  key_ops: ["verify"],
  ext: true,
  kty: "EC",
  x: "j97LYR-DgpqiGF-VHVFk6jIJbsaP6wc_GU4GAg3QTP8",
  y: "LppIn4JhAd9gol-eMcr_O9aDAjCqctE41z9XasRksck",
  crv: "P-256"
};

/**
 * Verify a signed GTV Lanka Digital Software Solutions key against system code, domain, email, and expiry.
 * Works in modern browsers (window.crypto.subtle) and Node.js 18+ (globalThis.crypto.subtle).
 */
async function verifyGtvLicense(signedKey, expectedSystem, currentHost, expectedEmail) {
  try {
    const [payloadB64, sigB64] = String(signedKey || "").trim().split(".");
    if (!payloadB64 || !sigB64) {
      return { valid: false, reason: "Malformed key format (expected payload.signature)" };
    }
    const b64ToBytes = (s) => {
      const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
      const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
      return Uint8Array.from(bin, (c) => c.charCodeAt(0));
    };
    const payloadBytes = b64ToBytes(payloadB64);
    const sigBytes = b64ToBytes(sigB64);
    const subtle = (typeof window !== "undefined" ? window.crypto : globalThis.crypto).subtle;
    const pubKey = await subtle.importKey(
      "jwk",
      GTV_VENDOR_PUBLIC_JWK,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    const ok = await subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      pubKey,
      sigBytes,
      payloadBytes
    );
    if (!ok) return { valid: false, reason: "Invalid ECDSA cryptographic signature" };

    const [sys, mod, domain, expires, _nonce, email, tier] = new TextDecoder().decode(payloadBytes).split("|");
    if (expectedSystem && sys !== expectedSystem) {
      return { valid: false, reason: "System mismatch: key is for " + sys };
    }
    const host = String(currentHost || (typeof window !== "undefined" ? window.location.hostname : "")).toLowerCase();
    const isLocalPreview = !host || host === "localhost" || host === "127.0.0.1";
    if (domain !== "*" && !isLocalPreview && host !== domain.toLowerCase()) {
      return { valid: false, reason: "Domain mismatch: bound to " + domain };
    }
    if (expectedEmail && email && email.toLowerCase() !== String(expectedEmail).trim().toLowerCase()) {
      return { valid: false, reason: "Email mismatch: bound to " + email };
    }
    const expMs = new Date(expires + "T23:59:59Z").getTime();
    if (Number.isNaN(expMs) || expMs < Date.now()) {
      return { valid: false, reason: "License expired on " + (expires || "unknown date") };
    }
    return { valid: true, system: sys, module: mod, domain, expires, email: email || "", tier: tier || "PROD" };
  } catch (e) {
    return { valid: false, reason: e.message || "Verification failed" };
  }
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { GTV_VENDOR_PUBLIC_JWK, verifyGtvLicense };
}
