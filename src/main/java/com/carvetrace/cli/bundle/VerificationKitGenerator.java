/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.bundle;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.util.Base64;

/**
 * CARVETRACE.V04.VERIFIER_BRANDING Étape 2 — Path α verification kit.
 *
 * <p>The verifier is the WASM crate, embedded directly inside every bundle. Auditors verify offline
 * via either :
 *
 * <ul>
 *   <li><b>Mode A (browser)</b> : open {@code verification/verify.html} in any modern browser
 *       (works in {@code file://} — WASM is base64-inlined). Drag the bundle ZIP onto the page.
 *       Zero prerequisites beyond a browser.
 *   <li><b>Mode B (Node CLI)</b> : {@code node verification/verify-cli.mjs <bundle.zip>} — requires
 *       Node 17+. Same verifier under the hood (the WASM crate ; byte-identical verdict to Mode A).
 * </ul>
 *
 * <p><b>What this replaces</b> (Path α retirement) :
 *
 * <ul>
 *   <li>The 33 MB Java verifier JAR (offline impossible at email-size, also blocked the WASM-vs-JAR
 *       capability asymmetry from being noticed).
 *   <li>The {@code verify.sh} download-from-GH-Releases path (failed against private repos ;
 *       blocked TD-014 Maven release versioning).
 *   <li>The {@code VERIFIER_DOWNLOAD_URL} constant + auth-wall fallback logic.
 * </ul>
 *
 * <p><b>Kit composition</b> (all classpath resources under {@code /verification-kit/}, copied
 * verbatim into the bundle's {@code verification/} dir at bundle-build time) :
 *
 * <ul>
 *   <li>{@code verify.html} — self-contained browser verifier (~683 KB ; WASM base64-inlined
 *       alongside the wasm-bindgen web glue ; drag-drop UI).
 *   <li>{@code verify-cli.mjs} — Node CLI runner (~6 KB).
 *   <li>{@code carvetrace_verify_wasm.js} — wasm-bindgen Node-target glue (~14 KB).
 *   <li>{@code carvetrace_verify_wasm_bg.wasm} — the WASM verifier binary (~478 KB).
 *   <li>{@code public-key.pem} — generated per-bundle from the producer key.
 *   <li>{@code README.md} — operator-facing usage doc for the two modes.
 * </ul>
 *
 * <p>Total bundle overhead ~1.2 MB (verify.html + raw WASM + Node glue + cli runner). vs the 33 MB
 * JAR download of the pre-α design : ~27× smaller AND fully offline.
 *
 * <p><b>How the WASM gets here</b> : the {@code carvetrace-verify-wasm} repo's {@code
 * tools/build-verify-html.mjs} script bakes the WASM artifacts into the three resource files under
 * {@code src/main/resources/verification-kit/}. Re-run that script when the WASM crate changes ;
 * commit the regenerated resources alongside the wasm source bump. Keeps the cli's Maven build free
 * of cargo/wasm-pack/Node dependencies.
 */
public final class VerificationKitGenerator {

    private static final String RESOURCE_ROOT = "/verification-kit/";
    static final String FILE_VERIFY_HTML = "verify.html";
    static final String FILE_VERIFY_CLI = "verify-cli.mjs";
    static final String FILE_WASM_GLUE = "carvetrace_verify_wasm.js";
    static final String FILE_WASM_BINARY = "carvetrace_verify_wasm_bg.wasm";

    private VerificationKitGenerator() {}

    /** Loaded once per cli JVM. Bytes are immutable resources. */
    public static byte[] verifyHtmlBytes() throws IOException {
        return loadResource(FILE_VERIFY_HTML);
    }

    public static byte[] verifyCliBytes() throws IOException {
        return loadResource(FILE_VERIFY_CLI);
    }

    public static byte[] wasmGlueBytes() throws IOException {
        return loadResource(FILE_WASM_GLUE);
    }

    public static byte[] wasmBinaryBytes() throws IOException {
        return loadResource(FILE_WASM_BINARY);
    }

    private static byte[] loadResource(String name) throws IOException {
        String path = RESOURCE_ROOT + name;
        try (InputStream in = VerificationKitGenerator.class.getResourceAsStream(path)) {
            if (in == null) {
                throw new IOException(
                        "verification-kit resource missing at "
                                + path
                                + " — the cli build must include the WASM verification kit"
                                + " under src/main/resources/verification-kit/. Re-run "
                                + " carvetrace-verify-wasm/tools/build-verify-html.mjs and"
                                + " copy the WASM artifacts.");
            }
            return in.readAllBytes();
        }
    }

    /** Render the producer's public key as an X.509 SubjectPublicKeyInfo PEM. */
    public static String publicKeyToPem(PublicKey publicKey) {
        byte[] der = publicKey.getEncoded(); // X.509 SubjectPublicKeyInfo
        String b64 = Base64.getEncoder().encodeToString(der);
        StringBuilder sb = new StringBuilder(b64.length() + 100);
        sb.append("-----BEGIN PUBLIC KEY-----\n");
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(i + 64, b64.length())).append('\n');
        }
        sb.append("-----END PUBLIC KEY-----\n");
        return sb.toString();
    }

    /** Operator-facing README explaining the two verification modes. */
    public static String renderVerificationReadme() {
        return "# How to verify this evidence bundle independently\n\n"
                + "You don't need to trust CarveTrace SARL to verify this bundle. The cryptographic\n"
                + "verification runs entirely on your machine — this directory ships everything\n"
                + "you need. No network, no credentials, no external tools beyond a browser OR Node.\n\n"
                + "## Mode A — open `verify.html` in a browser (recommended)\n\n"
                + "Just open `verify.html` in any modern browser. It works in `file://` —\n"
                + "no web server needed. Drag the bundle `.zip` onto the page (or click to\n"
                + "select), and you'll see a verdict in seconds.\n\n"
                + "Tested on Chromium 100+ / Firefox 113+ / Safari 16.4+ (these all support the\n"
                + "browser-built-in `DecompressionStream` and Web Crypto APIs the page relies on).\n"
                + "Opens directly from the bundle's extracted directory ; no server needed.\n\n"
                + "**Prerequisites** : a browser. That's it.\n\n"
                + "## Mode B — run `verify-cli.mjs` via Node\n\n"
                + "For auditors who prefer the command line or want to script verification :\n\n"
                + "```bash\n"
                + "node verify-cli.mjs <path/to/bundle.zip>\n"
                + "```\n\n"
                + "Exit code 0 = VERIFIED. Exit code 2 = FAILED.\n\n"
                + "**Prerequisites** : Node 17+ (for the built-in `DecompressionStream`) and Node\n"
                + "19+ recommended (for `globalThis.crypto.subtle`).\n\n"
                + "## What gets verified\n\n"
                + "Both modes run the SAME WebAssembly verifier and produce SAME verdict :\n\n"
                + "- **Bundle signature** : `bundle.sig` is an ECDSA-P256 signature over the\n"
                + "  canonical bytes of `manifest.json`, verified against the producer's public\n"
                + "  key. Detects any modification to the manifest after signing.\n"
                + "- **File integrity** : SHA-256 of every file declared in `manifest.files[]`\n"
                + "  is recomputed and matched against the manifest entry. Detects any modified\n"
                + "  or replaced file inside the ZIP.\n"
                + "- **Embedded report attestation** : the canonical `report.proto` inside the\n"
                + "  bundle carries its own ECDSA signature ; the verifier validates it against\n"
                + "  the same producer public key. Proves the report content is what the producer\n"
                + "  signed, not just that the bundle envelope is intact.\n\n"
                + "## What is NOT verified in v0.4\n\n"
                + "These checks are scheduled for v0.5 ; the bundle still contains the data for\n"
                + "them, but the verifier doesn't iterate it yet :\n\n"
                + "- Per-event chain signature validation (each `CarveEvent` in `raw/events.proto`\n"
                + "  carries an ECDSA signature ; v0.4 verifier doesn't iterate them).\n"
                + "- Per-TSA-anchor RFC 3161 token validation against the QTSP certificate chain.\n"
                + "- Bitcoin OTS anchor cross-check against a public Bitcoin block explorer.\n\n"
                + "## Files in this directory\n\n"
                + "- `verify.html` — self-contained browser verifier (Mode A, open in a browser).\n"
                + "- `verify-cli.mjs` — Node CLI runner (Mode B, run with `node`).\n"
                + "- `carvetrace_verify_wasm.js` — Node-target wasm-bindgen glue (used by Mode B).\n"
                + "- `carvetrace_verify_wasm_bg.wasm` — the WebAssembly verifier (~478 KB).\n"
                + "- `public-key.pem` — the producer's X.509 public key.\n\n"
                + "## Questions ?\n\n"
                + "- Verifier source : https://github.com/aryamind-tech/carvetrace-verify-wasm\n"
                + "- Bundle format spec : `docs/bundles/format.md` in the carvetrace repo\n";
    }

    /** Convenience : UTF-8 bytes of the README. */
    public static byte[] verificationReadmeBytes() {
        return renderVerificationReadme().getBytes(StandardCharsets.UTF_8);
    }
}
