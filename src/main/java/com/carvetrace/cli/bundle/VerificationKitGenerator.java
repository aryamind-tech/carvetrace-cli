/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.bundle;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.util.Base64;

/**
 * CARVETRACE.V04.BUNDLE_EXPORT Phase 4a — generates the {@code verification/} kit shipped inside
 * the bundle.
 *
 * <p><b>Q5 operator post-RECON revision</b> : the verifier JAR is NOT embedded inside each bundle.
 * The original RECON proposed embedding the shaded cli jar but it's ~33 MB (dominates bundle size
 * 5× over the actual content). Instead, bundles ship a {@code verify.sh} that downloads the
 * verifier jar from a public GitHub Releases URL (no auth required, unlike GitHub Packages).
 *
 * <p>Trade-offs vs the embedded-jar approach :
 *
 * <ul>
 *   <li>+ Bundle stays small (saves ~33 MB per bundle ; email-friendly).
 *   <li>+ Auditors always get the latest verifier (security fixes propagate).
 *   <li>- Auditor verifying in an air-gapped environment must pre-download the jar (or wait for
 *       TD-013 minimal-verify profile in v0.4.1 which restores the embedded-jar UX with a 6 MB cost
 *       instead of 33 MB).
 * </ul>
 *
 * <p>Operator action queue : upload {@code carvetrace-verify-X.Y.Z-cli.jar} as a public asset on a
 * {@code carvetrace-verify} GitHub Release before shipping bundles externally. The {@link
 * #VERIFIER_DOWNLOAD_URL} in this file is the URL operators paste into. Tracked in
 * SHIP_BUNDLE_EXPORT.md operator queue.
 */
public final class VerificationKitGenerator {

    /**
     * Public download URL for the verifier shaded jar. v0.4 placeholder ; operator must upload the
     * actual artifact as a GitHub Release asset for this URL to resolve. Until then verify.sh
     * surfaces a clear error pointing at this URL + the carvetrace-verify GitHub Releases page.
     */
    public static final String VERIFIER_DOWNLOAD_URL =
            "https://github.com/aryamind-tech/carvetrace-verify/releases/download/v0.4.0/"
                    + "carvetrace-verify-0.4.0-cli.jar";

    /** Filename verify.sh expects after download. */
    public static final String VERIFIER_FILENAME = "carvetrace-verify-cli.jar";

    private VerificationKitGenerator() {}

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

    /**
     * Render a {@code verify.sh} that downloads the verifier from {@link #VERIFIER_DOWNLOAD_URL}
     * (caching it locally) then invokes {@code verify-bundle}. Falls back with a clear error
     * message if the download fails (air-gapped environments are documented in
     * verification/README.md).
     */
    public static String renderVerifyShellScript() {
        return "#!/usr/bin/env bash\n"
                + "set -euo pipefail\n\n"
                + "# CarveTrace Evidence Bundle Verification Script\n"
                + "# Downloads the verifier jar from a public GitHub Releases URL (no\n"
                + "# authentication required) then verifies this bundle. The jar is cached locally\n"
                + "# beside this script so subsequent runs don't re-download.\n"
                + "#\n"
                + "# Requirements : Java 17+, curl (or wget), sha256sum.\n"
                + "# Offline / air-gapped : download "
                + VERIFIER_FILENAME
                + " manually from the URL\n"
                + "# below and place it next to this script before running.\n\n"
                + "SCRIPT_DIR=\"$(cd \"$(dirname \"${BASH_SOURCE[0]}\")\" && pwd)\"\n"
                + "VERIFIER_URL=\""
                + VERIFIER_DOWNLOAD_URL
                + "\"\n"
                + "VERIFIER_JAR=\"${SCRIPT_DIR}/"
                + VERIFIER_FILENAME
                + "\"\n"
                + "BUNDLE_ZIP=\"${1:-}\"\n\n"
                + "if [[ -z \"${BUNDLE_ZIP}\" ]]; then\n"
                + "  # Default : the .zip in the parent directory of this script.\n"
                + "  BUNDLE_ZIP=\"$(ls \"${SCRIPT_DIR}/../\"*.zip 2>/dev/null | head -1 || true)\"\n"
                + "fi\n\n"
                + "if [[ -z \"${BUNDLE_ZIP}\" || ! -f \"${BUNDLE_ZIP}\" ]]; then\n"
                + "  echo \"usage : verify.sh <bundle.zip>\" >&2\n"
                + "  echo \"   or  run from inside an extracted bundle (auto-discovers the parent .zip)\" >&2\n"
                + "  exit 2\n"
                + "fi\n\n"
                + "if [[ ! -f \"${VERIFIER_JAR}\" ]]; then\n"
                + "  echo \"=== Downloading verifier from ${VERIFIER_URL}\"\n"
                + "  if command -v curl >/dev/null 2>&1; then\n"
                + "    curl -L --fail -o \"${VERIFIER_JAR}\" \"${VERIFIER_URL}\" || {\n"
                + "      echo \"\" >&2\n"
                + "      echo \"error : download failed. Manual recovery :\" >&2\n"
                + "      echo \"  1. Open ${VERIFIER_URL} in a browser\" >&2\n"
                + "      echo \"     (or visit https://github.com/aryamind-tech/carvetrace-verify/releases)\" >&2\n"
                + "      echo \"  2. Save as ${VERIFIER_JAR}\" >&2\n"
                + "      echo \"  3. Re-run this script.\" >&2\n"
                + "      exit 3\n"
                + "    }\n"
                + "  elif command -v wget >/dev/null 2>&1; then\n"
                + "    wget -O \"${VERIFIER_JAR}\" \"${VERIFIER_URL}\"\n"
                + "  else\n"
                + "    echo \"error : neither curl nor wget available. Download manually :\" >&2\n"
                + "    echo \"  ${VERIFIER_URL}\" >&2\n"
                + "    echo \"  save as ${VERIFIER_JAR}\" >&2\n"
                + "    exit 3\n"
                + "  fi\n"
                + "fi\n\n"
                + "echo \"=== CarveTrace Evidence Bundle — Independent Verification ===\"\n"
                + "echo \"Bundle  : ${BUNDLE_ZIP}\"\n"
                + "echo \"Verifier: ${VERIFIER_JAR}\"\n"
                + "echo \"\"\n"
                + "java -jar \"${VERIFIER_JAR}\" verify-bundle \"${BUNDLE_ZIP}\" \\\n"
                + "  --public-key \"${SCRIPT_DIR}/public-key.pem\"\n";
    }

    /** Render the {@code verification/README.md} for non-technical auditors. */
    public static String renderVerificationReadme() {
        return "# How to verify this evidence bundle independently\n\n"
                + "You don't need to trust CarveTrace SARL to verify this bundle. The cryptographic\n"
                + "verification is open-source and reproducible from public sources.\n\n"
                + "## What this kit contains\n\n"
                + "- `public-key.pem` — the producer's X.509 public key. The bundle signature\n"
                + "  was computed against this key's private counterpart.\n"
                + "- `verify.sh` — convenience script that downloads the verifier jar and runs it.\n"
                + "- `README.md` — this file.\n\n"
                + "**Note** : the verifier jar itself is NOT bundled inside this ZIP. v0.4 trades\n"
                + "bundle size (~33 MB shaved off) against a one-time public download from GitHub\n"
                + "Releases (no authentication required). A `minimal-verify` profile that restores\n"
                + "the bundled-jar UX with a ~6 MB cost is scheduled for v0.4.1 (TD-013).\n\n"
                + "## Option A — use the included script (online)\n\n"
                + "Requirements : Java 17+, curl (or wget).\n\n"
                + "```bash\n"
                + "chmod +x verify.sh\n"
                + "./verify.sh\n"
                + "```\n\n"
                + "The script downloads `"
                + VERIFIER_FILENAME
                + "` from\n"
                + "<"
                + VERIFIER_DOWNLOAD_URL
                + ">\n"
                + "into this directory (cached for subsequent runs), then runs verify-bundle.\n\n"
                + "Expected output : `Overall : VERIFIED`.\n\n"
                + "## Option B — air-gapped / manual\n\n"
                + "On a machine with internet access :\n\n"
                + "1. Open <"
                + VERIFIER_DOWNLOAD_URL
                + ">\n"
                + "2. Or browse https://github.com/aryamind-tech/carvetrace-verify/releases\n"
                + "   for any newer release.\n"
                + "3. Save the `.jar` as `"
                + VERIFIER_FILENAME
                + "` next to this README.\n\n"
                + "Transfer the bundle + the jar to your air-gapped machine, then :\n\n"
                + "```bash\n"
                + "java -jar verification/"
                + VERIFIER_FILENAME
                + " verify-bundle <bundle>.zip \\\n"
                + "  --public-key verification/public-key.pem\n"
                + "```\n\n"
                + "## Option C — web verifier (no Java required)\n\n"
                + "1. Open https://verify.carvetrace.com in your browser.\n"
                + "2. Drag and drop this entire `.zip` file.\n"
                + "3. Wait for verification to complete.\n\n"
                + "## What gets verified\n\n"
                + "- **Bundle signature** : `bundle.sig` ECDSA-P256-SHA256 verified against the\n"
                + "  canonical bytes of `manifest.json` using the producer's public key. Catches\n"
                + "  any modification to the manifest after signing.\n"
                + "- **File integrity** : SHA-256 of every file declared in `manifest.files[]`\n"
                + "  recomputed and matched against the manifest entry. Catches any file inside\n"
                + "  the ZIP being modified or replaced.\n"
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
                + "- Bitcoin OTS anchor cross-check against a public Bitcoin explorer.\n\n"
                + "To verify those layers today, extract the bundle and use the full verifier on\n"
                + "the individual files :\n\n"
                + "```bash\n"
                + "unzip <bundle>.zip -d extracted/\n"
                + "java -jar "
                + VERIFIER_FILENAME
                + " verify extracted/report.pdf --public-key public-key.pem\n"
                + "```\n\n"
                + "## Questions ?\n\n"
                + "- Verifier source : https://github.com/aryamind-tech/carvetrace-verify\n"
                + "- Bundle format spec : `docs/bundles/format.md` in the same repo\n";
    }

    /** Convenience : UTF-8 bytes of the verify.sh contents. */
    public static byte[] verifyShellScriptBytes() {
        return renderVerifyShellScript().getBytes(StandardCharsets.UTF_8);
    }

    /** Convenience : UTF-8 bytes of the README. */
    public static byte[] verificationReadmeBytes() {
        return renderVerificationReadme().getBytes(StandardCharsets.UTF_8);
    }
}
