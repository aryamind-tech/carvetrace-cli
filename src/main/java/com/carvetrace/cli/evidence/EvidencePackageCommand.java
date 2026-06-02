/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 *
 * This file is part of Carvetrace commercial software.
 * Use is governed by the proprietary license at the repository root
 * (see LICENSE file). Commercial license terms apply.
 *
 * Unauthorized copying, distribution, modification, or use of this
 * file, via any medium, is strictly prohibited.
 */
package com.carvetrace.cli.evidence;

import com.carvetrace.cli.key.SigningKeyProviders;
import com.carvetrace.sdk.key.SigningKeyProvider;
import com.carvetrace.verify.CtpFile;
import com.carvetrace.verify.CtpFileReader;
import com.carvetrace.verify.CtpVerifier;
import com.carvetrace.verify.VerificationReport;
import com.carvetrace.verify.evidence.EvidenceSummary;
import com.carvetrace.verify.evidence.EvidenceSummaryPdfRenderer;
import com.carvetrace.verify.evidence.EvidenceSummaryRenderer;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Signature;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace evidence-package} (D53.5 / prompt 09.17) — bundle one or more {@code .ctp}
 * proof files into a single ZIP archive suitable for handoff to forensic accountants, auditors, or
 * legal counsel.
 *
 * <p>The output ZIP is a flat container with no custom format (D53 anti-pattern: don't introduce an
 * opaque container — operators must always be able to extract the original {@code .ctp} files
 * unchanged and verify them with the open verifier). Layout:
 *
 * <pre>
 *   manifest.json                 — chain-of-custody metadata
 *   chain_of_custody.txt          — human-readable log (same content as manifest.json)
 *   evidence_summary.html         — combined HTML summary across all proofs
 *   evidence_summary.pdf          — same content rendered as PDF
 *   verify_instructions.md        — step-by-step verification recipe
 *   proofs/&lt;basename&gt;.ctp        — each input .ctp file unchanged
 *   public_keys/&lt;fingerprint&gt;.pem — extracted producer public keys (when --include-public-keys)
 *   manifest.sig                  — optional ECDSA signature of manifest.json (when --custodian-signing-key
 *                                   or --pkcs11-* set)
 * </pre>
 *
 * <p>Custodian signing (D53.6): if a software signing key is supplied via {@code
 * --custodian-signing-key=&lt;pkcs8.pem&gt;}, or PKCS#11 settings via {@code --pkcs11-*}, the
 * {@code manifest.json} bytes are signed with ECDSA-P256 and the signature appears as {@code
 * manifest.sig} alongside the manifest. The verifier extracts both files, recomputes the signature
 * against the supplied public key, and accepts the bundle's chain-of-custody chain on a PASS.
 * Without signing flags, the manifest is unsigned (the ZIP's per-entry CRCs still provide
 * tamper-evident transport).
 */
@Command(
        name = "evidence-package",
        description =
                "Bundle .ctp proofs into a forensic-grade evidence ZIP with chain-of-custody"
                        + " metadata and a combined PDF/HTML summary (D53.5 / prompt 09.17).",
        mixinStandardHelpOptions = true)
public final class EvidencePackageCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(
            names = "--output",
            required = true,
            description = "Output ZIP file path (e.g. investigation_2026_q1.zip).")
    Path output;

    @Option(
            names = "--proofs",
            required = true,
            split = ",",
            description = "Comma-separated list of .ctp files to include.")
    List<Path> proofs;

    @Option(
            names = "--case-reference",
            description = "Case reference identifier (e.g. INV-2026-0042).")
    String caseReference;

    @Option(
            names = "--custodian",
            description =
                    "Free-text custodian identification (e.g. 'Acme Corp Internal Audit')."
                            + " Surfaced in manifest.json and chain_of_custody.txt.")
    String custodian;

    @Option(
            names = "--include-public-keys",
            description =
                    "Extract each .ctp's producer public key into public_keys/<fp>.pem so the"
                            + " bundle is independently verifiable without external key lookup.",
            defaultValue = "false")
    boolean includePublicKeys;

    @Option(
            names = "--include-summary",
            description =
                    "Render evidence_summary.{html,pdf} from the verification of each .ctp."
                            + " Default: true (the summary is the load-bearing artefact for a"
                            + " forensic handoff).",
            defaultValue = "true")
    boolean includeSummary;

    @Option(
            names = "--custodian-signing-key",
            description =
                    "Optional path to a PKCS#8-PEM ECDSA P-256 private key. When supplied, the"
                            + " manifest.json bytes are signed with this key and the signature"
                            + " appears as manifest.sig in the ZIP.")
    Path custodianSigningKey;

    @Option(
            names = "--pkcs11-library",
            description =
                    "Optional PKCS#11 library path. Combined with --pkcs11-slot / --pkcs11-alias /"
                            + " --pin-env, signs manifest.json via Pkcs11EventSigner (D52). Mutually"
                            + " exclusive with --custodian-signing-key.")
    Path pkcs11Library;

    @Option(names = "--pkcs11-slot", defaultValue = "0", description = "PKCS#11 slot id.")
    int pkcs11Slot;

    @Option(names = "--pkcs11-alias", description = "PKCS#11 CKA_LABEL of the signing key.")
    String pkcs11Alias;

    @Option(
            names = "--pin-env",
            defaultValue = "CARVETRACE_PKCS11_PIN",
            description = "Env var holding the PKCS#11 user PIN (default CARVETRACE_PKCS11_PIN).")
    String pinEnv;

    static final String SUMMARY_HTML = "evidence_summary.html";
    static final String SUMMARY_PDF = "evidence_summary.pdf";
    static final String MANIFEST_JSON = "manifest.json";
    static final String MANIFEST_SIG = "manifest.sig";
    static final String CUSTODY_TXT = "chain_of_custody.txt";
    static final String INSTRUCTIONS_MD = "verify_instructions.md";

    @Override
    public Integer call() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();

        if (proofs == null || proofs.isEmpty()) {
            err.println("error: --proofs is required (comma-separated list of .ctp files)");
            return 2;
        }
        for (Path p : proofs) {
            if (!Files.isRegularFile(p)) {
                err.println("error: proof file not found: " + p);
                return 3;
            }
        }
        if (custodianSigningKey != null && pkcs11Library != null) {
            err.println(
                    "error: --custodian-signing-key and --pkcs11-library are mutually exclusive");
            return 2;
        }

        try {
            ManifestBuilder mb = new ManifestBuilder();
            List<EvidenceSummary> summaries = new ArrayList<>();
            List<ParsedProof> parsedProofs = new ArrayList<>();

            for (Path proof : proofs) {
                byte[] bytes = Files.readAllBytes(proof);
                CtpFile parsed = CtpFileReader.read(proof);
                VerificationReport report = CtpVerifier.verify(parsed);
                EvidenceSummary.RenderContext ctx =
                        new EvidenceSummary.RenderContext(
                                proof.getFileName().toString(),
                                Instant.now(),
                                "carvetrace-cli evidence-package",
                                bytes);
                EvidenceSummary es = EvidenceSummary.of(report, parsed, ctx);
                summaries.add(es);
                parsedProofs.add(new ParsedProof(proof, bytes, parsed, report, es));
                mb.addProof(
                        proof.getFileName().toString(),
                        es.header().fileSha256Hex(),
                        es.chainOfCustody().producerKeyFingerprintHex(),
                        es.chainOfCustody().producerId(),
                        es.chainOfCustody().log(),
                        es.chainOfCustody().eventCount(),
                        report.result().name());
            }

            mb.setMeta(caseReference, custodian, "carvetrace-cli 0.1.0", Instant.now());

            String manifestJson = mb.toJson();
            String custodyTxt = mb.toHumanText();
            String instructionsMd = renderInstructions(includePublicKeys);

            // Optional signing.
            byte[] manifestSig = null;
            String signingMode = "none";
            if (custodianSigningKey != null) {
                manifestSig =
                        signWithSoftwareKey(
                                manifestJson.getBytes(StandardCharsets.UTF_8), custodianSigningKey);
                signingMode = "software (PKCS#8 PEM)";
            } else if (pkcs11Library != null) {
                if (pkcs11Alias == null) {
                    err.println("error: --pkcs11-library requires --pkcs11-alias");
                    return 2;
                }
                manifestSig =
                        signWithPkcs11(
                                manifestJson.getBytes(StandardCharsets.UTF_8),
                                pkcs11Library,
                                pkcs11Slot,
                                pkcs11Alias,
                                pinEnv,
                                err);
                if (manifestSig == null) {
                    return 1;
                }
                signingMode = "PKCS#11 (alias=" + pkcs11Alias + ")";
            }

            // Build the combined HTML/PDF summary across all proofs (one section per proof).
            String combinedHtml = null;
            byte[] combinedPdf = null;
            if (includeSummary) {
                combinedHtml = renderCombinedHtml(summaries);
                combinedPdf = EvidenceSummaryPdfRenderer.renderHtml(combinedHtml);
            }

            // Write the ZIP.
            try (ZipOutputStream zos =
                    new ZipOutputStream(Files.newOutputStream(output), StandardCharsets.UTF_8)) {
                writeEntry(zos, MANIFEST_JSON, manifestJson.getBytes(StandardCharsets.UTF_8));
                writeEntry(zos, CUSTODY_TXT, custodyTxt.getBytes(StandardCharsets.UTF_8));
                writeEntry(zos, INSTRUCTIONS_MD, instructionsMd.getBytes(StandardCharsets.UTF_8));
                if (combinedHtml != null) {
                    writeEntry(zos, SUMMARY_HTML, combinedHtml.getBytes(StandardCharsets.UTF_8));
                }
                if (combinedPdf != null) {
                    writeEntry(zos, SUMMARY_PDF, combinedPdf);
                }
                if (manifestSig != null) {
                    writeEntry(zos, MANIFEST_SIG, manifestSig);
                }
                for (ParsedProof pp : parsedProofs) {
                    writeEntry(zos, "proofs/" + pp.path.getFileName(), pp.bytes);
                }
                if (includePublicKeys) {
                    for (ParsedProof pp : parsedProofs) {
                        String fpHex = pp.parsed.proof().getProducer().getKeyFingerprint();
                        byte[] pem =
                                pp.parsed.proof().getProducer().getPublicKeyPem().toByteArray();
                        writeEntry(zos, "public_keys/" + fpHex + ".pem", pem);
                    }
                }
            }

            out.println("evidence-package: wrote " + output);
            out.println("  proofs: " + parsedProofs.size());
            out.println("  manifest signing: " + signingMode);
            out.println("  summary included: " + includeSummary);
            out.println("  public keys included: " + includePublicKeys);
            return 0;
        } catch (IOException e) {
            err.println("error: " + e.getMessage());
            return 3;
        } catch (Exception e) {
            err.println("error: " + e.getMessage());
            return 1;
        }
    }

    /** Render verify_instructions.md content. */
    static String renderInstructions(boolean includePublicKeys) {
        StringBuilder sb = new StringBuilder(2048);
        sb.append("# Verifying this evidence package\n\n");
        sb.append("This ZIP is an Carvetrace Witness evidence package.")
                .append(" Anyone with the open-source `carvetrace-verify` tool can")
                .append(" reproduce its conclusions independently.\n\n");
        sb.append("## Step 1 — extract the archive\n\n");
        sb.append("```bash\nunzip <this-package>.zip -d evidence/\ncd evidence/\n```\n\n");
        sb.append("## Step 2 — read the chain-of-custody and summary\n\n");
        sb.append("- `manifest.json` — structured metadata with per-file SHA-256\n");
        sb.append("- `chain_of_custody.txt` — human-readable log\n");
        sb.append("- `evidence_summary.pdf` / `.html` — combined verification result\n\n");
        sb.append("## Step 3 — independently verify each proof\n\n");
        sb.append("```bash\nfor f in proofs/*.ctp; do\n");
        sb.append("  carvetrace-verify \"$f\"\ndone\n```\n\n");
        if (includePublicKeys) {
            sb.append("Pin a producer public key with `--public-key`:\n\n");
            sb.append(
                    "```bash\nonde-verify --public-key public_keys/<fingerprint>.pem"
                            + " proofs/<file>.ctp\n```\n\n");
        }
        sb.append("## Step 4 — (optional) verify the manifest signature\n\n");
        sb.append("If `manifest.sig` is present, the custodian signed the manifest.")
                .append(" Verify with the custodian's public key:\n\n");
        sb.append("```bash\nopenssl dgst -sha256 -verify <custodian.pub.pem>")
                .append(" -signature manifest.sig manifest.json\n```\n\n");
        sb.append("Verifier source: https://github.com/aryamind-tech/carvetrace-verify\n");
        return sb.toString();
    }

    /** Render the combined HTML summary by concatenating per-proof sections. */
    static String renderCombinedHtml(List<EvidenceSummary> summaries) {
        StringBuilder sb = new StringBuilder(8192 * summaries.size());
        sb.append("<!DOCTYPE html>\n");
        sb.append("<html lang=\"en\" xmlns=\"http://www.w3.org/1999/xhtml\">\n");
        sb.append("<head><meta charset=\"utf-8\"/>\n");
        sb.append("<title>Combined Cryptographic Evidence Summary</title>\n");
        sb.append("<style>body{font-family:'Georgia',serif;font-size:11pt;}</style>\n");
        sb.append("</head><body>\n");
        for (int i = 0; i < summaries.size(); i++) {
            String per = EvidenceSummaryRenderer.render(summaries.get(i));
            // Strip the per-doc prologue so concatenation produces a single document.
            int bodyOpen = per.indexOf("<body>");
            int bodyClose = per.lastIndexOf("</body>");
            if (bodyOpen >= 0 && bodyClose > bodyOpen) {
                String inner = per.substring(bodyOpen + "<body>".length(), bodyClose);
                if (i > 0) {
                    sb.append("<hr style=\"page-break-after: always; visibility: hidden;\"/>\n");
                }
                sb.append(inner);
            }
        }
        sb.append("</body></html>\n");
        return sb.toString();
    }

    private static byte[] signWithSoftwareKey(byte[] payload, Path keyPem) throws Exception {
        // Routed via SigningKeyProviders for parity with the other signing sites — also picks up
        // PemKeyLoader's SEC-007 permission check that the previous inline parsing skipped.
        SigningKeyProvider keyProvider = SigningKeyProviders.fromPemPath(keyPem);
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(keyProvider.privateKey());
        sig.update(payload);
        return sig.sign();
    }

    /**
     * Sign the payload with a PKCS#11-backed key via {@link
     * com.carvetrace.sdk.pkcs11.Pkcs11EventSigner}. Returns {@code null} if PIN env var is absent
     * (the caller maps that to exit code 1; the error message is already on {@code err}).
     */
    private static byte[] signWithPkcs11(
            byte[] payload, Path library, int slot, String alias, String pinEnv, PrintWriter err) {
        String pinStr = System.getenv(pinEnv);
        if (pinStr == null || pinStr.isEmpty()) {
            err.println("error: env var " + pinEnv + " is unset or empty");
            return null;
        }
        char[] pin = pinStr.toCharArray();
        try {
            // Routed via SigningKeyProviders for parity with the software-key path. The provider
            // wraps Pkcs11EventSigner.forSlot under the hood ; wire output is byte-identical.
            String uri =
                    "pkcs11:lib=" + library.toAbsolutePath() + ";slot=" + slot + ";alias=" + alias;
            SigningKeyProvider provider = SigningKeyProviders.fromUri(uri, pin);
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initSign(provider.privateKey());
            sig.update(payload);
            return sig.sign();
        } catch (Exception e) {
            err.println("error: PKCS#11 signing failed: " + e.getMessage());
            return null;
        } finally {
            java.util.Arrays.fill(pin, '\0');
        }
    }

    private static void writeEntry(ZipOutputStream zos, String name, byte[] bytes)
            throws IOException {
        ZipEntry entry = new ZipEntry(name);
        entry.setSize(bytes.length);
        zos.putNextEntry(entry);
        zos.write(bytes);
        zos.closeEntry();
    }

    /** Aggregated parse output for a single .ctp file. */
    private record ParsedProof(
            Path path,
            byte[] bytes,
            CtpFile parsed,
            VerificationReport report,
            EvidenceSummary summary) {}

    /** Builds manifest.json + chain_of_custody.txt content. */
    static final class ManifestBuilder {
        private String caseRef;
        private String custodian;
        private String tool;
        private Instant generated;
        private final List<ProofEntry> entries = new ArrayList<>();

        void setMeta(String caseRef, String custodian, String tool, Instant generated) {
            this.caseRef = caseRef;
            this.custodian = custodian;
            this.tool = tool;
            this.generated = generated;
        }

        void addProof(
                String name,
                String fileSha,
                String producerFp,
                String producerId,
                String log,
                long eventCount,
                String result) {
            entries.add(
                    new ProofEntry(name, fileSha, producerFp, producerId, log, eventCount, result));
        }

        String toJson() {
            // Hand-rolled JSON to avoid a Jackson dep in carvetrace-cli for one file.
            StringBuilder sb = new StringBuilder();
            sb.append("{\n");
            sb.append("  \"case_reference\": ").append(jsonStr(caseRef)).append(",\n");
            sb.append("  \"custodian\": ").append(jsonStr(custodian)).append(",\n");
            sb.append("  \"generated_at\": ").append(jsonStr(generated.toString())).append(",\n");
            sb.append("  \"tool\": ").append(jsonStr(tool)).append(",\n");
            sb.append("  \"proofs\": [\n");
            for (int i = 0; i < entries.size(); i++) {
                ProofEntry e = entries.get(i);
                sb.append("    {\n");
                sb.append("      \"file\": ").append(jsonStr(e.name)).append(",\n");
                sb.append("      \"file_sha256\": ").append(jsonStr(e.fileSha)).append(",\n");
                sb.append("      \"producer_key_fingerprint\": ")
                        .append(jsonStr(e.producerFp))
                        .append(",\n");
                sb.append("      \"producer_id\": ").append(jsonStr(e.producerId)).append(",\n");
                sb.append("      \"log\": ").append(jsonStr(e.log)).append(",\n");
                sb.append("      \"event_count\": ").append(e.eventCount).append(",\n");
                sb.append("      \"verification_result\": ").append(jsonStr(e.result)).append("\n");
                sb.append("    }").append(i + 1 < entries.size() ? "," : "").append("\n");
            }
            sb.append("  ]\n");
            sb.append("}\n");
            return sb.toString();
        }

        String toHumanText() {
            StringBuilder sb = new StringBuilder();
            sb.append("Carvetrace Evidence Package — Chain of Custody\n");
            sb.append("=========================================\n\n");
            sb.append("Case reference: ").append(orNone(caseRef)).append('\n');
            sb.append("Custodian:      ").append(orNone(custodian)).append('\n');
            sb.append("Generated at:   ").append(generated.toString()).append('\n');
            sb.append("Tool:           ").append(orNone(tool)).append('\n');
            sb.append("Proofs included: ").append(entries.size()).append("\n\n");
            for (int i = 0; i < entries.size(); i++) {
                ProofEntry e = entries.get(i);
                sb.append("[").append(i + 1).append("] ").append(e.name).append('\n');
                sb.append("    file_sha256:                ").append(e.fileSha).append('\n');
                sb.append("    producer_key_fingerprint:   ").append(e.producerFp).append('\n');
                sb.append("    producer_id:                ").append(e.producerId).append('\n');
                sb.append("    log:                        ").append(e.log).append('\n');
                sb.append("    event_count:                ").append(e.eventCount).append('\n');
                sb.append("    verification_result:        ").append(e.result).append("\n\n");
            }
            return sb.toString();
        }

        private static String orNone(String s) {
            return s == null || s.isEmpty() ? "(unset)" : s;
        }

        private static String jsonStr(String s) {
            if (s == null) return "null";
            StringBuilder sb = new StringBuilder(s.length() + 2);
            sb.append('"');
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '"' -> sb.append("\\\"");
                    case '\\' -> sb.append("\\\\");
                    case '\n' -> sb.append("\\n");
                    case '\r' -> sb.append("\\r");
                    case '\t' -> sb.append("\\t");
                    default -> {
                        if (c < 0x20) {
                            sb.append(String.format("\\u%04x", (int) c));
                        } else {
                            sb.append(c);
                        }
                    }
                }
            }
            sb.append('"');
            return sb.toString();
        }

        /**
         * Test seam: package-private accessor returning a defensive copy of the entries so unit
         * tests can assert on the manifest structure without parsing JSON.
         */
        List<ProofEntry> entries() {
            return new ArrayList<>(entries);
        }

        /** Per-proof manifest row. */
        record ProofEntry(
                String name,
                String fileSha,
                String producerFp,
                String producerId,
                String log,
                long eventCount,
                String result) {}
    }
}
