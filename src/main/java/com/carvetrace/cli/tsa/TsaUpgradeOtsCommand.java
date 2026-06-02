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
package com.carvetrace.cli.tsa;

import com.carvetrace.cli.crypto.PemKeyLoader;
import com.carvetrace.cli.key.SigningKeyProviders;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.sdk.key.SigningKeyProvider;
import com.carvetrace.verify.report.AttestationSigner;
import com.carvetrace.verify.report.render.HtmlReportRenderer;
import com.carvetrace.verify.report.render.JsonReportRenderer;
import com.carvetrace.verify.report.render.MarkdownReportRenderer;
import com.carvetrace.verify.report.render.PdfReportRenderer;
import com.carvetrace.verify.report.render.RenderedReport;
import com.carvetrace.verify.report.render.RenderedReportParser;
import com.carvetrace.verify.tsa.ots.BitcoinBlockHashResolver;
import com.carvetrace.verify.tsa.ots.BlockstreamMempoolCrossCheckResolver;
import com.carvetrace.verify.tsa.ots.DefaultOtsService;
import com.carvetrace.verify.tsa.ots.OtsService;
import com.google.protobuf.ByteString;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.HexFormat;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

/**
 * CARVETRACE.OTS.COMPLETE_ROUNDTRIP — {@code carvetrace tsa-upgrade-ots} subcommand.
 *
 * <p>Scans a CanonicalReport on disk for OpenTimestamps anchors with no Bitcoin block recorded yet,
 * calls each one's calendar via the OTS protocol, and prints a per-anchor verdict: {@code UPGRADED}
 * (bundled into a block now), {@code PENDING} (still in the OTS calendar queue), or {@code FAILED}
 * (transient error or hard parse failure).
 *
 * <p>Three operator modes :
 *
 * <ul>
 *   <li><b>Dry-run (default)</b> — read-only, prints what WOULD be persisted, no file mutation.
 *   <li><b>{@code --write --signing-key &lt;pem&gt;}</b> — the canonical archival path : upgrades
 *       the proof, resolves the Bitcoin block hash via a 2-explorer cross-check, sets all five
 *       {@code TsaAnchor} upgrade fields (5-9), recomputes the {@code canonical_hash}, re-signs the
 *       {@code Attestation} with the supplied producer key, and re-renders the report in the SAME
 *       format as the input. The output file is a fully-valid signed artefact that {@code
 *       carvetrace verify} will accept end-to-end.
 *   <li><b>{@code --write} without {@code --signing-key}</b> — refused. v0.3 closed the
 *       "operator-manual re-sign" loophole : there is no longer a path that produces a stale signed
 *       report from the CLI.
 * </ul>
 */
@Command(
        name = "tsa-upgrade-ots",
        mixinStandardHelpOptions = true,
        description =
                "Attempt to upgrade OpenTimestamps partial proofs in a CanonicalReport to "
                        + "Bitcoin-confirmed proofs. Read-only by default; pass --write with "
                        + "--signing-key to persist + re-sign the upgraded report.")
public final class TsaUpgradeOtsCommand implements Callable<Integer> {

    @Parameters(
            index = "0",
            description = "Path to the CanonicalReport file (any rendered format).")
    Path reportFile;

    @Option(
            names = "--write",
            description =
                    "Persist the upgraded+re-signed report. Requires --signing-key. "
                            + "Output format matches the input (JSON / HTML / MD / PDF). "
                            + "Without --write the run is a read-only dry-run preview.")
    boolean write = false;

    @Option(
            names = "--signing-key",
            description =
                    "Producer PEM private key (PKCS#8 ECDSA P-256) used to re-sign the "
                            + "Attestation after upgrade. Required with --write.")
    Path signingKeyPath;

    @Option(
            names = {"--output", "-o"},
            description =
                    "Output path for the upgraded+re-signed report. If omitted, the input "
                            + "file is rewritten in place. Has no effect without --write.")
    Path outputPath;

    @Spec picocli.CommandLine.Model.CommandSpec spec;

    /** Test hook : substitute a mock BitcoinBlockHashResolver for unit tests. */
    BitcoinBlockHashResolver blockHashResolverOverride;

    @Override
    public Integer call() throws Exception {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();

        // Fail-fast input checks BEFORE any network call.
        if (!Files.exists(reportFile)) {
            err.println("report not found: " + reportFile);
            return 3;
        }
        if (write && signingKeyPath == null) {
            err.println(
                    "--write requires --signing-key. v0.3 refuses to persist a stale-signed"
                            + " report ; pass the producer PEM private key so the Attestation"
                            + " can be re-issued over the upgraded canonical hash.");
            return 3;
        }
        if (write && !Files.exists(signingKeyPath)) {
            err.println("signing key not found: " + signingKeyPath);
            return 3;
        }
        if (signingKeyPath != null && !write) {
            out.println("(Note: --signing-key is set but --write is not ; key will not be used.)");
        }

        byte[] originalBytes = Files.readAllBytes(reportFile);
        RenderedReportParser.Format inputFormat = RenderedReportParser.detectFormat(originalBytes);

        RenderedReport rendered;
        try {
            rendered = RenderedReportParser.parse(originalBytes);
        } catch (Exception e) {
            err.println("could not parse as a CanonicalReport: " + e.getMessage());
            return 3;
        }
        CanonicalReport r = rendered.report();
        int total = r.getTsaAnchorsCount();
        if (total == 0) {
            out.println("No TSA anchors in report — nothing to upgrade.");
            return 0;
        }
        out.println("Found " + total + " TSA anchor(s) ; checking each for OTS upgrade...");

        OtsService svc = new DefaultOtsService();
        BitcoinBlockHashResolver hashResolver =
                blockHashResolverOverride != null
                        ? blockHashResolverOverride
                        : new BlockstreamMempoolCrossCheckResolver();

        CanonicalReport.Builder reportBuilder = r.toBuilder();
        int upgradedCount = 0;
        int pendingCount = 0;
        int failedCount = 0;
        int skippedCount = 0;

        for (int i = 0; i < total; i++) {
            TsaAnchor a = r.getTsaAnchors(i);
            String provider = a.getTsaProvider();
            if (provider == null || !provider.startsWith("OpenTimestamps:")) {
                out.println("  [" + (i + 1) + "/" + total + "] " + provider + " — skip (not OTS)");
                skippedCount++;
                continue;
            }
            if (a.getBtcBlockHeight() > 0 && !a.getBtcBlockHash().isEmpty()) {
                out.println(
                        "  ["
                                + (i + 1)
                                + "/"
                                + total
                                + "] "
                                + provider
                                + " — already upgraded (block "
                                + a.getBtcBlockHeight()
                                + ")");
                skippedCount++;
                continue;
            }
            OtsService.UpgradeOutcome o =
                    svc.upgrade(
                            a.getTsaTokenDer().toByteArray(),
                            a.getChainHeadAtAnchor().toByteArray());
            if (o.upgraded() && o.btcBlockHeight() > 0) {
                // Resolve the Bitcoin block hash via the 2-explorer cross-check service.
                // Failure here is recoverable : we still record height + nTime + status, but
                // leave btc_block_hash empty and downgrade the operator-facing summary.
                String btcHash = "";
                String hashStatus = o.statusMessage();
                try {
                    btcHash = hashResolver.resolveBlockHash(o.btcBlockHeight());
                } catch (BitcoinBlockHashResolver.DisagreementException de) {
                    hashStatus = "explorer_disagreement: " + de.getMessage();
                } catch (Exception hashEx) {
                    hashStatus = "block_hash_unreachable: " + safeMsg(hashEx);
                }
                out.println(
                        "  ["
                                + (i + 1)
                                + "/"
                                + total
                                + "] "
                                + provider
                                + " — UPGRADED ✓ block "
                                + o.btcBlockHeight()
                                + " (nTime="
                                + o.btcBlockTimeUnix()
                                + ", "
                                + hashStatus
                                + (btcHash.isEmpty()
                                        ? ""
                                        : ", hash=" + btcHash.substring(0, 16) + "…")
                                + ")");
                upgradedCount++;
                TsaAnchor.Builder anchorBuilder =
                        a.toBuilder()
                                .setTsaTokenDer(ByteString.copyFrom(o.newProofBytes()))
                                .setBtcBlockHeight(o.btcBlockHeight())
                                .setBtcBlockTimeUnix(o.btcBlockTimeUnix())
                                .setOtsUpgradedAtHlc(System.currentTimeMillis())
                                .setOtsUpgradeAttempts(hashStatus);
                if (!btcHash.isEmpty()) {
                    anchorBuilder.setBtcBlockHash(
                            ByteString.copyFrom(HexFormat.of().parseHex(btcHash)));
                }
                reportBuilder.setTsaAnchors(i, anchorBuilder.build());
            } else if (o.statusMessage().startsWith("pending")) {
                out.println(
                        "  ["
                                + (i + 1)
                                + "/"
                                + total
                                + "] "
                                + provider
                                + " — PENDING (status: "
                                + o.statusMessage()
                                + ")");
                pendingCount++;
            } else {
                out.println(
                        "  ["
                                + (i + 1)
                                + "/"
                                + total
                                + "] "
                                + provider
                                + " — FAILED ("
                                + o.statusMessage()
                                + ")");
                failedCount++;
            }
        }
        out.println();
        out.println(
                "Summary: "
                        + upgradedCount
                        + " upgraded, "
                        + pendingCount
                        + " pending, "
                        + failedCount
                        + " failed, "
                        + skippedCount
                        + " skipped.");

        if (write && upgradedCount > 0) {
            CanonicalReport updated = reportBuilder.build();
            // Load the private key, derive public + fingerprint, sign the UPDATED report.
            SigningKeyProvider keyProvider = SigningKeyProviders.fromPemPath(signingKeyPath);
            PrivateKey priv = keyProvider.privateKey();
            PublicKey pub = keyProvider.publicKey();
            byte[] fingerprint = PemKeyLoader.fingerprintOf(pub);
            // Sanity : the existing Attestation's fingerprint must match the supplied key. We
            // refuse to re-sign with a different producer key — that would silently break
            // chain-of-custody. The operator should always use the same key that signed the
            // original report.
            byte[] originalFp = rendered.attestation().getProducerKeyFingerprint().toByteArray();
            if (!java.util.Arrays.equals(originalFp, fingerprint)) {
                err.println(
                        "signing-key fingerprint does not match the report's original signer."
                                + " Refusing to re-sign with a different key, which would break"
                                + " chain-of-custody. Use the original producer signing key.");
                return 2;
            }
            Attestation newAttestation =
                    AttestationSigner.sign(updated, priv, fingerprint, System.currentTimeMillis());
            RenderedReport newRendered = new RenderedReport(updated, newAttestation);
            byte[] rerendered = renderForFormat(inputFormat, newRendered);
            Path target = outputPath != null ? outputPath : reportFile;
            Files.write(target, rerendered);
            out.println(
                    "Persisted "
                            + upgradedCount
                            + " upgrade(s) to "
                            + target
                            + " ; format="
                            + inputFormat
                            + " ; Attestation re-signed (new canonical_hash, new signature).");
        } else if (write) {
            out.println("Nothing to persist.");
        } else if (upgradedCount > 0) {
            out.println("(Dry-run — pass --write --signing-key <pem> to persist + re-sign.)");
        }

        // Hex preview of upgraded anchors' chain heads for the operator's audit log.
        if (upgradedCount > 0) {
            out.println();
            out.println("Upgraded anchor chain heads (for explorer cross-check):");
            for (TsaAnchor a : reportBuilder.getTsaAnchorsList()) {
                if (a.getBtcBlockHeight() > 0) {
                    out.println(
                            "  block "
                                    + a.getBtcBlockHeight()
                                    + "  chain-head="
                                    + HexFormat.of()
                                            .formatHex(a.getChainHeadAtAnchor().toByteArray()));
                }
            }
        }
        return failedCount > 0 ? 1 : 0;
    }

    /** Dispatch to the matching renderer based on detected input format. */
    private static byte[] renderForFormat(
            RenderedReportParser.Format format, RenderedReport rendered) {
        return switch (format) {
            case JSON -> JsonReportRenderer.render(rendered);
            case HTML -> HtmlReportRenderer.render(rendered);
            case MARKDOWN -> MarkdownReportRenderer.render(rendered);
            case PDF -> PdfReportRenderer.render(rendered);
                // UNKNOWN typically means input was a previously-`--write`d proto-binary file
                // (today's broken state) ; fall back to JSON so the operator gets a usable
                // archival artefact rather than another opaque proto blob.
            case UNKNOWN -> JsonReportRenderer.render(rendered);
        };
    }

    private static String safeMsg(Throwable t) {
        String m = t.getMessage();
        return m == null ? t.getClass().getSimpleName() : m;
    }
}
