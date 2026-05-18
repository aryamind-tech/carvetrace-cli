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

import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.verify.report.render.RenderedReport;
import com.carvetrace.verify.report.render.RenderedReportParser;
import com.carvetrace.verify.tsa.ots.DefaultOtsService;
import com.carvetrace.verify.tsa.ots.OtsService;
import com.google.protobuf.ByteString;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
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
 * <p>v0.3 behaviour : the command is READ-ONLY by default — it prints what WOULD be written but
 * does not modify the input report file. Pass {@code --write} to persist the upgraded proto back to
 * disk (the file is rewritten with the new {@code btc_block_*} fields populated). Re-signing the
 * report is a separate operator step (would require the producer signing key, out of scope for
 * v0.3).
 */
@Command(
        name = "tsa-upgrade-ots",
        mixinStandardHelpOptions = true,
        description =
                "Attempt to upgrade OpenTimestamps partial proofs in a CanonicalReport to "
                        + "Bitcoin-confirmed proofs. Read-only by default; pass --write to "
                        + "persist the upgraded proto back to disk.")
public final class TsaUpgradeOtsCommand implements Callable<Integer> {

    @Parameters(
            index = "0",
            description = "Path to the CanonicalReport file (any rendered format).")
    Path reportFile;

    @Option(
            names = "--write",
            description =
                    "Persist the upgraded proto back to the input file (proto-binary). "
                            + "Default: dry-run (print verdicts only, leave file untouched).")
    boolean write = false;

    @Spec picocli.CommandLine.Model.CommandSpec spec;

    @Override
    public Integer call() throws Exception {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();
        if (!Files.exists(reportFile)) {
            err.println("report not found: " + reportFile);
            return 3;
        }
        byte[] bytes = Files.readAllBytes(reportFile);
        RenderedReport rendered;
        try {
            rendered = RenderedReportParser.parse(bytes);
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
                                + o.statusMessage()
                                + ")");
                upgradedCount++;
                TsaAnchor newAnchor =
                        a.toBuilder()
                                .setTsaTokenDer(ByteString.copyFrom(o.newProofBytes()))
                                .setBtcBlockHeight(o.btcBlockHeight())
                                .setBtcBlockTimeUnix(o.btcBlockTimeUnix())
                                .setOtsUpgradedAtHlc(System.currentTimeMillis())
                                .setOtsUpgradeAttempts(o.statusMessage())
                                .build();
                reportBuilder.setTsaAnchors(i, newAnchor);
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
            Files.write(reportFile, updated.toByteArray());
            out.println(
                    "Persisted "
                            + upgradedCount
                            + " upgrade(s) to "
                            + reportFile
                            + " as proto-binary. NOTE: report signature is now stale ; re-sign"
                            + " via the producer key path to regenerate the Attestation.");
        } else if (write) {
            out.println("Nothing to persist.");
        } else if (upgradedCount > 0) {
            out.println("(Dry-run — pass --write to persist these upgrades.)");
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
}
