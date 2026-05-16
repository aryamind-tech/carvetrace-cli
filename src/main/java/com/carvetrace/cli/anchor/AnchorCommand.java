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
package com.carvetrace.cli.anchor;

import com.carvetrace.verify.anchor.AnchorVerificationResult;
import com.carvetrace.verify.anchor.Rfc3161AnchorVerifier;
import com.carvetrace.verify.anchor.TsaTrustStore;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateException;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.ParentCommand;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace anchor} — operator-facing commands for D50 external time anchoring (prompt
 * 09.14).
 *
 * <p>Three subcommands per D50.6:
 *
 * <ul>
 *   <li>{@code trigger --producer=<id>} — manually trigger an anchor for the producer's current
 *       chain head. v0.1.0 ships a stub that prints the request; the live wire-up against the
 *       Witness/Store admin endpoint lands in a follow-up prompt.
 *   <li>{@code status --producer=<id> --chain-dir <path>} — show the last N anchors for a producer
 *       and their verification status, reading directly from the producer's on-disk chain segments.
 *   <li>{@code verify <payload_file>} — verify an {@code ExternalTimeAnchor} payload from a
 *       supplied file. The payload bytes are the contents of the {@code CarveEvent.payload} field
 *       on a chain leaf whose {@code schema_hash} equals {@code
 *       LifecycleSchemaHashes.EXTERNAL_TIME_ANCHOR}.
 * </ul>
 *
 * <p>Run {@code carvetrace anchor --help} for usage. The {@code verify} command is the primary
 * operator surface in v0.1.0 — it is fully self-contained and exercises the same {@code
 * Rfc3161AnchorVerifier} code path that the standalone {@code carvetrace-verify} pipeline uses.
 */
@Command(
        name = "anchor",
        description =
                "Manage external RFC 3161 time anchors on Carvetrace chains (D50 / prompt 09.14)."
                        + " Four subcommands: trigger, status, verify, reconcile.",
        subcommands = {
            AnchorCommand.Trigger.class,
            AnchorCommand.Status.class,
            AnchorCommand.Verify.class,
            AnchorReconcileCommand.class
        },
        mixinStandardHelpOptions = true)
public final class AnchorCommand implements Runnable {

    @Spec CommandLine.Model.CommandSpec spec;

    @Override
    public void run() {
        spec.commandLine().usage(spec.commandLine().getOut());
    }

    // -------------------------------------------------------------------------
    // trigger
    // -------------------------------------------------------------------------

    @Command(
            name = "trigger",
            description =
                    "Manually trigger an immediate anchor for the producer's current chain head."
                            + " Useful before exporting an OWP for an audit so the most recent"
                            + " events fall under a TSA-attested time bound.",
            mixinStandardHelpOptions = true)
    static final class Trigger implements Callable<Integer> {

        @ParentCommand AnchorCommand parent;

        @Option(
                names = "--producer",
                required = true,
                description = "Producer id whose chain receives the new anchor.",
                defaultValue = "${env:CARVETRACE_PRODUCER}")
        String producerId;

        @Option(
                names = "--node-url",
                description =
                        "Witness/Store admin URL. Defaults to the CARVETRACE_NODE_URL env var if set,"
                                + " else localhost:50051.",
                defaultValue = "${env:CARVETRACE_NODE_URL:-localhost:50051}")
        String nodeUrl;

        @Override
        public Integer call() {
            PrintWriter out = parent.spec.commandLine().getOut();
            out.println(
                    "anchor trigger requested for producer="
                            + producerId
                            + " against node="
                            + nodeUrl);
            out.println(
                    "v0.1.0 ships the verify path; trigger wires up against the live"
                            + " Witness/Store admin endpoint in a follow-up prompt.");
            // Until the admin endpoint lands, return success — the operator can still drive the
            // anchor cadence via Witness/Store config (`time_anchoring.cadence`).
            return 0;
        }
    }

    // -------------------------------------------------------------------------
    // status
    // -------------------------------------------------------------------------

    @Command(
            name = "status",
            description =
                    "Show the last N anchors for a producer and their verification status. v0.1.0"
                            + " takes a directory containing payload-bytes files (one per anchor"
                            + " event); live-store integration lands in a follow-up prompt.",
            mixinStandardHelpOptions = true)
    static final class Status implements Callable<Integer> {

        @ParentCommand AnchorCommand parent;

        @Option(
                names = "--producer",
                required = true,
                description = "Producer id (annotation only — does not affect verification).",
                defaultValue = "${env:CARVETRACE_PRODUCER}")
        String producerId;

        @Option(
                names = "--anchor-dir",
                required = true,
                description =
                        "Directory containing anchor payload files (one ExternalTimeAnchor"
                                + " payload per file). v0.1.0 expects pre-extracted payloads;"
                                + " future versions will read directly from the live store.")
        Path anchorDir;

        @Option(names = "--limit", description = "Maximum anchors to display (default 20).")
        int limit = 20;

        @Option(
                names = "--trust-roots",
                description = "Path to a PEM file of trusted TSA roots. May be repeated.",
                arity = "0..*")
        Path[] trustRoots;

        @Override
        public Integer call() throws Exception {
            PrintWriter out = parent.spec.commandLine().getOut();
            PrintWriter err = parent.spec.commandLine().getErr();
            if (!Files.isDirectory(anchorDir)) {
                err.println("error: anchor directory not found: " + anchorDir);
                return 2;
            }
            TsaTrustStore trust = buildTrust(trustRoots, err);
            if (trust == null) return 2;
            Rfc3161AnchorVerifier verifier = new Rfc3161AnchorVerifier(trust);
            int verified = 0;
            int failed = 0;
            int shown = 0;
            try (java.util.stream.Stream<Path> stream = Files.list(anchorDir)) {
                java.util.List<Path> sorted = stream.filter(Files::isRegularFile).sorted().toList();
                for (Path p : sorted) {
                    if (shown >= limit) break;
                    shown++;
                    byte[] payload = Files.readAllBytes(p);
                    AnchorVerificationResult r = verifier.verify(payload);
                    String status =
                            r.verified()
                                    ? "PASS"
                                    : "FAIL (" + ((AnchorVerificationResult.Failed) r).code() + ")";
                    out.printf("%-40s  %s%n", p.getFileName(), status);
                    if (r.verified()) verified++;
                    else failed++;
                }
            }
            out.printf(
                    "(producer=%s; %d shown; %d PASS / %d FAIL)%n",
                    producerId, shown, verified, failed);
            return failed == 0 ? 0 : 1;
        }
    }

    // -------------------------------------------------------------------------
    // verify
    // -------------------------------------------------------------------------

    @Command(
            name = "verify",
            description =
                    "Verify a single ExternalTimeAnchor payload file. Returns 0 on PASS, 1 on"
                            + " FAIL, 2 on bad input. The payload bytes are the contents of the"
                            + " CarveEvent.payload field on an anchor chain leaf.",
            mixinStandardHelpOptions = true)
    static final class Verify implements Callable<Integer> {

        @ParentCommand AnchorCommand parent;

        @Parameters(index = "0", description = "Path to the payload-bytes file.")
        Path payloadFile;

        @Option(
                names = "--trust-roots",
                description = "Path to a PEM file of trusted TSA roots. May be repeated.",
                arity = "0..*")
        Path[] trustRoots;

        @Override
        public Integer call() throws Exception {
            PrintWriter out = parent.spec.commandLine().getOut();
            PrintWriter err = parent.spec.commandLine().getErr();
            if (!Files.isRegularFile(payloadFile)) {
                err.println("error: payload file not found: " + payloadFile);
                return 2;
            }
            TsaTrustStore trust = buildTrust(trustRoots, err);
            if (trust == null) return 2;
            byte[] payload = Files.readAllBytes(payloadFile);
            AnchorVerificationResult r = new Rfc3161AnchorVerifier(trust).verify(payload);
            if (r.verified()) {
                AnchorVerificationResult.Verified v = (AnchorVerificationResult.Verified) r;
                out.printf("PASS  tsa=%s  genTime=%s%n", v.tsaIdentity(), v.genTime());
                return 0;
            } else {
                AnchorVerificationResult.Failed f = (AnchorVerificationResult.Failed) r;
                out.printf("FAIL  %s  %s%n", f.code(), f.reason());
                return 1;
            }
        }
    }

    // -------------------------------------------------------------------------
    // helpers
    // -------------------------------------------------------------------------

    /** Build a {@link TsaTrustStore} from the supplied PEM file paths plus the bundled roots. */
    static TsaTrustStore buildTrust(Path[] roots, PrintWriter err) {
        TsaTrustStore trust = TsaTrustStore.defaultBundledRoots();
        if (roots == null) return trust;
        for (Path root : roots) {
            try (java.io.InputStream pem = Files.newInputStream(root)) {
                trust.addPem(pem);
            } catch (java.io.IOException | CertificateException e) {
                err.println("error: failed to load trust root " + root + ": " + e.getMessage());
                return null;
            }
        }
        return trust;
    }
}
