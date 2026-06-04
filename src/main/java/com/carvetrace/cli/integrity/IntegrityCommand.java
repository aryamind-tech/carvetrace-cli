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
package com.carvetrace.cli.integrity;

import com.carvetrace.cli.crypto.PemKeyLoader;
import com.carvetrace.cli.server.persistence.EnvelopeLogReader;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.verify.chain.ChainVerificationResult;
import com.carvetrace.verify.chain.ChainVerifier;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.time.Duration;
import java.util.Iterator;
import java.util.concurrent.Callable;
import java.util.function.Function;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParentCommand;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace integrity} — operator entry point for offline self-verification of a producer's
 * RocksDB chain. Wraps the verifier-side {@code ChainVerifier} and walks the envelope log via
 * {@link EnvelopeLogReader} (read-only — safe alongside a live producer).
 *
 * <p>Single subcommand for v0.2.4 : {@code check}. Returns exit code 0 on PASS, 1 on ERROR (RocksDB
 * inaccessible etc.), and 2 on FAIL but only when {@code --exit-on-divergence} is set.
 */
@Command(
        name = "integrity",
        description =
                "Self-verify a producer's RocksDB chain (recomputes every event's parent_hash and"
                        + " stored hash).",
        subcommands = {IntegrityCommand.Check.class},
        mixinStandardHelpOptions = true)
public final class IntegrityCommand implements Runnable {

    @Spec CommandLine.Model.CommandSpec spec;

    @Override
    public void run() {
        spec.commandLine().usage(spec.commandLine().getOut());
    }

    @Command(
            name = "check",
            description =
                    "Walk the producer's chain in seq order, verifying each event's parent_hash"
                            + " and recomputed hash. Reports the first divergence with its seq.",
            mixinStandardHelpOptions = true)
    public static final class Check implements Callable<Integer> {

        @ParentCommand IntegrityCommand parent;

        @Option(
                names = "--carve-data",
                required = true,
                description = "Path to the producer's carve-data directory (contains envelopes/).")
        Path carveData;

        @Option(
                names = "--from-seq",
                description = "Zero-based start of the range to verify (default 0).")
        long fromSeq = 0L;

        @Option(
                names = "--to-seq",
                description = "Exclusive end of the range to verify (default : all).",
                defaultValue = "-1")
        long toSeq = -1L;

        @Option(
                names = "--format",
                description = "Output format : ${COMPLETION-CANDIDATES} (default text).",
                defaultValue = "text")
        Format format = Format.text;

        @Option(
                names = "--exit-on-divergence",
                description = "Return exit code 2 when a divergence is detected.")
        boolean exitOnDivergence = false;

        /**
         * CARVETRACE.FORGEABILITY Phase A (2026-06-04) — producer public key for per-event
         * signature authentication. When supplied, the integrity check validates EACH event's
         * {@code producer_signature} against this key (single-party AND multi-party) ; without it
         * the check falls back to hash-only and the verdict line is renamed {@code HASH-ONLY} so
         * the operator never reads a bare "PASS" that doesn't include cryptographic authentication.
         */
        @Option(
                names = "--producer-public-key",
                description =
                        "PEM file of the producer's public key. When supplied, the check"
                                + " AUTHENTICATES every event (hash + signature) ; without it"
                                + " the verdict is HASH-ONLY (NOT authenticated).")
        Path producerPublicKey;

        public enum Format {
            text,
            json
        }

        @Override
        public Integer call() {
            PrintWriter out = parent.spec.commandLine().getOut();
            PrintWriter err = parent.spec.commandLine().getErr();
            long started = System.nanoTime();
            try (EnvelopeLogReader reader = new EnvelopeLogReader(carveData)) {
                Iterator<CarveEvent> it = reader.iterator();
                long skipped = 0;
                while (skipped < fromSeq && it.hasNext()) {
                    it.next();
                    skipped++;
                }
                if (skipped < fromSeq) {
                    return renderError(
                            out,
                            err,
                            "chain has only " + skipped + " events, fromSeq=" + fromSeq,
                            Duration.ofNanos(System.nanoTime() - started));
                }
                long maxCount = toSeq < 0 ? Long.MAX_VALUE : Math.max(0L, toSeq - fromSeq);
                Iterator<CarveEvent> windowed = new BoundedIterator(it, maxCount);
                EventHash expectedParent = EventHash.GENESIS;
                if (fromSeq > 0) {
                    return renderError(
                            out,
                            err,
                            "--from-seq > 0 requires the caller to supply the expected parent_hash "
                                    + "of the event at fromSeq-1 ; the v0.2.4 CLI cannot infer it",
                            Duration.ofNanos(System.nanoTime() - started));
                }
                // CARVETRACE.FORGEABILITY Phase A — route through verifyAuthenticated when
                // a producer public key is supplied. Hash-only path is preserved BUT its
                // verdict is renamed HASH-ONLY so a "PASS" line never means "authenticated"
                // unless signatures were actually checked.
                boolean authenticated = producerPublicKey != null;
                ChainVerificationResult vr;
                if (authenticated) {
                    PublicKey pk;
                    try {
                        pk = PemKeyLoader.loadPublic(producerPublicKey);
                    } catch (IOException e) {
                        return renderError(
                                out,
                                err,
                                "failed to load --producer-public-key "
                                        + producerPublicKey
                                        + " : "
                                        + e.getMessage(),
                                Duration.ofNanos(System.nanoTime() - started));
                    }
                    byte[] producerFp = sha256(pk.getEncoded());
                    Function<byte[], PublicKey> resolver =
                            fp -> java.util.Arrays.equals(fp, producerFp) ? pk : null;
                    vr = ChainVerifier.verifyAuthenticated(windowed, expectedParent, resolver);
                } else {
                    vr = ChainVerifier.verify(windowed, expectedParent);
                }
                Duration d = Duration.ofNanos(System.nanoTime() - started);
                if (vr instanceof ChainVerificationResult.Verified v) {
                    return renderPass(out, v.eventCount(), d, authenticated);
                }
                ChainVerificationResult.Failed f = (ChainVerificationResult.Failed) vr;
                long absoluteSeq = fromSeq + f.eventIndex();
                int code = renderFail(out, f.eventIndex(), absoluteSeq, f.reason(), d);
                return exitOnDivergence ? code : 0;
            } catch (IOException e) {
                return renderError(
                        out,
                        err,
                        "RocksDB open failed: " + e.getMessage(),
                        Duration.ofNanos(System.nanoTime() - started));
            } catch (RuntimeException e) {
                return renderError(
                        out,
                        err,
                        e.getClass().getSimpleName() + ": " + e.getMessage(),
                        Duration.ofNanos(System.nanoTime() - started));
            }
        }

        private int renderPass(
                PrintWriter out, long eventsChecked, Duration d, boolean authenticated) {
            // CARVETRACE.FORGEABILITY Phase A — the verdict line never says PASS without naming
            // whether per-event producer signatures were validated. Hash-only is honest about
            // its scope ; AUTHENTICATED means hash + signature ; the prospect reads the right
            // thing every time.
            String status = authenticated ? "PASS (AUTHENTICATED)" : "PASS (HASH-ONLY)";
            if (format == Format.json) {
                ObjectNode n = new ObjectMapper().createObjectNode();
                n.put("status", status);
                n.put("authenticated", authenticated);
                n.put("eventsChecked", eventsChecked);
                n.put("durationMillis", d.toMillis());
                n.put("firstDivergenceSeq", -1);
                out.println(n.toString());
            } else {
                out.println("Chain integrity check");
                out.println("  Carve data: " + carveData);
                out.println("  Events checked: " + eventsChecked);
                out.println("  Duration: " + formatDuration(d));
                out.println("  Status: " + status);
                out.println();
                if (authenticated) {
                    out.println(
                            "  All cryptographic chain links verified AND every event's"
                                    + " producer_signature authenticated.");
                } else {
                    out.println(
                            "  Cryptographic chain links verified (hash-only). NOT authenticated"
                                    + " — supply --producer-public-key to also validate every"
                                    + " event's producer_signature.");
                }
            }
            return 0;
        }

        private static byte[] sha256(byte[] in) {
            try {
                return MessageDigest.getInstance("SHA-256").digest(in);
            } catch (java.security.NoSuchAlgorithmException e) {
                throw new IllegalStateException("SHA-256 unavailable", e);
            }
        }

        private int renderFail(
                PrintWriter out, long stoppedAt, long absoluteSeq, String reason, Duration d) {
            if (format == Format.json) {
                ObjectNode n = new ObjectMapper().createObjectNode();
                n.put("status", "FAIL");
                n.put("eventsChecked", stoppedAt);
                n.put("durationMillis", d.toMillis());
                n.put("firstDivergenceSeq", absoluteSeq);
                n.put("divergenceReason", reason);
                out.println(n.toString());
            } else {
                out.println("Chain integrity check");
                out.println("  Carve data: " + carveData);
                out.println("  Events checked: " + stoppedAt + " (stopped at first divergence)");
                out.println("  Duration: " + formatDuration(d));
                out.println("  Status: FAIL");
                out.println();
                out.println("  First divergence at seq=" + absoluteSeq + ":");
                out.println("    " + reason);
                out.println();
                out.println("  This indicates the chain has been modified after commit.");
                out.println("  Inspect RocksDB for tampering or restore from backup.");
            }
            return 2;
        }

        private int renderError(PrintWriter out, PrintWriter err, String reason, Duration d) {
            if (format == Format.json) {
                ObjectNode n = new ObjectMapper().createObjectNode();
                n.put("status", "ERROR");
                n.put("durationMillis", d.toMillis());
                n.put("reason", reason);
                out.println(n.toString());
            } else {
                err.println("error: " + reason);
            }
            return 1;
        }

        private static String formatDuration(Duration d) {
            long millis = d.toMillis();
            if (millis < 1_000) return millis + "ms";
            return String.format("%.2fs", millis / 1_000.0);
        }
    }

    static final class BoundedIterator implements Iterator<CarveEvent> {
        private final Iterator<CarveEvent> delegate;
        private final long max;
        private long emitted;

        BoundedIterator(Iterator<CarveEvent> delegate, long max) {
            this.delegate = delegate;
            this.max = max;
        }

        @Override
        public boolean hasNext() {
            return emitted < max && delegate.hasNext();
        }

        @Override
        public CarveEvent next() {
            CarveEvent e = delegate.next();
            emitted++;
            return e;
        }
    }
}
