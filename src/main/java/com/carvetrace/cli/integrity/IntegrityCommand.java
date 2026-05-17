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
import java.time.Duration;
import java.util.Iterator;
import java.util.concurrent.Callable;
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
                ChainVerificationResult vr = ChainVerifier.verify(windowed, expectedParent);
                Duration d = Duration.ofNanos(System.nanoTime() - started);
                if (vr instanceof ChainVerificationResult.Verified v) {
                    return renderPass(out, v.eventCount(), d);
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

        private int renderPass(PrintWriter out, long eventsChecked, Duration d) {
            if (format == Format.json) {
                ObjectNode n = new ObjectMapper().createObjectNode();
                n.put("status", "PASS");
                n.put("eventsChecked", eventsChecked);
                n.put("durationMillis", d.toMillis());
                n.put("firstDivergenceSeq", -1);
                out.println(n.toString());
            } else {
                out.println("Chain integrity check");
                out.println("  Carve data: " + carveData);
                out.println("  Events checked: " + eventsChecked);
                out.println("  Duration: " + formatDuration(d));
                out.println("  Status: PASS");
                out.println();
                out.println("  All cryptographic chain links verified.");
            }
            return 0;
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
