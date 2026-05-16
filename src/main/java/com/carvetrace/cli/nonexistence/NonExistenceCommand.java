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
package com.carvetrace.cli.nonexistence;

import com.carvetrace.protocol.codec.CarveEventCodec;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.verify.nonexistence.NonExistencePredicate;
import com.carvetrace.verify.nonexistence.NonExistenceProof;
import com.carvetrace.verify.nonexistence.NonExistenceProver;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParentCommand;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace non-existence} — operator command for D51 enumeration-based proofs of
 * non-existence (prompt 09.15).
 *
 * <p>One subcommand in v0.1.0:
 *
 * <ul>
 *   <li>{@code verify --proof <file> --events <dir> --range start..end --predicate "<expr>"} —
 *       enumerate the events and assert that none whose HLC falls in {@code [start, end]} match the
 *       predicate.
 * </ul>
 *
 * <p>The {@code --events} parameter is a directory of binary files, each containing one {@link
 * CarveEvent} record encoded by {@link CarveEventCodec#encode}. Files are read in filename-sorted
 * order. v0.1.0 deliberately keeps the input format file-per-event rather than a packed binary
 * stream so operators can drop pre-extracted event records into the directory without an additional
 * bundling step; future versions may accept a live store URL.
 *
 * <p>The predicate DSL is documented in {@link PredicateParser} and reproduced in {@code --help}.
 *
 * <p><b>Honest framing.</b> This command produces an enumeration-based proof, not a cryptographic
 * non-membership proof — the guarantee is no stronger than "the events you supplied are the
 * complete chain over the range." See spec §7.7 for the framing.
 */
@Command(
        name = "non-existence",
        description =
                "Enumeration-based proofs of non-existence (D51 / prompt 09.15)."
                        + " One subcommand: verify.",
        subcommands = {NonExistenceCommand.Verify.class},
        mixinStandardHelpOptions = true)
public final class NonExistenceCommand implements Runnable {

    @Spec CommandLine.Model.CommandSpec spec;

    @Override
    public void run() {
        spec.commandLine().usage(spec.commandLine().getOut());
    }

    /**
     * The {@code verify} subcommand: parse the predicate, load events, run the prover, print PASS
     * or FAIL.
     */
    @Command(
            name = "verify",
            description =
                    "Verify that no event in the supplied chain range matches the predicate."
                            + " Returns 0 on PASS (non-existence holds), 1 on FAIL (matching event"
                            + " found), 2 on bad input.\n\n"
                            + "Predicate DSL: key=<hex> atoms joined by AND/OR keywords (uppercase)."
                            + " AND binds tighter than OR. No parentheses, no NOT.\n"
                            + "Recognized keys: eventType, schemaHash (alias of eventType),"
                            + " intendedAfter, signedBy, payload. All values are hex-encoded byte"
                            + " strings; the first four MUST be 32-byte (64-hex-char) hashes,"
                            + " payload may be any non-empty byte sequence.\n"
                            + "Examples:\n"
                            + "  --predicate 'schemaHash=abc...123'\n"
                            + "  --predicate 'schemaHash=abc...123 AND signedBy=def...456'\n"
                            + "  --predicate 'eventType=aaa...111 OR eventType=bbb...222'",
            mixinStandardHelpOptions = true)
    public static final class Verify implements Callable<Integer> {

        @ParentCommand NonExistenceCommand parent;

        @Option(
                names = "--proof",
                required = true,
                description =
                        "Path to the .ctp file framing the chain range. Consulted for its"
                                + " ProofSubject window (range-coverage check).")
        Path proofFile;

        @Option(
                names = "--events",
                required = true,
                description =
                        "Directory of CarveEvent records (one file per event, filename-sorted)."
                                + " Each file contains the bytes produced by"
                                + " com.carvetrace.protocol.codec.CarveEventCodec.encode(CarveEvent).")
        Path eventsDir;

        @Option(
                names = "--range",
                required = true,
                description = "HLC range as start..end (two int64 values, inclusive on both ends).")
        String rangeText;

        @Option(
                names = "--predicate",
                required = true,
                description =
                        "Predicate expression. See command help for the grammar."
                                + " Quote the whole expression in your shell.")
        String predicateText;

        @Option(
                names = "--verbose",
                description = "Echo the parsed predicate and range alongside the verdict.")
        boolean verbose;

        @Override
        public Integer call() {
            PrintWriter out = parent.spec.commandLine().getOut();
            PrintWriter err = parent.spec.commandLine().getErr();

            // Range parse.
            long startHlc;
            long endHlc;
            try {
                int sep = rangeText.indexOf("..");
                if (sep <= 0 || sep == rangeText.length() - 2) {
                    throw new IllegalArgumentException(
                            "range must be 'start..end' (got '" + rangeText + "')");
                }
                startHlc = Long.parseLong(rangeText.substring(0, sep).trim());
                endHlc = Long.parseLong(rangeText.substring(sep + 2).trim());
                if (startHlc > endHlc) {
                    throw new IllegalArgumentException(
                            "range start (" + startHlc + ") > end (" + endHlc + ")");
                }
            } catch (IllegalArgumentException e) {
                err.println("error: --range: " + e.getMessage());
                return 2;
            }

            // Predicate parse.
            NonExistencePredicate predicate;
            try {
                predicate = PredicateParser.parse(predicateText);
            } catch (IllegalArgumentException e) {
                err.println("error: --predicate: " + e.getMessage());
                return 2;
            }

            // Inputs exist.
            if (!Files.isRegularFile(proofFile)) {
                err.println("error: --proof file not found: " + proofFile);
                return 2;
            }
            if (!Files.isDirectory(eventsDir)) {
                err.println("error: --events directory not found: " + eventsDir);
                return 2;
            }

            // Load events.
            List<CarveEvent> events = new ArrayList<>();
            try (var stream = Files.list(eventsDir)) {
                List<Path> sorted = stream.filter(Files::isRegularFile).sorted().toList();
                for (Path p : sorted) {
                    byte[] bytes = Files.readAllBytes(p);
                    try {
                        events.add(CarveEventCodec.decodeAuto(bytes));
                    } catch (RuntimeException e) {
                        err.println(
                                "error: could not decode event file "
                                        + p.getFileName()
                                        + ": "
                                        + e.getMessage());
                        return 2;
                    }
                }
            } catch (java.io.IOException e) {
                err.println("error: failed to enumerate events directory: " + e.getMessage());
                return 2;
            }

            // Prove.
            NonExistenceProof proof;
            try {
                proof =
                        new NonExistenceProver()
                                .prove(proofFile, events, startHlc, endHlc, predicate);
            } catch (IllegalArgumentException e) {
                err.println("error: " + e.getMessage());
                return 2;
            } catch (Exception e) {
                err.println("error: prover failed: " + e.getMessage());
                return 2;
            }

            if (verbose) {
                out.println("range: [" + startHlc + ", " + endHlc + "]");
                out.println("predicate: " + describe(predicate));
            }
            if (proof.nonExistenceHolds()) {
                out.println("PASS (no matching event in " + proof.eventsExamined() + " examined)");
                return 0;
            }
            String hashHex = HexFormat.of().formatHex(proof.matchingEventHash().get());
            out.println("FAIL matching event 0x" + hashHex);
            return 1;
        }

        /**
         * Human-readable single-line predicate description for {@code --verbose} mode. Not the
         * inverse of the parser — it does not round-trip — purely a diagnostic aid.
         */
        static String describe(NonExistencePredicate p) {
            return switch (p) {
                case NonExistencePredicate.SchemaHashMatches s ->
                        "schemaHash=" + HexFormat.of().formatHex(s.schemaHash());
                case NonExistencePredicate.IntendedAfterContains i ->
                        "intendedAfter=" + HexFormat.of().formatHex(i.eventHash());
                case NonExistencePredicate.SignedBy s ->
                        "signedBy=" + HexFormat.of().formatHex(s.producerFingerprint());
                case NonExistencePredicate.PayloadContainsPattern p2 ->
                        "payload=" + HexFormat.of().formatHex(p2.pattern());
                case NonExistencePredicate.And a -> {
                    StringBuilder sb = new StringBuilder("(");
                    boolean first = true;
                    for (NonExistencePredicate child : a.predicates()) {
                        if (!first) sb.append(" AND ");
                        sb.append(describe(child));
                        first = false;
                    }
                    yield sb.append(")").toString();
                }
                case NonExistencePredicate.Or o -> {
                    StringBuilder sb = new StringBuilder("(");
                    boolean first = true;
                    for (NonExistencePredicate child : o.predicates()) {
                        if (!first) sb.append(" OR ");
                        sb.append(describe(child));
                        first = false;
                    }
                    yield sb.append(")").toString();
                }
            };
        }
    }
}
