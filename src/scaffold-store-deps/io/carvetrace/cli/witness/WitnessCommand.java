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
package com.carvetrace.cli.witness;

import com.carvetrace.store.crypto.KeyManager;
import com.carvetrace.store.producer.ProducerContext;
import com.carvetrace.store.witness.WitnessRunner;
import com.carvetrace.store.witness.analysis.AnalysisFlag;
import com.carvetrace.verify.spec.CtpWitnessProof;
import com.carvetrace.verify.spec.SchemaRegistry;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace witness} — generate a Native Mode {@code .ctp} proof from the local Carvetrace Store (spec
 * v2.3 §24.3, prompt 05.02). The command resolves the producer's data directory and signing key,
 * opens a read-only {@link ProducerContext}, calls {@link WitnessRunner#run}, and writes the
 * resulting {@code .ctp} bytes to {@code --output}.
 *
 * <p>Date arguments accept either ISO-8601 instants ({@code 2026-12-31T23:59:59Z}) or local dates
 * ({@code 2026-12-31}, interpreted as the start of that day in UTC). The CLI converts both to
 * milliseconds since the epoch and passes them to the generator as the HLC range. For v1 the HLC is
 * wall-clock-aligned, so this conversion is loss-free; if the HLC implementation changes in a
 * future spec revision, this code is the single place that needs to change.
 */
@Command(
        name = "witness",
        description = "Generate a portable .ctp proof for a producer's events in a time range.",
        mixinStandardHelpOptions = true)
public final class WitnessCommand implements Callable<Integer> {

    /** Default shard for single-shard producers — matches the convention in the tag subcommand. */
    static final int DEFAULT_SHARD = 0;

    static final long DEFAULT_SEGMENT_SIZE = ProducerContext.DEFAULT_SEGMENT_SIZE;

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(
            names = "--log",
            required = true,
            description = "Logical chain identifier recorded in subject.log (e.g. 'payments').")
    String log;

    @Option(
            names = "--from",
            required = true,
            description = "Lower HLC bound. ISO-8601 instant or local date (UTC midnight).")
    String fromText;

    @Option(
            names = "--to",
            required = true,
            description = "Upper HLC bound. ISO-8601 instant or local date (UTC end-of-day).")
    String toText;

    @Option(
            names = "--reason",
            required = true,
            description = "Audit reason (e.g. 'year-end audit'). Recorded in proof transcript.")
    String reason;

    @Option(
            names = "--output",
            required = true,
            description = "Destination .ctp file. Overwrites if it exists.")
    Path outputFile;

    @Option(
            names = "--producer",
            required = true,
            description = "Producer whose events the proof covers.",
            defaultValue = "${env:CARVETRACE_PRODUCER}")
    String producerId;

    @Option(
            names = "--data-dir",
            required = true,
            description = "Base data directory (the producer's events live under <data-dir>/).",
            defaultValue = "${env:CARVETRACE_DATA_DIR}")
    Path dataDir;

    @Option(
            names = "--sign-with",
            required = true,
            description = "Path to the witness's encrypted PKCS#8 private key (PEM).")
    Path privateKeyFile;

    @Option(
            names = "--public-key",
            description = "Path to the witness's public key (PEM). Defaults to <sign-with>.pub.")
    Path publicKeyFile;

    @Option(
            names = "--key-passphrase",
            description =
                    "Passphrase for the encrypted private key. Defaults to CARVETRACE_KEY_PASSPHRASE.",
            interactive = true,
            defaultValue = "${env:CARVETRACE_KEY_PASSPHRASE}",
            arity = "0..1")
    char[] passphrase;

    @Option(
            names = "--analysis",
            description =
                    "Comma-separated list of T31 analyses to compute and embed: "
                            + "corroboration, timing, causal. Empty by default (no analyses).")
    String analysisCsv;

    @Override
    public Integer call() throws Exception {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();

        long fromHlc;
        long toHlc;
        try {
            fromHlc = parseInstantOrDate(fromText, /* endOfDay= */ false);
            toHlc = parseInstantOrDate(toText, /* endOfDay= */ true);
        } catch (DateTimeParseException e) {
            err.println("error: " + e.getMessage());
            return 2;
        }
        if (fromHlc > toHlc) {
            err.println("error: --from is after --to");
            return 2;
        }

        if (passphrase == null || passphrase.length == 0) {
            err.println(
                    "error: --key-passphrase is required (or set CARVETRACE_KEY_PASSPHRASE,"
                            + " or omit the value to be prompted interactively)");
            return 2;
        }

        Path effectivePublicKey =
                publicKeyFile != null ? publicKeyFile : siblingPublicKey(privateKeyFile);
        if (!Files.isRegularFile(effectivePublicKey)) {
            err.println(
                    "error: public key not found at "
                            + effectivePublicKey
                            + " (pass --public-key to override)");
            return 2;
        }

        KeyManager km = new KeyManager();
        PrivateKey priv = km.loadPrivateKey(privateKeyFile, passphrase);
        PublicKey pub = km.loadPublicKey(effectivePublicKey);
        KeyPair keyPair = new KeyPair(pub, priv);

        try (ProducerContext ctx =
                ProducerContext.open(
                        dataDir, producerId, DEFAULT_SHARD, DEFAULT_SEGMENT_SIZE, keyPair)) {

            // SchemaRegistry projection: v1 emits an empty registry. The store-side resolver
            // can populate this once schema coverage is wired through ProducerContext; for the
            // MVP CLI flow, an empty registry is conformant per CTP §4.6.
            SchemaRegistry schemas = SchemaRegistry.getDefaultInstance();

            java.util.Set<AnalysisFlag> analysisFlags;
            try {
                analysisFlags = AnalysisFlag.parse(analysisCsv == null ? "" : analysisCsv);
            } catch (IllegalArgumentException e) {
                err.println("error: " + e.getMessage());
                return 2;
            }

            CtpWitnessProof proof =
                    WitnessRunner.run(
                            ctx,
                            priv,
                            pub,
                            schemas,
                            log,
                            producerId,
                            fromHlc,
                            toHlc,
                            reason,
                            outputFile,
                            analysisFlags);

            out.println(
                    "wrote "
                            + outputFile
                            + " ("
                            + proof.getSubject().getEventCount()
                            + " events, fingerprint "
                            + abbreviated(proof.getProducer().getKeyFingerprint())
                            + ")");
            return 0;
        }
    }

    static long parseInstantOrDate(String text, boolean endOfDay) {
        if (text == null || text.isBlank()) {
            throw new DateTimeParseException("must not be empty", "", 0);
        }
        // Try full instant first.
        try {
            return Instant.parse(text).toEpochMilli();
        } catch (DateTimeParseException ignored) {
            // Fall through to date-only.
        }
        try {
            LocalDate date = LocalDate.parse(text);
            OffsetDateTime moment =
                    endOfDay
                            ? date.atTime(23, 59, 59).atOffset(ZoneOffset.UTC)
                            : date.atStartOfDay().atOffset(ZoneOffset.UTC);
            return moment.toInstant().toEpochMilli();
        } catch (DateTimeParseException e) {
            throw new DateTimeParseException(
                    "unparseable date/instant: '" + text + "' — expected ISO-8601", text, 0);
        }
    }

    static Path siblingPublicKey(Path privateKeyFile) {
        return privateKeyFile.resolveSibling(privateKeyFile.getFileName().toString() + ".pub");
    }

    private static String abbreviated(String fingerprint) {
        if (fingerprint == null || fingerprint.length() <= 12) {
            return fingerprint;
        }
        return fingerprint.substring(0, 12) + "…";
    }
}
