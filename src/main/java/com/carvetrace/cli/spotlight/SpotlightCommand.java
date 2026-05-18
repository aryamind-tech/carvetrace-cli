/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.spotlight;

import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.report.proto.SpotlightProof;
import com.carvetrace.sdk.adapter.rocksdb.CarveEventEnvelopeCodec;
import com.carvetrace.verify.spotlight.SpotlightProofBuilder;
import com.carvetrace.verify.spotlight.render.SpotlightRenderers;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import org.rocksdb.Options;
import org.rocksdb.RocksDB;
import org.rocksdb.RocksDBException;
import org.rocksdb.RocksIterator;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace prove-event} — produce a portable single-event spotlight proof for a given
 * tx-id, suitable for a customer dispute / single-transaction audit. Output is signed by the
 * producer's chain (Merkle inclusion against the chain root) ; v0.1.1 does NOT additionally
 * sign-with-operator the spotlight envelope (Phase 6.1's `carvetrace verify` will support both
 * spotlight + report-with-spotlight wrapping flows).
 */
@Command(
        name = "prove-event",
        description = "Produce a spotlight proof for a single event by tx-id.",
        mixinStandardHelpOptions = true)
public final class SpotlightCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(
            names = "--carve-data",
            required = true,
            description = "Path to the producer's RocksDB data dir.")
    Path carveData;

    @Option(
            names = "--producer-id",
            description = "Producer id (default: \"default\")",
            defaultValue = "default")
    String producerId;

    @Option(names = "--shard-id", description = "Shard id (default: 0)", defaultValue = "0")
    int shardId;

    @Option(names = "--tx-id", required = true, description = "Transaction id to spotlight.")
    String txId;

    @Option(
            names = "--tx-id-field",
            required = true,
            description = "Payload JSON field name carrying the tx-id.")
    String txIdField;

    @Option(names = "--output", required = true, description = "Output file path.")
    Path output;

    @Option(
            names = "--format",
            description = "Output format : html | pdf | markdown | json" + " (default: pdf)",
            defaultValue = "pdf")
    String format;

    @Option(
            names = "--read-only",
            description = "Open the RocksDB envelope log in read-only mode (default: secondary)")
    boolean readOnly;

    @Option(names = "--verbose", description = "Verbose output")
    boolean verbose;

    @Option(
            names = "--track-emission",
            description =
                    "After writing the spotlight proof, append a ReportEmittedEvent to the"
                            + " chain. Requires --signing-key + the live producer writer to be"
                            + " stopped (RocksDB single-writer).")
    boolean trackEmission;

    @Option(
            names = "--signing-key",
            description = "PKCS#8 PEM EC private key (only required when --track-emission is set).")
    Path signingKey;

    @Override
    public Integer call() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();

        if (!Files.isDirectory(carveData)) {
            err.println("carve-data dir not found: " + carveData);
            return 3;
        }
        if (!List.of("html", "pdf", "markdown", "json").contains(format.toLowerCase())) {
            err.println("unknown --format: " + format);
            return 3;
        }

        try {
            return doRun(out, err);
        } catch (Exception e) {
            err.println("prove-event failed: " + e.getMessage());
            return 3;
        }
    }

    private int doRun(PrintWriter out, PrintWriter err) throws Exception {
        RocksDB.loadLibrary();
        Path envDir = carveData.resolve("envelopes");
        if (!Files.exists(envDir)) {
            err.println("no envelope log at " + envDir + " — was this dir written by v0.1.1+ ?");
            return 3;
        }

        // Walk the envelope log, decode every event, find the one whose payload's txIdField
        // matches.
        ObjectMapper mapper = new ObjectMapper();
        List<CarveEvent> segment = new ArrayList<>();
        Integer matchIndex = null;
        try (Options options = new Options().setCreateIfMissing(false)) {
            RocksDB db;
            Path secondary =
                    readOnly
                            ? null
                            : Files.createTempDirectory("carvetrace-spotlight-secondary-")
                                    .toAbsolutePath();
            try {
                db =
                        readOnly
                                ? RocksDB.openReadOnly(options, envDir.toString())
                                : RocksDB.openAsSecondary(
                                        options, envDir.toString(), secondary.toString());
            } catch (RocksDBException e) {
                err.println("failed to open RocksDB envelope log: " + e.getMessage());
                return 3;
            }
            try (db;
                    RocksIterator it = db.newIterator()) {
                it.seekToFirst();
                int idx = 0;
                while (it.isValid()) {
                    CarveEvent ev = CarveEventEnvelopeCodec.decode(it.value());
                    segment.add(ev);
                    if (matchIndex == null) {
                        try {
                            JsonNode node = mapper.readTree(ev.payload());
                            JsonNode txIdNode = node.get(txIdField);
                            if (txIdNode != null && txId.equals(txIdNode.asText())) {
                                matchIndex = idx;
                            }
                        } catch (Exception ignored) {
                            // payload not json → not a match
                        }
                    }
                    it.next();
                    idx++;
                }
            }
        }

        if (matchIndex == null) {
            err.println(
                    "no event matching --tx-id '"
                            + txId
                            + "' (field '"
                            + txIdField
                            + "') in"
                            + " carve-data "
                            + carveData);
            return 3;
        }

        long generatedAtHlc = System.currentTimeMillis();
        SpotlightProof proof =
                SpotlightProofBuilder.build(
                        segment, matchIndex, txId, txIdField, carveData.toString(), generatedAtHlc);

        Map<String, byte[]> outputs = new LinkedHashMap<>();
        switch (format.toLowerCase()) {
            case "html" -> outputs.put("html", SpotlightRenderers.renderHtml(proof));
            case "pdf" -> outputs.put("pdf", SpotlightRenderers.renderPdf(proof));
            case "markdown" -> outputs.put("markdown", SpotlightRenderers.renderMarkdown(proof));
            case "json" -> outputs.put("json", SpotlightRenderers.renderJson(proof));
            default -> throw new IllegalStateException("unknown format: " + format);
        }
        for (Map.Entry<String, byte[]> e : outputs.entrySet()) {
            Files.write(output, e.getValue());
            if (verbose) out.println("wrote " + output + " (" + e.getValue().length + " bytes)");
        }
        if (verbose) {
            out.println(
                    "spotlight built : tx="
                            + txId
                            + " leafIndex="
                            + matchIndex
                            + " segment="
                            + segment.size());
        }
        if (trackEmission) {
            if (signingKey == null) {
                err.println(
                        "warning : --track-emission requires --signing-key ; skipping chain trace");
            } else {
                try {
                    long size = java.nio.file.Files.size(output);
                    com.carvetrace.protocol.event.EventHash trackingHash =
                            com.carvetrace.cli.aiact.ReportEmissionTracker.emit(
                                    carveData,
                                    signingKey,
                                    producerId,
                                    shardId,
                                    "spotlight-proof",
                                    new byte[0],
                                    output,
                                    format,
                                    0L,
                                    0L,
                                    "",
                                    false,
                                    size);
                    out.println("ReportEmittedEvent tracked : " + trackingHash.toHex());
                } catch (Exception e) {
                    err.println(
                            "warning : --track-emission failed (continuing) : " + e.getMessage());
                }
            }
        }
        return 0;
    }
}
