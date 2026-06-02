/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.tamper;

import com.carvetrace.cli.crypto.PemKeyLoader;
import com.carvetrace.cli.key.SigningKeyProviders;
import com.carvetrace.cli.persistence.RocksDbCarveDataReader;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.tamper.proto.TamperType;
import com.carvetrace.sdk.key.SigningKeyProvider;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Iterator;
import java.util.Optional;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace tamper-report} — walk the producer's RocksDB chain, detect the first integrity
 * divergence, and emit a signed {@link TamperReport} alert as JSON.
 *
 * <p>This is the operator-driven counterpart to the auto-emission flow described in the
 * USER.REPORT.UPGRADE.V2 Phase 3 plan. The deferred Spring TamperReportEmitter bean would emit the
 * same artefact reactively on a ChainIntegrityDivergenceEvent — this CLI gives operators an
 * immediate path to produce the same evidence without bringing up the full Spring stack.
 *
 * <p>Exit codes :
 *
 * <ul>
 *   <li>0 — divergence detected and a signed TamperReport was written.
 *   <li>1 — chain was clean ; no tamper-report needed.
 *   <li>3 — input error (missing carve-data, signing key unreadable, etc.).
 * </ul>
 */
@Command(
        name = "tamper-report",
        description =
                "Walk a CarveTrace RocksDB chain and emit a signed TamperReport if any"
                        + " integrity divergence is found. USER.REPORT.UPGRADE.V2 Phase 3.",
        mixinStandardHelpOptions = true)
public final class TamperReportCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(
            names = "--carve-data",
            required = true,
            description = "Path to the producer's RocksDB data dir.")
    Path carveData;

    @Option(names = "--producer-id", defaultValue = "default")
    String producerId;

    @Option(names = "--producer-display-name", defaultValue = "")
    String producerDisplayName;

    @Option(names = "--shard-id", defaultValue = "0")
    int shardId;

    @Option(
            names = "--signing-key",
            required = true,
            description = "PKCS#8 PEM EC private key used to sign the TamperReport.")
    Path signingKey;

    @Option(
            names = "--output",
            required = true,
            description =
                    "Output path for the signed TamperReport (proto-binary bytes ; suffix"
                            + " convention .tamp).")
    Path output;

    @Option(
            names = "--tsa-anchors-dir",
            description =
                    "Optional directory of .tsaa proto files used to compute the temporal"
                            + " detection window. Without this, detection_window_utc =="
                            + " \"unknown\".")
    Path tsaAnchorsDir;

    @Option(
            names = "--read-only",
            description =
                    "Open RocksDB read-only (default: secondary, safe alongside a live writer)")
    boolean readOnly;

    @Option(
            names = "--track-emission",
            description =
                    "After emitting the TamperReport file, append a ReportEmittedEvent to the"
                            + " chain (requires live producer writer to be stopped).")
    boolean trackEmission;

    @Override
    public Integer call() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();
        if (!Files.isDirectory(carveData)) {
            err.println("carve-data dir not found: " + carveData);
            return 3;
        }
        try {
            return doRun(out, err);
        } catch (Exception e) {
            err.println("tamper-report failed: " + e.getMessage());
            return 3;
        }
    }

    private int doRun(PrintWriter out, PrintWriter err) throws Exception {
        SigningKeyProvider keyProvider = SigningKeyProviders.fromPemPath(signingKey);
        PrivateKey priv = keyProvider.privateKey();
        PublicKey pub = keyProvider.publicKey();
        byte[] fingerprint = PemKeyLoader.fingerprintOf(pub);

        long start = System.currentTimeMillis();
        long eventsChecked = 0;
        TamperReportEmitter.Divergence divergence = null;
        EventHash lastSeenHash = null;
        RocksDbCarveDataReader.OpenMode mode =
                readOnly
                        ? RocksDbCarveDataReader.OpenMode.READ_ONLY
                        : RocksDbCarveDataReader.OpenMode.SECONDARY;
        try (RocksDbCarveDataReader reader = new RocksDbCarveDataReader(carveData, mode)) {
            Iterator<RocksDbCarveDataReader.IndexedCarveEvent> it =
                    reader.events(Optional.empty(), Optional.empty());
            while (it.hasNext()) {
                RocksDbCarveDataReader.IndexedCarveEvent ix = it.next();
                CarveEvent e = ix.event();
                eventsChecked++;
                if (lastSeenHash != null) {
                    EventHash expectedParent = lastSeenHash;
                    EventHash actualParent = e.parentHash();
                    if (!expectedParent.equals(actualParent)) {
                        divergence =
                                new TamperReportEmitter.Divergence(
                                        TamperType.TAMPER_CHAIN_LINK_BROKEN,
                                        ix.chainPosition(),
                                        e.hash().toByteArray(),
                                        expectedParent.toByteArray(),
                                        actualParent.toByteArray(),
                                        "event "
                                                + ix.chainPosition()
                                                + ".parent_hash != previous event.hash",
                                        "chain_integrity",
                                        e.hlc(),
                                        eventsChecked,
                                        0);
                        break;
                    }
                }
                lastSeenHash = e.hash();
            }
        }
        long durationMs = System.currentTimeMillis() - start;
        if (divergence == null) {
            out.println(
                    "chain clean — no tamper-report emitted (checked "
                            + eventsChecked
                            + " events in "
                            + durationMs
                            + " ms)");
            return 1;
        }

        TamperReportEmitter.Divergence withDuration =
                new TamperReportEmitter.Divergence(
                        divergence.type(),
                        divergence.firstDivergenceSeq(),
                        divergence.firstDivergenceEventHash(),
                        divergence.expectedParentHash(),
                        divergence.actualParentHash(),
                        divergence.reason(),
                        divergence.axisAttribution(),
                        divergence.divergenceHlc(),
                        eventsChecked,
                        durationMs);
        TamperReportEmitter.emit(
                producerId,
                producerDisplayName,
                shardId,
                fingerprint,
                carveData.toString(),
                priv,
                tsaAnchorsDir,
                withDuration,
                output);
        out.println(
                "tamper-report emitted : type="
                        + divergence.type()
                        + " divergence_seq="
                        + divergence.firstDivergenceSeq()
                        + " → "
                        + output);
        if (trackEmission) {
            try {
                long size = java.nio.file.Files.size(output);
                com.carvetrace.protocol.event.EventHash trackingHash =
                        com.carvetrace.cli.aiact.ReportEmissionTracker.emit(
                                carveData,
                                signingKey,
                                producerId,
                                shardId,
                                "tamper-report",
                                new byte[0],
                                output,
                                "proto",
                                divergence.divergenceHlc(),
                                divergence.divergenceHlc(),
                                "",
                                false,
                                size);
                out.println("ReportEmittedEvent tracked : " + trackingHash.toHex());
            } catch (Exception e) {
                err.println("warning : --track-emission failed (continuing) : " + e.getMessage());
            }
        }
        return 0;
    }
}
