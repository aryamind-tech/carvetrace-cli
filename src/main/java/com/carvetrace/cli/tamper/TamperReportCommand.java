/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.tamper;

import com.carvetrace.cli.reconcile.carve.RocksDbCarveDataReader;
import com.carvetrace.cli.reconcile.report.CanonicalReportFromReconcileAdapter;
import com.carvetrace.cli.reconcile.report.PemKeyLoader;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.protocol.tamper.proto.TamperReport;
import com.carvetrace.protocol.tamper.proto.TamperType;
import com.carvetrace.verify.tamper.TamperReportSigner;
import com.carvetrace.verify.tamper.TamperWindowCalculator;
import com.google.protobuf.ByteString;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.Iterator;
import java.util.List;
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
        PrivateKey priv = PemKeyLoader.loadPrivate(signingKey);
        PublicKey pub = PemKeyLoader.publicFromPrivate(priv);
        byte[] fingerprint = PemKeyLoader.fingerprintOf(pub);

        long start = System.currentTimeMillis();
        long eventsChecked = 0;
        DivergenceFinding finding = null;
        EventHash lastSeenHash = null;
        RocksDbCarveDataReader.OpenMode mode =
                readOnly
                        ? RocksDbCarveDataReader.OpenMode.READ_ONLY
                        : RocksDbCarveDataReader.OpenMode.SECONDARY;
        try (RocksDbCarveDataReader reader =
                new RocksDbCarveDataReader(carveData, "<no-tx-id>", mode)) {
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
                        finding =
                                new DivergenceFinding(
                                        TamperType.TAMPER_CHAIN_LINK_BROKEN,
                                        ix.chainPosition(),
                                        e.hash().toByteArray(),
                                        expectedParent.toByteArray(),
                                        actualParent.toByteArray(),
                                        "event "
                                                + ix.chainPosition()
                                                + ".parent_hash != previous event.hash",
                                        "chain_integrity",
                                        e.hlc());
                        break;
                    }
                }
                lastSeenHash = e.hash();
            }
        }
        long durationMs = System.currentTimeMillis() - start;
        if (finding == null) {
            out.println(
                    "chain clean — no tamper-report emitted (checked "
                            + eventsChecked
                            + " events in "
                            + durationMs
                            + " ms)");
            return 1;
        }

        // Compute TSA window.
        List<TsaAnchor> anchors =
                tsaAnchorsDir != null
                        ? CanonicalReportFromReconcileAdapter.loadAnchorsFromDir(tsaAnchorsDir)
                        : List.of();
        TamperWindowCalculator.Window window =
                TamperWindowCalculator.compute(anchors, finding.divergenceHlc);

        long generatedAtHlc = System.currentTimeMillis();
        TamperReport.Builder b =
                TamperReport.newBuilder()
                        .setSchemaVersion("carvetrace.tamper-report.v1")
                        .setGeneratedAtHlc(generatedAtHlc)
                        .setGeneratedAtUtc(toUtc(generatedAtHlc))
                        .setProducerId(producerId)
                        .setProducerDisplayName(producerDisplayName)
                        .setProducerShardId(shardId)
                        .setProducerKeyFingerprint(ByteString.copyFrom(fingerprint))
                        .setCarveDataSource(carveData.toString())
                        .setType(finding.type)
                        .setFirstDivergenceSeq(finding.seq)
                        .setFirstDivergenceEventHash(ByteString.copyFrom(finding.eventHash))
                        .setExpectedParentHash(ByteString.copyFrom(finding.expectedParent))
                        .setActualParentHash(ByteString.copyFrom(finding.actualParent))
                        .setDivergenceReason(finding.reason)
                        .setAxisAttribution(finding.axis)
                        .setEventsChecked(eventsChecked)
                        .setCheckDurationMs(durationMs)
                        .setDetectionWindowUtc(window.windowText());
        window.preDivergenceAnchor().ifPresent(b::setPreDivergenceAnchor);
        window.postDivergenceAnchor().ifPresent(b::setPostDivergenceAnchor);

        TamperReport unsigned = b.build();
        Attestation att = TamperReportSigner.sign(unsigned, priv, fingerprint);
        TamperReport signed = unsigned.toBuilder().setAttestation(att).build();

        // Emit proto-binary bytes. The verifier reads back via TamperReport.parseFrom + the
        // TamperReportVerifier signature check. Binary keeps determinism, avoids a new
        // protobuf-java-util dependency on the CLI module, and matches the byte-identity
        // discipline used for CanonicalReport's signing payload.
        Files.write(output, signed.toByteArray());
        out.println(
                "tamper-report emitted : type="
                        + finding.type
                        + " divergence_seq="
                        + finding.seq
                        + " window="
                        + window.windowText()
                        + " → "
                        + output);
        return 0;
    }

    private static String toUtc(long hlcMillis) {
        return DateTimeFormatter.ISO_INSTANT.format(Instant.ofEpochMilli(hlcMillis));
    }

    private record DivergenceFinding(
            TamperType type,
            long seq,
            byte[] eventHash,
            byte[] expectedParent,
            byte[] actualParent,
            String reason,
            String axis,
            long divergenceHlc) {}
}
