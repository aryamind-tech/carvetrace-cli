/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import com.carvetrace.protocol.ai.proto.BiometricMatchEvent;
import com.carvetrace.protocol.ai.proto.MatchOutcome;
import com.carvetrace.protocol.producer.WriteResult;
import com.carvetrace.sdk.adapter.rocksdb.RocksDbProducerContext;
import com.carvetrace.sdk.aiact.AiActEvents;
import com.google.protobuf.ByteString;
import java.io.PrintWriter;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace biometric-attest} — emit a signed {@link BiometricMatchEvent} for Article 12.4
 * traceability. Privacy-by-design : only template HASHES, never raw biometric data.
 */
@Command(
        name = "biometric-attest",
        description =
                "Emit a signed BiometricMatchEvent (biometric-match-provenance). Only template"
                        + " hashes are stored, never raw biometric data.",
        mixinStandardHelpOptions = true)
public final class BiometricAttestCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(names = "--carve-data", required = true, description = "RocksDB data dir.")
    Path carveData;

    @Option(names = "--producer-id", defaultValue = "default")
    String producerId;

    @Option(names = "--shard-id", defaultValue = "0")
    int shardId;

    @Option(names = "--signing-key", required = true, description = "PKCS#8 PEM EC private key.")
    Path signingKey;

    @Option(names = "--match-session-id", required = true)
    String matchSessionId;

    @Option(
            names = "--match-purpose",
            required = true,
            description = "verification | identification | watchlist-check")
    String matchPurpose;

    @Option(names = "--model-id", required = true)
    String modelId;

    @Option(names = "--model-version", required = true)
    String modelVersion;

    @Option(
            names = "--model-version-hash",
            required = true,
            description = "Hex SHA-256 of the matcher model (32 bytes / 64 hex chars).")
    String modelVersionHash;

    @Option(
            names = "--reference-database-id",
            required = true,
            description = "Reference DB identifier (e.g. 'schengen-watchlist-2026-Q2').")
    String referenceDatabaseId;

    @Option(
            names = "--reference-database-snapshot-hash",
            required = true,
            description = "Hex SHA-256 of the DB snapshot (32 bytes / 64 hex chars).")
    String referenceDatabaseSnapshotHash;

    @Option(
            names = "--reference-database-event-hash",
            defaultValue = "",
            description = "Hex SHA-256 of the DatasetReferenceEvent recording the DB.")
    String referenceDatabaseEventHash;

    @Option(
            names = "--input-template-hash",
            required = true,
            description = "Hex SHA-256 of the input template (32 bytes / 64 hex chars). Never raw.")
    String inputTemplateHash;

    @Option(
            names = "--input-modality",
            required = true,
            description = "face | fingerprint | iris | voice | gait")
    String inputModality;

    @Option(names = "--input-capture-device-id", required = true)
    String inputCaptureDeviceId;

    @Option(
            names = "--input-subject-pseudonym",
            defaultValue = "",
            description = "Operator-pseudonymized subject identifier (HMAC hex). Never PII.")
    String inputSubjectPseudonym;

    @Option(
            names = "--outcome",
            required = true,
            description = "MATCH_FOUND | NO_MATCH | AMBIGUOUS | ERROR")
    String outcome;

    @Option(names = "--match-threshold-used", defaultValue = "0.0")
    double matchThresholdUsed;

    @Option(
            names = "--final-decision",
            required = true,
            description = "MATCH_ACCEPTED | NO_MATCH | REQUIRES_OVERSIGHT | REJECTED")
    String finalDecision;

    @Option(
            names = "--legal-basis",
            required = true,
            description = "Legal basis citation, e.g. 'Annex III §1(a)'.")
    String legalBasis;

    @Option(
            names = "--operator-purpose",
            required = true,
            description = "Free-text purpose (e.g. 'border control', 'access control').")
    String operatorPurpose;

    @Option(
            names = "--high-risk-biometric",
            description = "Set when system is Annex III high-risk.")
    boolean highRiskBiometric;

    @Option(
            names = "--real-time-in-public",
            description = "Set when match is real-time in publicly accessible space (Article 5).")
    boolean realTimeInPublic;

    @Option(
            names = "--decision-referenced-oversight",
            defaultValue = "",
            description = "Hex SHA-256 of HumanOversightEvent (required when outcome=AMBIGUOUS).")
    String decisionReferencedOversight;

    @Override
    public Integer call() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();
        try {
            byte[] tmplHash = AiActWriteSupport.hexDecode(inputTemplateHash);
            if (tmplHash.length != 32) {
                err.println(
                        "--input-template-hash must decode to 32 bytes (got "
                                + tmplHash.length
                                + ") — refusing on privacy grounds");
                return 3;
            }
            byte[] modelHash = AiActWriteSupport.hexDecode(modelVersionHash);
            byte[] refDbSnap = AiActWriteSupport.hexDecode(referenceDatabaseSnapshotHash);
            byte[] refDbEvent = AiActWriteSupport.hexDecode(referenceDatabaseEventHash);
            byte[] oversight = AiActWriteSupport.hexDecode(decisionReferencedOversight);
            BiometricMatchEvent event =
                    BiometricMatchEvent.newBuilder()
                            .setMatchSessionId(matchSessionId)
                            .setMatchHlc(System.currentTimeMillis())
                            .setMatchPurpose(matchPurpose)
                            .setModelId(modelId)
                            .setModelVersion(modelVersion)
                            .setModelVersionHash(ByteString.copyFrom(modelHash))
                            .setReferenceDatabaseId(referenceDatabaseId)
                            .setReferenceDatabaseSnapshotHash(ByteString.copyFrom(refDbSnap))
                            .setReferenceDatabaseEventHash(ByteString.copyFrom(refDbEvent))
                            .setInputTemplateHash(ByteString.copyFrom(tmplHash))
                            .setInputModality(inputModality)
                            .setInputCaptureDeviceId(inputCaptureDeviceId)
                            .setInputSubjectPseudonym(
                                    ByteString.copyFromUtf8(inputSubjectPseudonym))
                            .setOutcome(MatchOutcome.valueOf("MATCH_OUTCOME_" + outcome))
                            .setMatchThresholdUsed(matchThresholdUsed)
                            .setFinalDecision(finalDecision)
                            .setLegalBasis(legalBasis)
                            .setOperatorPurpose(operatorPurpose)
                            .setHighRiskBiometric(highRiskBiometric)
                            .setRealTimeInPublic(realTimeInPublic)
                            .setDecisionReferencedOversight(ByteString.copyFrom(oversight))
                            .build();
            try (RocksDbProducerContext ctx =
                    AiActWriteSupport.openWriter(producerId, shardId, carveData, signingKey)) {
                WriteResult res = AiActEvents.writeBiometricMatch(ctx, event, List.of());
                out.println("BiometricMatchEvent written : hash=" + res.eventHash().toHex());
                return 0;
            }
        } catch (IllegalArgumentException e) {
            err.println("biometric-attest invalid input: " + e.getMessage());
            return 3;
        } catch (Exception e) {
            err.println("biometric-attest failed: " + e.getMessage());
            return 3;
        }
    }
}
