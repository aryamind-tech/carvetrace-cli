/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.report;

import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.report.proto.EventManifestEntry;
import com.carvetrace.protocol.report.proto.HumanOversightReference;
import com.carvetrace.verify.MerkleTree;
import com.carvetrace.verify.article12.classifier.EventTypeClassifier;
import com.google.protobuf.ByteString;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Collects {@link CarveEvent}s as they stream through the report iteration and produces both the
 * per-event {@link EventManifestEntry} list and the cross-reference {@link HumanOversightReference}
 * list for embedding in {@code CanonicalReport} (fields 25-26 added in USER.REPORT.UPGRADE.V2 Phase
 * 1).
 *
 * <p>Event-type detection is heuristic and best-effort : v0.1.2 chains do not carry a wire-level
 * event-type label (only an opaque schemaHash), so the report-side classifier inspects the payload
 * prefix. Today the only payload shape we can recognise structurally is the {@code
 * HumanOversightEvent} text format emitted by {@code OversightEmitter} (lines beginning with {@code
 * inference_event_hash=...}). Other events get an empty {@code event_type} string, which renderers
 * MUST display as {@code "—"} rather than a misleading guess.
 */
final class ReportEventManifestBuilder {

    private static final String OVERSIGHT_EVENT_TYPE = "ai.oversight.review";

    private final EventTypeClassifier classifier;

    ReportEventManifestBuilder() {
        this(EventTypeClassifier.DEFAULT);
    }

    ReportEventManifestBuilder(EventTypeClassifier classifier) {
        this.classifier = classifier;
    }

    private final List<EventManifestEntry> manifest = new ArrayList<>();
    private final List<HumanOversightReference> oversight = new ArrayList<>();
    // v0.1.2 Phase 2 range-completeness tracking : capture chain-link bounds
    // and per-event hashes for Merkle-root recomputation.
    private final List<byte[]> eventHashLeaves = new ArrayList<>();
    private byte[] firstParentHash = null; // for pre_range_chain_head
    private long firstChainSeq = 0;
    private long lastChainSeq = 0;
    private byte[] lastEventHash = null; // for post_range_chain_head

    void accept(CarveEvent event, int chainPosition) {
        byte[] payload = event.payload();
        String payloadStr = new String(payload, StandardCharsets.UTF_8);
        String eventType = classifier.classify(event.schemaHash(), payload);
        byte[] eventHash = event.hash().toByteArray();

        EventManifestEntry.Builder b =
                EventManifestEntry.newBuilder()
                        .setEventHash(ByteString.copyFrom(eventHash))
                        .setPayloadDigest(ByteString.copyFrom(sha256(payload)))
                        .setEventType(eventType)
                        .setSchemaHash(ByteString.copyFrom(event.schemaHash()))
                        .setHlc(event.hlc())
                        .setHlcUtc(toUtc(event.hlc()))
                        .setChainSeq(chainPosition);
        for (byte[] s : event.additionalSigners()) {
            b.addSignerFingerprints(ByteString.copyFrom(s));
        }
        manifest.add(b.build());
        eventHashLeaves.add(eventHash);

        if (firstParentHash == null) {
            firstParentHash = event.parentHash().toByteArray();
            firstChainSeq = chainPosition;
        }
        lastChainSeq = chainPosition;
        lastEventHash = eventHash;

        if (OVERSIGHT_EVENT_TYPE.equals(eventType)) {
            HumanOversightReference ref = parseOversight(payloadStr, eventHash, event.hlc());
            if (ref != null) {
                oversight.add(ref);
            }
        }
    }

    ManifestAndOversight build() {
        byte[] rangeRoot =
                eventHashLeaves.isEmpty() ? null : MerkleTree.computeRoot(eventHashLeaves);
        byte[] preChainHead = firstParentHash != null ? firstParentHash : new byte[32];
        byte[] postChainHead = lastEventHash != null ? lastEventHash : new byte[32];
        return new ManifestAndOversight(
                List.copyOf(manifest),
                List.copyOf(oversight),
                rangeRoot,
                firstChainSeq,
                lastChainSeq,
                preChainHead,
                postChainHead);
    }

    /**
     * Legacy inline classifier — kept for backward compat with existing callers and the test suite.
     * New code should use {@link EventTypeClassifier} directly which has registry +
     * proto-auto-detect + heuristic layers.
     */
    static String classify(String payloadStr) {
        if (payloadStr.startsWith("inference_event_hash=")) {
            return OVERSIGHT_EVENT_TYPE;
        }
        return "";
    }

    private static HumanOversightReference parseOversight(
            String payload, byte[] oversightHash, long oversightHlc) {
        Map<String, String> kv = parseKvLines(payload);
        String inferenceHex = kv.get("inference_event_hash");
        if (inferenceHex == null || inferenceHex.length() != 64) {
            return null;
        }
        byte[] referenced = hexDecode(inferenceHex);
        HumanOversightReference.Builder b =
                HumanOversightReference.newBuilder()
                        .setOversightEventHash(ByteString.copyFrom(oversightHash))
                        .setReferencedEventHash(ByteString.copyFrom(referenced))
                        .setOversightHlc(oversightHlc);
        String reviewer = kv.get("reviewer_key_fingerprint");
        if (reviewer != null) b.setReviewerFingerprint(reviewer);
        String action = kv.get("action");
        if (action != null) b.setAction(action);
        String rationale = kv.get("rationale");
        if (rationale != null) b.setRationale(rationale);
        return b.build();
    }

    private static Map<String, String> parseKvLines(String payload) {
        Map<String, String> out = new LinkedHashMap<>();
        for (String line : payload.split("\n")) {
            int eq = line.indexOf('=');
            if (eq <= 0) continue;
            out.put(line.substring(0, eq), line.substring(eq + 1));
        }
        return out;
    }

    private static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable on this JVM", e);
        }
    }

    private static byte[] hexDecode(String hex) {
        int n = hex.length() / 2;
        byte[] out = new byte[n];
        for (int i = 0; i < n; i++) {
            out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    private static String toUtc(long hlcMillis) {
        return DateTimeFormatter.ISO_INSTANT.format(Instant.ofEpochMilli(hlcMillis));
    }

    /**
     * Output bundle from {@link #build()}. {@code rangeMerkleRoot} is {@code null} for an empty
     * iteration ; ReportCommand must guard.
     */
    record ManifestAndOversight(
            List<EventManifestEntry> manifest,
            List<HumanOversightReference> oversightReferences,
            byte[] rangeMerkleRoot,
            long rangeFirstSeq,
            long rangeLastSeq,
            byte[] preRangeChainHead,
            byte[] postRangeChainHead) {}
}
