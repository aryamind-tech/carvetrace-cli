/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.report;

import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.report.proto.EventManifestEntry;
import com.carvetrace.protocol.report.proto.HumanOversightReference;
import com.carvetrace.verify.MerkleTree;
import com.carvetrace.verify.article12.classifier.EventTypeClassifier;
import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Collects {@link CarveEvent}s as they stream through the report iteration and produces both the
 * per-event {@link EventManifestEntry} list and the cross-reference {@link HumanOversightReference}
 * list for embedding in {@code CanonicalReport} (fields 25-26 added in USER.REPORT.UPGRADE.V2 Phase
 * 1).
 *
 * <p>Event-type detection delegates entirely to {@link EventTypeClassifier} — the SDK's signed
 * {@code schema_hash} discriminator. CARVETRACE.SCHEMA_INTEGRITY Piece 0 follow-up (2026-06-03)
 * removed the historical text-prefix heuristic and the {@code OversightEmitter} text-format parser
 * ; the only legitimate oversight payload is now a typed {@link HumanOversightEvent} proto (emitted
 * by both the Java {@code OversightEmitter} after the Piece 0 reroute and the Python {@code
 * record_oversight} since v0.5). Events without a registered {@code schema_hash} get an empty
 * {@code event_type} string, which renderers MUST display as {@code "—"} rather than a misleading
 * guess.
 */
final class ReportEventManifestBuilder {

    /**
     * Labels the {@link EventTypeClassifier} returns for typed-proto oversight events. Both appear
     * in real chains today : the registry path returns {@code "ai.oversight"} (canonical), the
     * binary auto-detect fallback returns {@code "ai.oversight.review"} (legacy carry-over).
     * Recognise both ; emit oversight references for either.
     */
    private static final Set<String> OVERSIGHT_EVENT_TYPES =
            Set.of("ai.oversight", "ai.oversight.review");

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

        if (OVERSIGHT_EVENT_TYPES.contains(eventType)) {
            HumanOversightReference ref = parseOversight(payload, eventHash, event.hlc());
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
     * Parse a typed {@link HumanOversightEvent} from the chain event's payload bytes and project it
     * into the report-side {@link HumanOversightReference}. CARVETRACE.SCHEMA_INTEGRITY Piece 0
     * follow-up (2026-06-03) — the previous {@code Map<String, String> kv = parseKvLines(payload)}
     * text-format parser was removed alongside the text-prefix classifier ; the only legitimate
     * oversight payload is now a typed {@link HumanOversightEvent} proto. A parse failure returns
     * {@code null} (skip — the outer {@link EventTypeClassifier} already vouched for the type via
     * the signed {@code schema_hash}, so a payload that fails to parse here is malformed at the
     * source).
     */
    private static HumanOversightReference parseOversight(
            byte[] payload, byte[] oversightHash, long oversightHlc) {
        HumanOversightEvent ho;
        try {
            ho = HumanOversightEvent.parseFrom(payload);
        } catch (InvalidProtocolBufferException ex) {
            return null;
        }
        ByteString refHash = ho.getInferenceEventHash();
        if (refHash.size() != 32) {
            return null;
        }
        HumanOversightReference.Builder b =
                HumanOversightReference.newBuilder()
                        .setOversightEventHash(ByteString.copyFrom(oversightHash))
                        .setReferencedEventHash(refHash)
                        .setOversightHlc(oversightHlc);
        if (ho.getReviewerKeyFingerprint().size() == 32) {
            b.setReviewerFingerprint(toHex(ho.getReviewerKeyFingerprint().toByteArray()));
        }
        if (ho.getAction().getNumber() != 0) {
            b.setAction(ho.getAction().name());
        }
        if (!ho.getRationale().isEmpty()) {
            b.setRationale(ho.getRationale());
        }
        return b.build();
    }

    private static String toHex(byte[] b) {
        StringBuilder s = new StringBuilder(b.length * 2);
        for (byte x : b) s.append(String.format("%02x", x & 0xff));
        return s.toString();
    }

    private static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable on this JVM", e);
        }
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
