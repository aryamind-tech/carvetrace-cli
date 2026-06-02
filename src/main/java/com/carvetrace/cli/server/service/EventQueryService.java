/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.EventDetailDto;
import com.carvetrace.cli.server.dto.EventSummaryDto;
import com.carvetrace.cli.server.dto.PageResultDto;
import com.carvetrace.cli.server.error.NotFoundException;
import com.carvetrace.cli.server.persistence.EnvelopeLogReader;
import com.carvetrace.cli.server.persistence.PayloadFieldIndexReader;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.verify.article12.classifier.EventTypeClassifier;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.stereotype.Service;

/**
 * Reads events from the producer's envelope log via {@link EnvelopeLogReader} so the REST layer
 * returns full chain envelopes (parent hash, schema hash, fingerprint, signature, causal links).
 *
 * <p>Iteration walks the envelope log in seq order; tx-id lookup walks the chain in O(N) on each
 * call (envelope payloads carry the tx-id field by convention, default key {@code tx_id}). A side
 * index lands in v0.3.
 */
@Service
public class EventQueryService {

    private static final HexFormat HEX = HexFormat.of();
    private static final String DEFAULT_TX_FIELD = "tx_id";

    private final CarveTraceProperties props;

    public EventQueryService(CarveTraceProperties props) {
        this.props = props;
    }

    public PageResultDto<EventSummaryDto> page(
            Optional<String> cursor,
            int limit,
            Optional<String> typeFilter,
            Optional<Long> fromHlc,
            Optional<Long> toHlc)
            throws IOException {
        long startSeq = cursor.map(Long::parseLong).orElse(-1L);
        List<EventSummaryDto> out = new ArrayList<>();
        long nextCursor = startSeq;
        boolean hasMore = false;
        try (EnvelopeLogReader reader = new EnvelopeLogReader(Path.of(props.getDataPath()))) {
            long seq = -1L;
            for (Iterator<CarveEvent> it = reader.iterator(); it.hasNext(); ) {
                CarveEvent ev = it.next();
                seq++;
                if (seq <= startSeq) continue;
                if (fromHlc.isPresent() && ev.hlc() < fromHlc.get()) continue;
                if (toHlc.isPresent() && ev.hlc() > toHlc.get()) continue;
                String eventType = extractEventType(ev);
                if (typeFilter.isPresent()
                        && !typeFilter.get().isBlank()
                        && !typeFilter.get().equals(eventType)) {
                    continue;
                }
                if (out.size() == limit) {
                    hasMore = true;
                    break;
                }
                out.add(toSummary(ev, seq, eventType));
                nextCursor = seq;
            }
        } catch (IOException io) {
            // Empty / not-yet-initialised envelope log = empty page. Same
            // treatment as chainHead() and eventsByType() above.
            if (io.getMessage() == null || !io.getMessage().contains("no envelope log")) throw io;
        }
        return new PageResultDto<>(out, hasMore ? String.valueOf(nextCursor) : null, hasMore);
    }

    /**
     * Look up events via the payload-field side-index ({@code idx:...} keys in the eventLog).
     *
     * <p>Value comparison is case-insensitive (the index keys are lowercased at write time).
     * Returns events in HLC-ascending order. Cursor pagination : pass the {@code nextCursor} from
     * the previous result as {@code cursor} on the next call ; the cursor encodes the last returned
     * event's HLC, and the index scan resumes strictly after it.
     */
    public PageResultDto<EventSummaryDto> findByField(
            byte[] schemaHash, String field, String value, Optional<String> cursor, int limit)
            throws IOException {
        Long fromHlcExclusive = cursor.filter(s -> !s.isBlank()).map(Long::parseLong).orElse(null);
        List<EventSummaryDto> out = new ArrayList<>();
        long lastHlc = -1L;
        boolean hasMore = false;
        try (PayloadFieldIndexReader idx =
                        new PayloadFieldIndexReader(Path.of(props.getDataPath()));
                EnvelopeLogReader env = new EnvelopeLogReader(Path.of(props.getDataPath()))) {
            // Over-fetch by 1 to detect hasMore : if the index has exactly `limit+1` matches we
            // know another page is available, but we only materialise the first `limit` into the
            // response (the +1 entry stays on the index iterator).
            List<PayloadFieldIndexReader.HashAtHlc> hashes =
                    idx.findEventHashesPaged(schemaHash, field, value, fromHlcExclusive, limit + 1);
            if (hashes.isEmpty()) return new PageResultDto<>(List.of(), null, false);
            hasMore = hashes.size() > limit;
            if (hasMore) hashes = hashes.subList(0, limit);
            // Walk the envelope log once and pick events whose hash is in the lookup set. Cheaper
            // than N byHash() calls which would each open + close a RocksIterator.
            java.util.Map<String, Long> wantedHlcByHex = new java.util.HashMap<>(hashes.size());
            for (PayloadFieldIndexReader.HashAtHlc h : hashes) {
                wantedHlcByHex.put(HEX.formatHex(h.eventHash()), h.hlc());
            }
            long seq = -1L;
            for (Iterator<CarveEvent> it = env.iterator(); it.hasNext(); ) {
                CarveEvent ev = it.next();
                seq++;
                String hex = HEX.formatHex(ev.hash().toByteArray());
                Long hlc = wantedHlcByHex.get(hex);
                if (hlc != null) {
                    out.add(toSummary(ev, seq, extractEventType(ev)));
                    if (hlc > lastHlc) lastHlc = hlc;
                    if (out.size() == hashes.size()) break;
                }
            }
        } catch (IOException io) {
            // Empty data dir = empty result. Same treatment as page().
            if (io.getMessage() == null
                    || (!io.getMessage().contains("no envelope log")
                            && !io.getMessage().contains("no event log"))) throw io;
        }
        String nextCursor = hasMore && lastHlc >= 0 ? String.valueOf(lastHlc) : null;
        return new PageResultDto<>(out, nextCursor, hasMore);
    }

    public EventDetailDto byHash(String hash) throws IOException {
        // F1 crypto-visible : single chain walk computes target detail + nextHash + nearest
        // TSA anchor bounds (pre/post). We look up the External TSA anchor schema-hash to
        // identify TSA anchor events on the chain.
        byte[] tsaSchemaHash =
                com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.EXTERNAL_TIME_ANCHOR;
        CarveEvent target = null;
        long targetSeq = -1L;
        String nextHash = null;
        Long preAnchorHlc = null;
        Long postAnchorHlc = null;
        try (EnvelopeLogReader reader = new EnvelopeLogReader(Path.of(props.getDataPath()))) {
            long seq = -1L;
            for (Iterator<CarveEvent> it = reader.iterator(); it.hasNext(); ) {
                CarveEvent ev = it.next();
                seq++;
                boolean isTsa = java.util.Arrays.equals(ev.schemaHash(), tsaSchemaHash);
                if (target == null) {
                    if (HEX.formatHex(ev.hash().toByteArray()).equalsIgnoreCase(hash)) {
                        target = ev;
                        targetSeq = seq;
                    } else if (isTsa) {
                        preAnchorHlc = ev.hlc();
                    }
                } else {
                    if (nextHash == null) {
                        nextHash = HEX.formatHex(ev.hash().toByteArray());
                    }
                    if (isTsa && postAnchorHlc == null) {
                        postAnchorHlc = ev.hlc();
                        break;
                    }
                }
            }
        }
        if (target == null) {
            throw new NotFoundException("event not found: hash=" + hash);
        }
        return toDetailFull(target, targetSeq, nextHash, preAnchorHlc, postAnchorHlc);
    }

    public EventDetailDto byTxId(String txId) throws IOException {
        try (EnvelopeLogReader reader = new EnvelopeLogReader(Path.of(props.getDataPath()))) {
            long seq = -1L;
            for (Iterator<CarveEvent> it = reader.iterator(); it.hasNext(); ) {
                CarveEvent ev = it.next();
                seq++;
                if (txId.equals(extractTxId(ev))) return toDetail(ev, seq);
            }
        }
        throw new NotFoundException("event not found: txId=" + txId);
    }

    public Map<String, Object> chainHead() throws IOException {
        Map<String, Object> head = new LinkedHashMap<>();
        long count = 0;
        long lastHlc = -1L;
        long firstHlc = -1L;
        String lastHash = "";
        try (EnvelopeLogReader reader = new EnvelopeLogReader(Path.of(props.getDataPath()))) {
            for (Iterator<CarveEvent> it = reader.iterator(); it.hasNext(); ) {
                CarveEvent ev = it.next();
                count++;
                if (firstHlc < 0) firstHlc = ev.hlc();
                lastHlc = ev.hlc();
                lastHash = HEX.formatHex(ev.hash().toByteArray());
            }
        } catch (IOException io) {
            // Empty envelope log = zero events. Return zeroed map.
            if (!io.getMessage().contains("no envelope log")) throw io;
        }
        head.put("count", count);
        head.put("lastHlc", lastHlc);
        head.put("firstHlc", firstHlc);
        head.put("lastHash", lastHash);
        return head;
    }

    public Map<String, Long> eventsByType() throws IOException {
        Map<String, Long> counts = new LinkedHashMap<>();
        try (EnvelopeLogReader reader = new EnvelopeLogReader(Path.of(props.getDataPath()))) {
            for (Iterator<CarveEvent> it = reader.iterator(); it.hasNext(); ) {
                String t = extractEventType(it.next());
                counts.merge(t == null ? "(untyped)" : t, 1L, Long::sum);
            }
        } catch (IOException io) {
            if (!io.getMessage().contains("no envelope log")) throw io;
        }
        return counts;
    }

    public long sizeBytes() {
        Path data = Path.of(props.getDataPath());
        long[] total = {0};
        try {
            Files.walk(data)
                    .filter(Files::isRegularFile)
                    .forEach(
                            p -> {
                                try {
                                    total[0] += Files.size(p);
                                } catch (IOException ignored) {
                                }
                            });
        } catch (IOException ignored) {
        }
        return total[0];
    }

    /** Read the chain segment (every event) and return as a list for spotlight building. */
    public List<CarveEvent> readChainSegment() throws IOException {
        List<CarveEvent> all = new ArrayList<>();
        try (EnvelopeLogReader reader = new EnvelopeLogReader(Path.of(props.getDataPath()))) {
            for (Iterator<CarveEvent> it = reader.iterator(); it.hasNext(); ) {
                all.add(it.next());
            }
        }
        return all;
    }

    // --- mapping ---

    private EventSummaryDto toSummary(CarveEvent ev, long seq, String eventType) {
        return new EventSummaryDto(
                HEX.formatHex(ev.hash().toByteArray()),
                HEX.formatHex(ev.parentHash().toByteArray()),
                seq,
                ev.hlc(),
                eventType,
                HEX.formatHex(ev.schemaHash()),
                shortPreview(ev));
    }

    private EventDetailDto toDetail(CarveEvent ev, long seq) {
        return toDetailFull(ev, seq, null, null, null);
    }

    private EventDetailDto toDetailFull(
            CarveEvent ev, long seq, String nextHash, Long preAnchorHlc, Long postAnchorHlc) {
        List<String> intendedAfter = new ArrayList<>(ev.intendedAfter().size());
        for (EventHash h : ev.intendedAfter()) intendedAfter.add(HEX.formatHex(h.toByteArray()));
        String preUtc = preAnchorHlc == null ? null : hlcToUtc(preAnchorHlc);
        String postUtc = postAnchorHlc == null ? null : hlcToUtc(postAnchorHlc);
        // chainPositionValid : parent_hash present + non-zero (genesis allowed). Crypto verify
        // of the producer_signature against the canonical hash is deferred to a side path
        // (would require loading the producer public key per request — Level 2).
        boolean chainValid = ev.parentHash() != null && ev.parentHash().toByteArray().length == 32;
        return new EventDetailDto(
                HEX.formatHex(ev.hash().toByteArray()),
                HEX.formatHex(ev.parentHash().toByteArray()),
                seq,
                ev.hlc(),
                extractEventType(ev),
                HEX.formatHex(ev.schemaHash()),
                HEX.formatHex(ev.producerKeyFingerprint()),
                HEX.formatHex(ev.producerSignature()),
                HEX.formatHex(ev.payload()),
                fullPreview(ev),
                intendedAfter,
                nextHash,
                preAnchorHlc,
                preUtc,
                postAnchorHlc,
                postUtc,
                null, // signatureValid : Level 2, requires --public-key passthrough
                chainValid);
    }

    private static String hlcToUtc(long hlc) {
        return java.time.format.DateTimeFormatter.ISO_INSTANT.format(
                java.time.Instant.ofEpochMilli(hlc));
    }

    /**
     * Resolve an event's human-readable type label. Two paths, in order :
     *
     * <ol>
     *   <li><b>JSON scan</b> — legacy convention for producers whose payload is a JSON document
     *       with an {@code "event_type"} field (e.g. v0.2.x tests + JSON-shaped lifecycle events).
     *   <li><b>EventTypeClassifier</b> — the same classifier the report / bundle / coverage-report
     *       paths use. Resolves via the full schema-hash registry (model registration, dataset
     *       reference, bias monitoring, retention policy declaration / enforcement / proof,
     *       biometric match, etc.) PLUS proto auto-detection for AI session started/ended events
     *       whose payload parses as the canonical proto.
     * </ol>
     *
     * <p>Single source of truth : both the dashboard's {@code /chain/stats.eventsByType} and the
     * report's {@code event_manifest.event_type} resolve via the same classifier so they cannot
     * disagree. Before this consolidation (pre-2026-05-25), the dashboard used a smaller decoder
     * registry that bucketed dataset / bias / retention / session events as {@code (untyped)} even
     * though the report knew their types — a structural inconsistency between two classifiers for
     * the same job. Fixed by deferring to {@link EventTypeClassifier#classify}.
     *
     * <p>Returns {@code null} for genuinely unknown event types so callers see the historical
     * {@code null} contract for events outside both code paths.
     */
    /**
     * Public alias — same logic, exposed so other server services (notably {@link
     * com.carvetrace.cli.server.service.DashboardMetricsService}) route through the same single
     * source of truth instead of reinventing their own extractor. See {@link #extractEventType} for
     * the priority order. Returns {@code null} for genuinely unknown event types.
     */
    public static String resolveEventType(CarveEvent ev) {
        return extractEventType(ev);
    }

    private static String extractEventType(CarveEvent ev) {
        String fromJson = extractStringField(ev, "event_type");
        if (fromJson != null) return fromJson;
        String classified = EventTypeClassifier.DEFAULT.classify(ev.schemaHash(), ev.payload());
        if (classified == null || classified.isEmpty()) return null;
        return classified;
    }

    private static String extractTxId(CarveEvent ev) {
        return extractStringField(ev, DEFAULT_TX_FIELD);
    }

    private static String extractStringField(CarveEvent ev, String field) {
        // Lightweight scan — looks for "field":"value" in the payload's UTF-8 view.
        // This avoids pulling Jackson into the path for every event iteration.
        String s = new String(ev.payload(), StandardCharsets.UTF_8);
        String needle = "\"" + field + "\"";
        int i = s.indexOf(needle);
        if (i < 0) return null;
        int colon = s.indexOf(':', i + needle.length());
        if (colon < 0) return null;
        int quoteStart = s.indexOf('"', colon + 1);
        if (quoteStart < 0) return null;
        int quoteEnd = s.indexOf('"', quoteStart + 1);
        if (quoteEnd < 0) return null;
        return s.substring(quoteStart + 1, quoteEnd);
    }

    private static String shortPreview(CarveEvent ev) {
        return PayloadPreviewBuilder.truncate(PayloadPreviewBuilder.preview(ev), 120);
    }

    private static String fullPreview(CarveEvent ev) {
        return PayloadPreviewBuilder.preview(ev);
    }
}
