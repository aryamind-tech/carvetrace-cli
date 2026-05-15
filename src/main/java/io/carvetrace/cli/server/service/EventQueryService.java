/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.service;

import io.carvetrace.cli.reconcile.carve.RocksDbCarveDataReader;
import io.carvetrace.cli.reconcile.ctp.CtpRecord;
import io.carvetrace.cli.server.config.CarveTraceProperties;
import io.carvetrace.cli.server.dto.EventDetailDto;
import io.carvetrace.cli.server.dto.EventSummaryDto;
import io.carvetrace.cli.server.dto.PageResultDto;
import io.carvetrace.cli.server.error.NotFoundException;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.stereotype.Service;

/**
 * Wraps {@link RocksDbCarveDataReader} so the REST layer reads events
 * from the customer's RocksDB without subprocessing the CLI.
 *
 * <p>v0.2.2 simplification — {@link CtpRecord} carries the reconcile-shape
 * projection (txId, payload map, hlc, hash, chainPosition); fields like
 * parentHash / signature / schemaHash / producerKeyFingerprint that the
 * web UI surfaces are reported as the SDK's metric data where available
 * and "unavailable in v0.2.2 web UI" otherwise. The full envelope view
 * lands in v0.3 when the chain reader exposes envelope bytes directly.
 */
@Service
public class EventQueryService {

    private static final String DEFAULT_TX_FIELD = "tx_id";

    private final CarveTraceProperties props;

    public EventQueryService(CarveTraceProperties props) {
        this.props = props;
    }

    public PageResultDto<EventSummaryDto> page(
            Optional<String> cursor, int limit, Optional<String> typeFilter)
            throws IOException {
        long startSeq = cursor.map(Long::parseLong).orElse(-1L);
        List<EventSummaryDto> out = new ArrayList<>();
        Long nextCursor = null;
        boolean hasMore = false;
        try (RocksDbCarveDataReader reader = openReader()) {
            Iterator<CtpRecord> it = reader.records(Optional.empty(), Optional.empty());
            while (it.hasNext()) {
                CtpRecord row = it.next();
                if (row.chainPosition() <= startSeq) continue;
                if (typeFilter.isPresent() && !typeFilter.get().isBlank()) {
                    Object eventType = row.payload().get("event_type");
                    if (!typeFilter.get().equals(String.valueOf(eventType))) continue;
                }
                if (out.size() == limit) {
                    hasMore = true;
                    break;
                }
                out.add(toSummary(row));
                nextCursor = (long) row.chainPosition();
            }
        }
        return new PageResultDto<>(out, hasMore ? String.valueOf(nextCursor) : null, hasMore);
    }

    public EventDetailDto byHash(String hash) throws IOException {
        try (RocksDbCarveDataReader reader = openReader()) {
            for (Iterator<CtpRecord> it = reader.records(Optional.empty(), Optional.empty());
                    it.hasNext(); ) {
                CtpRecord row = it.next();
                if (toHex(row.hash().toByteArray()).equalsIgnoreCase(hash)) {
                    return toDetail(row);
                }
            }
        }
        throw new NotFoundException("event not found: hash=" + hash);
    }

    public EventDetailDto byTxId(String txId) throws IOException {
        try (RocksDbCarveDataReader reader = openReader()) {
            for (Iterator<CtpRecord> it = reader.records(Optional.empty(), Optional.empty());
                    it.hasNext(); ) {
                CtpRecord row = it.next();
                if (txId.equals(row.txId())) return toDetail(row);
            }
        }
        throw new NotFoundException("event not found: txId=" + txId);
    }

    public Map<String, Object> chainHead() throws IOException {
        Map<String, Object> head = new LinkedHashMap<>();
        long count = 0;
        long lastHlc = -1L;
        String lastHash = "";
        try (RocksDbCarveDataReader reader = openReader()) {
            for (Iterator<CtpRecord> it = reader.records(Optional.empty(), Optional.empty());
                    it.hasNext(); ) {
                CtpRecord row = it.next();
                count++;
                lastHlc = row.hlc().toEpochMilli();
                lastHash = toHex(row.hash().toByteArray());
            }
        }
        head.put("count", count);
        head.put("lastHlc", lastHlc);
        head.put("lastHash", lastHash);
        return head;
    }

    public Map<String, Long> eventsByType() throws IOException {
        Map<String, Long> counts = new LinkedHashMap<>();
        try (RocksDbCarveDataReader reader = openReader()) {
            for (Iterator<CtpRecord> it = reader.records(Optional.empty(), Optional.empty());
                    it.hasNext(); ) {
                CtpRecord row = it.next();
                Object type = row.payload().get("event_type");
                counts.merge(type == null ? "(untyped)" : String.valueOf(type), 1L, Long::sum);
            }
        }
        return counts;
    }

    public long sizeBytes() {
        Path data = Path.of(props.getDataPath());
        long[] total = {0};
        try {
            Files.walk(data)
                    .filter(Files::isRegularFile)
                    .forEach(p -> {
                        try { total[0] += Files.size(p); } catch (IOException ignored) {}
                    });
        } catch (IOException ignored) {}
        return total[0];
    }

    private RocksDbCarveDataReader openReader() throws IOException {
        try {
            return new RocksDbCarveDataReader(
                    Path.of(props.getDataPath()),
                    DEFAULT_TX_FIELD,
                    RocksDbCarveDataReader.OpenMode.READ_ONLY);
        } catch (Exception primaryFail) {
            // Fall back to SECONDARY mode if a live primary writer already holds the lock.
            try {
                return new RocksDbCarveDataReader(
                        Path.of(props.getDataPath()),
                        DEFAULT_TX_FIELD,
                        RocksDbCarveDataReader.OpenMode.SECONDARY);
            } catch (Exception secondaryFail) {
                if (primaryFail instanceof IOException io) throw io;
                throw new IOException(primaryFail);
            }
        }
    }

    private EventSummaryDto toSummary(CtpRecord row) {
        Object eventType = row.payload().get("event_type");
        return new EventSummaryDto(
                toHex(row.hash().toByteArray()),
                "", // parent hash unavailable from CtpRecord; v0.3
                row.chainPosition(),
                row.hlc().toEpochMilli(),
                eventType == null ? null : String.valueOf(eventType),
                "", // schema hash unavailable
                payloadPreview(row));
    }

    private EventDetailDto toDetail(CtpRecord row) {
        Object eventType = row.payload().get("event_type");
        return new EventDetailDto(
                toHex(row.hash().toByteArray()),
                "",
                row.chainPosition(),
                row.hlc().toEpochMilli(),
                eventType == null ? null : String.valueOf(eventType),
                "",
                "",
                "",
                row.payload().toString(),
                payloadPreview(row),
                List.of());
    }

    private static String payloadPreview(CtpRecord row) {
        String s = row.payload().toString();
        return s.length() > 80 ? s.substring(0, 80) + "…" : s;
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }
}
