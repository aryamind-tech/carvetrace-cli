/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.SpotlightProofDto;
import com.carvetrace.cli.server.error.NotFoundException;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.report.proto.SpotlightProof;
import com.carvetrace.verify.spotlight.SpotlightProofBuilder;
import com.carvetrace.verify.spotlight.render.SpotlightRenderers;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import org.springframework.stereotype.Service;

/**
 * Builds spotlight proofs through the real {@link SpotlightProofBuilder} + {@link
 * SpotlightRenderers}. The chain segment is sourced from {@link
 * EventQueryService#readChainSegment()} so the Merkle root + path are computed over the full
 * producer log.
 *
 * <p>The job + download maps are in-process only (matches the rest of the server's "single-tenant
 * operator-on-device" model). v0.3 may persist them to RocksDB or local FS.
 */
@Service
public class SpotlightService {

    private static final HexFormat HEX = HexFormat.of();
    private static final String DEFAULT_TX_FIELD = "tx_id";

    private final EventQueryService events;
    private final CarveTraceProperties props;

    private final ConcurrentMap<String, SpotlightProofDto> jobs = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, byte[]> downloads = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, String> formats = new ConcurrentHashMap<>();

    public SpotlightService(EventQueryService events, CarveTraceProperties props) {
        this.events = events;
        this.props = props;
    }

    public SpotlightProofDto submit(String eventHashOrTxId, String format) {
        String fmt = format == null ? "pdf" : format.toLowerCase();
        String id = UUID.randomUUID().toString();

        List<CarveEvent> chain;
        try {
            chain = events.readChainSegment();
        } catch (IOException e) {
            throw new IllegalStateException("failed to read envelope log: " + e.getMessage(), e);
        }
        if (chain.isEmpty()) {
            throw new NotFoundException("envelope log is empty — no event to prove");
        }

        int targetIndex = locate(chain, eventHashOrTxId);
        if (targetIndex < 0) {
            throw new NotFoundException("no event matches '" + eventHashOrTxId + "'");
        }

        CarveEvent target = chain.get(targetIndex);
        String targetHashHex = HEX.formatHex(target.hash().toByteArray());
        String txId = extractStringField(target, DEFAULT_TX_FIELD);

        SpotlightProof proof =
                SpotlightProofBuilder.build(
                        chain,
                        targetIndex,
                        txId == null ? eventHashOrTxId : txId,
                        DEFAULT_TX_FIELD,
                        "producer:" + props.getProducerId() + "/shard:" + props.getShardId(),
                        System.currentTimeMillis());

        byte[] rendered = render(proof, fmt);
        downloads.put(id, rendered);
        formats.put(id, fmt);

        SpotlightProofDto dto =
                new SpotlightProofDto(
                        id,
                        "COMPLETED",
                        targetHashHex,
                        txId,
                        fmt,
                        (long) rendered.length,
                        "/api/v1/prove-event/" + id + "/download",
                        null);
        jobs.put(id, dto);
        return dto;
    }

    public byte[] download(String jobId) {
        byte[] body = downloads.get(jobId);
        if (body == null) throw new NotFoundException("proof not found: " + jobId);
        return body;
    }

    public String format(String jobId) {
        String fmt = formats.get(jobId);
        if (fmt == null) throw new NotFoundException("proof not found: " + jobId);
        return fmt;
    }

    private static byte[] render(SpotlightProof proof, String fmt) {
        return switch (fmt) {
            case "pdf" -> SpotlightRenderers.renderPdf(proof);
            case "html" -> SpotlightRenderers.renderHtml(proof);
            case "md", "markdown" -> SpotlightRenderers.renderMarkdown(proof);
            case "json" -> SpotlightRenderers.renderJson(proof);
            default ->
                    throw new IllegalArgumentException(
                            "unsupported format '" + fmt + "' ; expected pdf|html|md|json");
        };
    }

    private static int locate(List<CarveEvent> chain, String hashOrTxId) {
        // 64-hex-char string → match by event hash. Otherwise → match by tx_id.
        boolean looksLikeHash =
                hashOrTxId.length() == 64
                        && hashOrTxId
                                .chars()
                                .allMatch(
                                        c ->
                                                (c >= '0' && c <= '9')
                                                        || (c >= 'a' && c <= 'f')
                                                        || (c >= 'A' && c <= 'F'));
        for (int i = 0; i < chain.size(); i++) {
            CarveEvent ev = chain.get(i);
            if (looksLikeHash) {
                if (HEX.formatHex(ev.hash().toByteArray()).equalsIgnoreCase(hashOrTxId)) return i;
            } else {
                if (hashOrTxId.equals(extractStringField(ev, DEFAULT_TX_FIELD))) return i;
            }
        }
        return -1;
    }

    private static String extractStringField(CarveEvent ev, String field) {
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
}
