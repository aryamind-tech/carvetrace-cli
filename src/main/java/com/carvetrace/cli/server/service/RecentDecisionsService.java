/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.RecentDecisionsDto;
import com.carvetrace.cli.server.persistence.EnvelopeLogReader;
import com.carvetrace.protocol.ai.proto.AiInferenceEvent;
import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.carvetrace.protocol.ai.proto.OversightAction;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.google.protobuf.InvalidProtocolBufferException;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Service;

/**
 * CARVETRACE.LAW_INDEPENDENCE Phase A2 (UI) — recent inference↔oversight bound pairs feed for the
 * AiDecisions page. Mirrors the binding pre-pass in {@link AiEvidenceAuditService} but returns an
 * UNSIGNED preview shape ; the dashboard surface always matches what the next signed report will
 * render in its per-decision dossier.
 *
 * <p>Two passes over the envelope log :
 *
 * <ol>
 *   <li>Walk every event ; decode HumanOversightEvent payloads to build an {@code inferenceHashHex
 *       → boundOversight} map.
 *   <li>Walk every event ; for each AiInferenceEvent in chain order, push a {@link
 *       RecentDecisionsDto.BoundDecision} into a fixed-size sliding window so we keep the most
 *       recent N.
 * </ol>
 *
 * <p>Both passes are cheap RocksDB iterations ; no caching layer needed for the dashboard's
 * 30-second TTL pattern (the AiDecisions card refetches at viewer cadence).
 */
@Service
public class RecentDecisionsService {

    private static final HexFormat HEX = HexFormat.of();

    private final CarveTraceProperties props;

    public RecentDecisionsService(CarveTraceProperties props) {
        this.props = props;
    }

    public RecentDecisionsDto getRecent(int limit) {
        int cap = Math.max(1, Math.min(limit, 50));
        // Pass 1 : binding pre-pass over the chain. Returns an empty map (and an empty Dto from
        // the caller below) when the envelope log is missing — same fallback shape as the rest
        // of the dashboard surface.
        Map<String, RecentDecisionsDto.BoundOversight> byInference;
        try {
            byInference = rebuildBindingIndex();
        } catch (RuntimeException missingLog) {
            return new RecentDecisionsDto(List.of(), 0L);
        }
        // Pass 2 : sliding window of last N inferences with their bound oversight.
        Deque<RecentDecisionsDto.BoundDecision> window = new ArrayDeque<>(cap + 1);
        long totalInferences = 0L;
        try (EnvelopeLogReader reader = new EnvelopeLogReader(Path.of(props.getDataPath()))) {
            long seq = -1L;
            for (Iterator<CarveEvent> it = reader.iterator(); it.hasNext(); ) {
                CarveEvent ev = it.next();
                seq++;
                if (!java.util.Arrays.equals(ev.schemaHash(), LifecycleSchemaHashes.AI_INFERENCE)) {
                    continue;
                }
                AiInferenceEvent payload;
                try {
                    payload = AiInferenceEvent.parseFrom(ev.payload());
                } catch (InvalidProtocolBufferException e) {
                    continue;
                }
                totalInferences++;
                String infHash = HEX.formatHex(ev.hash().toByteArray());
                RecentDecisionsDto.BoundDecision row =
                        new RecentDecisionsDto.BoundDecision(
                                infHash,
                                seq,
                                hlcToUtc(ev.hlc()),
                                payload.getModelId(),
                                emptyToNull(""),
                                payload.getModelVersionHash().isEmpty()
                                        ? null
                                        : HEX.formatHex(
                                                payload.getModelVersionHash().toByteArray()),
                                payload.getInputBlobHash().isEmpty()
                                        ? null
                                        : HEX.formatHex(payload.getInputBlobHash().toByteArray()),
                                payload.getGoverningPolicyHash().isEmpty()
                                        ? null
                                        : HEX.formatHex(
                                                payload.getGoverningPolicyHash().toByteArray()),
                                emptyToNull(payload.getDecision()),
                                Double.isNaN(payload.getConfidence())
                                                || Double.isInfinite(payload.getConfidence())
                                        ? null
                                        : payload.getConfidence(),
                                emptyToNull(payload.getSubjectPseudonym()),
                                byInference.get(infHash));
                if (window.size() == cap) window.pollFirst();
                window.addLast(row);
            }
        } catch (IOException io) {
            // ignored — already returned an empty Dto in pass 1 ; this branch only reached if
            // the log appeared between passes and then vanished, which is benign.
        }
        return new RecentDecisionsDto(new ArrayList<>(window), totalInferences);
    }

    /**
     * Decode every HumanOversightEvent payload on the chain to build the inference→oversight
     * binding index. Throws {@link RuntimeException} when the envelope log is missing (the caller
     * treats that as "empty dashboard surface").
     */
    private Map<String, RecentDecisionsDto.BoundOversight> rebuildBindingIndex() {
        Map<String, RecentDecisionsDto.BoundOversight> byInference = new HashMap<>();
        try (EnvelopeLogReader reader = new EnvelopeLogReader(Path.of(props.getDataPath()))) {
            for (Iterator<CarveEvent> it = reader.iterator(); it.hasNext(); ) {
                CarveEvent ev = it.next();
                if (!java.util.Arrays.equals(
                        ev.schemaHash(), LifecycleSchemaHashes.HUMAN_OVERSIGHT)) {
                    continue;
                }
                HumanOversightEvent payload;
                try {
                    payload = HumanOversightEvent.parseFrom(ev.payload());
                } catch (InvalidProtocolBufferException e) {
                    continue;
                }
                if (payload.getInferenceEventHash().isEmpty()) continue;
                String infHash = HEX.formatHex(payload.getInferenceEventHash().toByteArray());
                byInference.put(
                        infHash,
                        new RecentDecisionsDto.BoundOversight(
                                HEX.formatHex(ev.hash().toByteArray()),
                                hlcToUtc(ev.hlc()),
                                payload.getReviewerId(),
                                actionLabel(payload.getAction()),
                                payload.getRationale()));
            }
        } catch (IOException io) {
            if (io.getMessage() != null && io.getMessage().contains("no envelope log")) {
                throw new RuntimeException("no envelope log", io);
            }
            throw new RuntimeException(io);
        }
        return byInference;
    }

    private static String actionLabel(OversightAction a) {
        return switch (a) {
            case APPROVE -> "approve";
            case OVERRIDE -> "override";
            case ESCALATE -> "escalate";
            case DEFER -> "defer";
            default -> "";
        };
    }

    private static String hlcToUtc(long hlc) {
        if (hlc <= 0L) return "";
        return DateTimeFormatter.ISO_INSTANT.format(Instant.ofEpochMilli(hlc));
    }

    private static String emptyToNull(String s) {
        return (s == null || s.isEmpty()) ? null : s;
    }
}
