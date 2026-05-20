/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.article12;

import com.carvetrace.protocol.ai.proto.AiInferenceEvent;
import com.carvetrace.protocol.ai.proto.AiSessionStarted;
import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.protocol.report.proto.ArticleVerdict;
import com.google.protobuf.ByteString;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * CARVETRACE.V04.RICH_REPORTS Phase 5 — shared article-walk logic.
 *
 * <p>Walks a producer's chain (in a caller-provided iterator) and accumulates per-Article-12
 * subsection counts + sample evidence event hashes. Produces a list of {@link ArticleVerdict} ready
 * for {@code AiEvidenceCoverageBuilder.verdict()}.
 *
 * <p>Extracted from {@code AiEvidenceAuditService} so the new {@code
 * AiEvidenceCoverageReportCommand} (CLI) and the HTTP service share ONE source of truth for the
 * article-walk attribution rules. Without this extraction the two paths would drift (operator
 * concern Q7).
 *
 * <p>Article attribution rules :
 *
 * <ul>
 *   <li><b>12.1</b> recording capability — any chain event proves it.
 *   <li><b>12.2a</b> operator identification — {@link AiSessionStarted}.
 *   <li><b>12.2b</b> dataset reference — {@code LifecycleSchemaHashes.DATASET_REFERENCE}.
 *   <li><b>12.2c</b> input data traceability — {@link AiInferenceEvent} or {@code BIOMETRIC_MATCH}.
 *   <li><b>12.2d</b> human oversight — {@link HumanOversightEvent}.
 *   <li><b>12.3</b> retention — {@code RETENTION_POLICY_DECLARATION / ENFORCEMENT / PROOF}.
 *   <li><b>12.4</b> biometric matching — {@code BIOMETRIC_MATCH} specifically.
 * </ul>
 */
public final class Article12VerdictComputer {

    private static final HexFormat HEX = HexFormat.of();

    /** All 7 article references in the canonical reading order. */
    public static final List<String> ALL_ARTICLES =
            List.of("12.1", "12.2a", "12.2b", "12.2c", "12.2d", "12.3", "12.4");

    private Article12VerdictComputer() {}

    /**
     * Walk {@code events}, accumulate per-article counts + evidence, and produce the {@link
     * ArticleVerdict} list (one entry per requested article).
     *
     * @param events caller-provided iterator over the chain events in the report period
     * @param articles requested article references (typically {@link #ALL_ARTICLES})
     * @param sampleHashLimit maximum number of evidence event hashes retained per article (the
     *     existing CLI/HTTP convention is 10 ; sample is rendered as the {@code
     *     evidence_event_hashes} field in {@link ArticleVerdict})
     * @return one {@link ArticleVerdict} per article in input order, with verdict (COVERED / GAP),
     *     mechanism string, events count, and recommendation when applicable
     */
    public static List<ArticleVerdict> compute(
            Iterator<CarveEvent> events, List<String> articles, int sampleHashLimit) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        Map<String, List<String>> evidence = new LinkedHashMap<>();
        for (String a : articles) {
            counts.put(a, 0);
            evidence.put(a, new ArrayList<>());
        }
        while (events.hasNext()) {
            CarveEvent ev = events.next();
            String hashHex = HEX.formatHex(ev.hash().toByteArray());
            attributeToArticle(ev, hashHex, counts, evidence, sampleHashLimit);
        }
        List<ArticleVerdict> out = new ArrayList<>(articles.size());
        for (String a : articles) {
            int n = counts.get(a);
            List<String> sample = evidence.get(a);
            String verdict = n > 0 ? "COVERED" : "GAP";
            String reco = n > 0 ? "" : recommendationFor(a);
            ArticleVerdict.Builder b =
                    ArticleVerdict.newBuilder()
                            .setArticleReference(a)
                            .setVerdict(verdict)
                            .setMechanism(mechanismFor(a))
                            .setEventsCount(n)
                            .setRecommendation(reco);
            for (String h : sample.stream().limit(3).toList()) {
                b.addEvidenceEventHashes(ByteString.copyFrom(HEX.parseHex(h)));
            }
            out.add(b.build());
        }
        return out;
    }

    public static String mechanismFor(String article) {
        return switch (article) {
            case "12.1" -> "Chain emission (any event ; recording capability)";
            case "12.2a" -> "AiSessionStarted.operator (OperatorIdentity)";
            case "12.2b" -> "DatasetReferenceEvent on chain";
            case "12.2c" -> "AiInferenceEvent.input_data_reference or BiometricMatchEvent";
            case "12.2d" -> "HumanOversightEvent on chain";
            case "12.3" -> "RetentionPolicyDeclaration / Enforcement / Proof on chain";
            case "12.4" -> "BiometricMatchEvent + BiometricMatchAudit (per-event)";
            default -> "unknown article";
        };
    }

    public static String recommendationFor(String article) {
        return switch (article) {
            case "12.1" ->
                    "Producer chain is empty over the requested period — emit at least one event";
            case "12.2a" ->
                    "No AiSessionStarted events found ; configure operator-resolver and emit a"
                            + " session";
            case "12.2b" ->
                    "No DatasetReferenceEvent ; emit one via `carvetrace dataset-reference` for"
                            + " each training dataset";
            case "12.2c" -> "No inference / biometric events ; emit via SDK on every AI decision";
            case "12.2d" ->
                    "No HumanOversightEvent ; instrument oversight workflow via OversightEmitter";
            case "12.3" ->
                    "No retention events ; declare via `carvetrace retention declare` (180-day"
                            + " minimum)";
            case "12.4" ->
                    "No BiometricMatchEvent ; if biometric is in use, emit via the SDK helper";
            default -> "";
        };
    }

    private static void attributeToArticle(
            CarveEvent ev,
            String hashHex,
            Map<String, Integer> counts,
            Map<String, List<String>> evidence,
            int sampleHashLimit) {
        byte[] sh = ev.schemaHash();
        bumpIf("12.1", counts, evidence, hashHex, sampleHashLimit);
        if (matchesAny(sh, hashIs("AiSessionStarted"))) {
            bumpIf("12.2a", counts, evidence, hashHex, sampleHashLimit);
        }
        if (Arrays.equals(sh, LifecycleSchemaHashes.DATASET_REFERENCE)) {
            bumpIf("12.2b", counts, evidence, hashHex, sampleHashLimit);
        }
        if (Arrays.equals(sh, LifecycleSchemaHashes.BIOMETRIC_MATCH)
                || matchesAny(sh, hashIs("AiInferenceEvent"))) {
            bumpIf("12.2c", counts, evidence, hashHex, sampleHashLimit);
        }
        if (matchesAny(sh, hashIs("HumanOversightEvent"))) {
            bumpIf("12.2d", counts, evidence, hashHex, sampleHashLimit);
        }
        if (Arrays.equals(sh, LifecycleSchemaHashes.RETENTION_POLICY_DECLARATION)
                || Arrays.equals(sh, LifecycleSchemaHashes.RETENTION_ENFORCEMENT)
                || Arrays.equals(sh, LifecycleSchemaHashes.RETENTION_PROOF)) {
            bumpIf("12.3", counts, evidence, hashHex, sampleHashLimit);
        }
        if (Arrays.equals(sh, LifecycleSchemaHashes.BIOMETRIC_MATCH)) {
            bumpIf("12.4", counts, evidence, hashHex, sampleHashLimit);
        }
    }

    private static byte[] hashIs(String messageName) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return switch (messageName) {
                case "AiSessionStarted" ->
                        md.digest(AiSessionStarted.getDescriptor().toProto().toByteArray());
                case "AiInferenceEvent" ->
                        md.digest(AiInferenceEvent.getDescriptor().toProto().toByteArray());
                case "HumanOversightEvent" ->
                        md.digest(HumanOversightEvent.getDescriptor().toProto().toByteArray());
                default -> new byte[0];
            };
        } catch (Exception e) {
            return new byte[0];
        }
    }

    private static boolean matchesAny(byte[] a, byte[]... candidates) {
        for (byte[] c : candidates) {
            if (Arrays.equals(a, c)) return true;
        }
        return false;
    }

    private static void bumpIf(
            String article,
            Map<String, Integer> counts,
            Map<String, List<String>> evidence,
            String hashHex,
            int sampleHashLimit) {
        if (!counts.containsKey(article)) return;
        counts.merge(article, 1, Integer::sum);
        List<String> ev = evidence.get(article);
        if (ev.size() < sampleHashLimit) ev.add(hashHex);
    }
}
