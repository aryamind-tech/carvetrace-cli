/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.article12;

import com.carvetrace.protocol.ai.proto.AiInferenceEvent;
import com.carvetrace.protocol.ai.proto.AiSessionEvent;
import com.carvetrace.protocol.ai.proto.AiSessionStarted;
import com.carvetrace.protocol.ai.proto.BiometricMatchEvent;
import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.protocol.report.proto.ArticleVerdict;
import com.carvetrace.protocol.report.proto.FrameworkMapping;
import com.carvetrace.verify.article12.classifier.EventTypeClassifier;
import com.carvetrace.verify.article14.Article14Audit;
import com.carvetrace.verify.biometric.BiometricMatchAudit;
import com.carvetrace.verify.operator.OperatorSessionAudit;
import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * CARVETRACE.V04.RICH_REPORTS Phase 5 — shared article-walk logic.
 *
 * <h2>CARVETRACE.FORGEABILITY Phase U1 (2026-06-04) — chain-resolved verdicts</h2>
 *
 * <p>Pre-U1 every article's verdict was a pure presence check : "if at least one event of the
 * expected schema_hash exists on the chain in period, COVERED ; else GAP". That mirrored none of
 * the chantier's chain-resolved checks (D2 {@code OperatorSessionAudit.auditFromChain}, Phase B
 * {@code BiometricMatchAudit.auditWithChain}, Piece 1 {@code OversightBindingVerifier}). The
 * dashboard + downloadable signed report displayed "COVERED" for chains the bundled WASM verifier
 * would reject as unbound / dangling / impersonated — the prospect's auditor and the report
 * disagreed.
 *
 * <p>Post-U1 the three forgeable-coverage articles route through the chain-resolved audits :
 *
 * <ul>
 *   <li><b>12.2(a)</b> — for each distinct {@code session_id}, run {@link
 *       OperatorSessionAudit#auditFromChain}; count only sessions where SESSION_PAIR_RESOLVED +
 *       PRODUCER_MATCH + HLC_ORDER all pass.
 *   <li><b>12.2(d)</b> — run {@link Article14Audit#audit}; use the bound-verified count (the same
 *       {@code Article14Mapping.events_per_subsection[14.4(a)]} value the renderer surfaces).
 *   <li><b>12.4</b> — for each {@code BiometricMatchEvent}, run {@link
 *       BiometricMatchAudit#auditWithChain}; count only those whose verdict {@code .ok() == true}.
 * </ul>
 *
 * <p>When chain-resolved count &lt; presence count, the verdict is downgraded to {@code PARTIAL}
 * and the recommendation enumerates the gap (so a prospect can find the unbound events). Articles
 * with no chain-resolved equivalent (12.1, 12.2b, 12.2c, 12.3) keep presence semantics — they are
 * "the producer is emitting events of this shape" claims, not binding claims.
 *
 * <p>The article14 mapping computed here is returned alongside the verdicts (see {@link Result}) so
 * the report builder (U2) can populate {@code AiEvidenceCoverageBuilder.frameworkMapping(...)}
 * without re-running the audit.
 */
public final class Article12VerdictComputer {

    private static final HexFormat HEX = HexFormat.of();

    /**
     * All article references in the canonical reading order. Includes {@code "14"} (binding-gated
     * human oversight — Article14Audit) post-U2 ; pre-U2 the dashboard's article toggle list
     * omitted Article 14 entirely and the shipped report's Article 14 mapping was always empty.
     */
    public static final List<String> ALL_ARTICLES =
            List.of("12.1", "12.2a", "12.2b", "12.2c", "12.2d", "12.3", "12.4", "14");

    private Article12VerdictComputer() {}

    /**
     * Result of one compute pass — bundles the per-article {@link ArticleVerdict} list with the
     * binding-gated Article 14 mapping (a single chain walk produces both, and the report builder
     * needs both to populate {@code AiEvidenceCoverageBuilder}).
     */
    public record Result(
            List<ArticleVerdict> verdicts, FrameworkMapping.Article14Mapping article14Mapping) {}

    /**
     * Back-compat overload. Walks {@code events} once into a list and runs the rich {@link
     * #computeWithChain} ; returns only the verdict list (the article14 mapping is discarded for
     * the small number of legacy callers that don't yet emit it). Prefer {@link #computeWithChain}
     * for new code.
     */
    public static List<ArticleVerdict> compute(
            Iterator<CarveEvent> events, List<String> articles, int sampleHashLimit) {
        return computeWithChain(events, articles, sampleHashLimit).verdicts();
    }

    /**
     * Chain-resolved verdict computation. Materialises {@code events} into a list (audit-time use —
     * not a streaming hot path), runs every chain-resolved audit ONCE, and routes each article
     * through the appropriate semantic (presence vs binding).
     */
    public static Result computeWithChain(
            Iterator<CarveEvent> events, List<String> articles, int sampleHashLimit) {
        List<CarveEvent> chain = new ArrayList<>();
        while (events.hasNext()) {
            CarveEvent ev = events.next();
            if (ev != null) chain.add(ev);
        }

        // Presence accumulators — drive 12.1, 12.2b, 12.2c, 12.3 directly and feed the
        // chain-resolved articles' "events present but unbound" downgrade reason below.
        Map<String, Integer> presenceCounts = new LinkedHashMap<>();
        Map<String, List<String>> presenceEvidence = new LinkedHashMap<>();
        for (String a : articles) {
            presenceCounts.put(a, 0);
            presenceEvidence.put(a, new ArrayList<>());
        }
        for (CarveEvent ev : chain) {
            String hashHex = HEX.formatHex(ev.hash().toByteArray());
            attributePresence(ev, hashHex, presenceCounts, presenceEvidence, sampleHashLimit);
        }

        // Chain-resolved : run each audit ONCE, then mine the results below.
        Article14Audit.Verdict art14 =
                Article14Audit.audit(chain.iterator(), EventTypeClassifier.DEFAULT);
        ChainResolvedCounts cr = computeChainResolved(chain, art14, sampleHashLimit);

        List<ArticleVerdict> out = new ArrayList<>(articles.size());
        for (String a : articles) {
            int presence = presenceCounts.get(a);
            List<String> presenceSample = presenceEvidence.get(a);
            ArticleVerdictParts parts =
                    switch (a) {
                        case "12.2a" ->
                                // For 12.2a the relevant unit is DISTINCT session_ids (not raw
                                // session-event envelopes). presence122a is computed inside
                                // computeChainResolved over the same domain as bound122a.
                                chainResolvedVerdict(
                                        a,
                                        cr.presence122a,
                                        cr.evidence122a,
                                        cr.bound122a,
                                        cr.evidence122a);
                        case "12.2d" ->
                                chainResolvedVerdict(
                                        a, presence, presenceSample, cr.bound122d, cr.evidence122d);
                        case "12.4" ->
                                chainResolvedVerdict(
                                        a, presence, presenceSample, cr.bound124, cr.evidence124);
                        case "14" ->
                                // Article 14 — derived directly from Article14Audit's verdict.
                                // The bound count is the same evidence list as 12.2(d). COVERED
                                // when audit.ok() ; PARTIAL when bound>0 but findings failed ;
                                // GAP when no bound oversight observed.
                                article14Verdict(art14, cr.bound122d, cr.evidence122d);
                        default -> presenceVerdict(a, presence, presenceSample);
                    };
            ArticleVerdict.Builder b =
                    ArticleVerdict.newBuilder()
                            .setArticleReference(a)
                            .setVerdict(parts.verdict)
                            .setMechanism(mechanismFor(a))
                            .setEventsCount(parts.count)
                            .setRecommendation(parts.recommendation);
            for (String h : parts.evidence.stream().limit(3).toList()) {
                b.addEvidenceEventHashes(ByteString.copyFrom(HEX.parseHex(h)));
            }
            out.add(b.build());
        }
        return new Result(out, art14.mapping());
    }

    public static String mechanismFor(String article) {
        return switch (article) {
            case "12.1" -> "Chain emission (any event ; recording capability)";
            case "12.2a" -> "AiSessionStarted.operator + OperatorSessionAudit.auditFromChain";
            case "12.2b" -> "DatasetReferenceEvent on chain";
            case "12.2c" -> "AiInferenceEvent.input_data_reference or BiometricMatchEvent";
            case "12.2d" -> "HumanOversightEvent + OversightBindingVerifier (binding-gated)";
            case "12.3" -> "RetentionPolicyDeclaration / Enforcement / Proof on chain";
            case "12.4" -> "BiometricMatchEvent + BiometricMatchAudit.auditWithChain";
            case "14" ->
                    "Article14Audit (binding-gated human oversight ; subsections"
                            + " oversight-bound, oversight-with-rationale, override-observed)";
            default -> "unknown article";
        };
    }

    public static String recommendationFor(String article) {
        return switch (article) {
            case "12.1" ->
                    "Producer chain is empty over the requested period — emit at least one event";
            case "12.2a" ->
                    "No AiSessionStarted / AiSessionEnded pair resolves on chain ; configure"
                            + " operator-resolver and emit a session";
            case "12.2b" ->
                    "No DatasetReferenceEvent ; emit one via `carvetrace dataset-reference` for"
                            + " each training dataset";
            case "12.2c" -> "No inference / biometric events ; emit via SDK on every AI decision";
            case "12.2d" ->
                    "No binding-verified HumanOversightEvent ; instrument oversight workflow via"
                            + " OversightEmitter and ensure inference_event_hash is set";
            case "12.3" ->
                    "No retention events ; declare via `carvetrace retention declare` (180-day"
                            + " minimum)";
            case "12.4" ->
                    "No chain-resolved BiometricMatchEvent ; if biometric is in use, emit via the"
                            + " SDK helper with reference_database_event_hash bound to a"
                            + " DatasetReferenceEvent";
            case "14" ->
                    "No binding-verified HumanOversightEvent ; human-oversight coverage is gated"
                            + " on cryptographic binding of each oversight to its inference"
                            + " referent. Instrument oversight via OversightEmitter and verify"
                            + " with the bundled WASM verify_oversight_binding";
            default -> "";
        };
    }

    /**
     * Article 14 verdict — derived from {@link Article14Audit}'s findings + the bound oversight
     * count. The article14 mapping itself (with per-subsection evidence) is surfaced via the {@link
     * Result#article14Mapping()} field for the renderer ; the ArticleVerdict here is the dashboard
     * / "X/Y covered" headline.
     */
    private static ArticleVerdictParts article14Verdict(
            Article14Audit.Verdict art14, int boundCount, List<String> evidence) {
        if (boundCount == 0) {
            return new ArticleVerdictParts("GAP", 0, recommendationFor("14"), List.of());
        }
        int subsectionsCovered = art14.mapping().getSubsectionsCoveredCount();
        if (art14.ok()) {
            return new ArticleVerdictParts("COVERED", boundCount, "", evidence);
        }
        // bound oversight present but one of OVERRIDE_OBSERVED / RATIONALE_DOCUMENTED missing
        // → PARTIAL with a recommendation pointing at the failing finding.
        StringBuilder reco = new StringBuilder();
        reco.append(boundCount)
                .append(" bound oversight(s) cover ")
                .append(subsectionsCovered)
                .append(" of 14.4 subsection(s) {a,c,d} ; missing : ");
        boolean first = true;
        for (Article14Audit.Finding f : art14.findings()) {
            if (f.ok()) continue;
            if (f.item() == Article14Audit.Item.OVERSIGHT_PRESENT
                    || f.item() == Article14Audit.Item.BOUND_OVERSIGHT) continue;
            if (!first) reco.append(", ");
            reco.append(f.item().name());
            first = false;
        }
        return new ArticleVerdictParts("PARTIAL", boundCount, reco.toString(), evidence);
    }

    /**
     * The internal verdict + evidence + counts triple — used as the per-article output of the
     * switch above before being copied into the {@link ArticleVerdict} builder.
     */
    private record ArticleVerdictParts(
            String verdict, int count, String recommendation, List<String> evidence) {}

    private static ArticleVerdictParts presenceVerdict(
            String article, int presence, List<String> sample) {
        if (presence > 0) {
            return new ArticleVerdictParts("COVERED", presence, "", sample);
        }
        return new ArticleVerdictParts("GAP", 0, recommendationFor(article), sample);
    }

    /**
     * U1 chain-resolved verdict. {@code bound} is the count of events that PASSED the chain-
     * resolved audit ({@link OperatorSessionAudit#auditFromChain} for 12.2a, the binding-gated
     * {@link Article14Audit} for 12.2d, {@link BiometricMatchAudit#auditWithChain} for 12.4).
     * {@code presence} is the raw "events of this shape exist" count. When {@code presence &gt;
     * bound} the verdict is PARTIAL and the recommendation names the unbound delta so the auditor
     * sees the gap, not just a green badge.
     */
    private static ArticleVerdictParts chainResolvedVerdict(
            String article,
            int presence,
            List<String> presenceSample,
            int bound,
            List<String> boundSample) {
        if (bound > 0 && bound == presence) {
            return new ArticleVerdictParts("COVERED", bound, "", boundSample);
        }
        if (bound > 0 && presence > bound) {
            int unbound = presence - bound;
            String reco =
                    bound
                            + " of "
                            + presence
                            + " events bound-verified ; "
                            + unbound
                            + " event(s) present but the chain-resolved audit failed (e.g."
                            + " dangling reference, producer mismatch, empty binding field)."
                            + " Inspect them via /events filtered by the relevant type ; presence"
                            + " alone is not coverage.";
            return new ArticleVerdictParts("PARTIAL", bound, reco, boundSample);
        }
        // bound == 0
        if (presence > 0) {
            String reco =
                    presence
                            + " event(s) of this shape are present BUT none bind on chain — the"
                            + " same backend audit the bundled WASM verifier runs ("
                            + mechanismFor(article)
                            + ") rejects them as unbound / dangling / impersonated. Presence is"
                            + " not coverage. "
                            + recommendationFor(article);
            return new ArticleVerdictParts("GAP", 0, reco, presenceSample);
        }
        return new ArticleVerdictParts("GAP", 0, recommendationFor(article), presenceSample);
    }

    /**
     * Holder for the chain-resolved bound counts + sample evidence + the comparable presence count
     * (in the SAME unit as bound — distinct session_ids for 12.2a, events for the others).
     * Populated once per walk.
     */
    private record ChainResolvedCounts(
            int presence122a,
            int bound122a,
            List<String> evidence122a,
            int bound122d,
            List<String> evidence122d,
            int bound124,
            List<String> evidence124) {}

    private static ChainResolvedCounts computeChainResolved(
            List<CarveEvent> chain, Article14Audit.Verdict art14, int sampleHashLimit) {
        // 12.2(d) — bound oversight count from the Article14Mapping the Article14Audit already
        // built. The "oversight-bound" subsection's events_per_subsection IS the bound oversight
        // count.
        int bound122d = 0;
        List<String> evidence122d = new ArrayList<>();
        FrameworkMapping.Article14Mapping mapping = art14.mapping();
        for (int i = 0; i < mapping.getSubsectionsCoveredCount(); i++) {
            if ("oversight-bound".equals(mapping.getSubsectionsCovered(i))) {
                bound122d = mapping.getEventsPerSubsection(i);
                if (i < mapping.getPerSubsectionEvidenceCount()) {
                    FrameworkMapping.Article14Mapping.SubsectionEvidence ev =
                            mapping.getPerSubsectionEvidence(i);
                    for (ByteString h : ev.getOversightEventHashesList()) {
                        if (evidence122d.size() >= sampleHashLimit) break;
                        evidence122d.add(HEX.formatHex(h.toByteArray()));
                    }
                }
                break;
            }
        }

        // 12.4 — each BiometricMatchEvent runs through BiometricMatchAudit.auditWithChain.
        int bound124 = 0;
        List<String> evidence124 = new ArrayList<>();
        for (CarveEvent ev : chain) {
            if (!Arrays.equals(ev.schemaHash(), LifecycleSchemaHashes.BIOMETRIC_MATCH)) continue;
            BiometricMatchEvent bm;
            try {
                bm = BiometricMatchEvent.parseFrom(ev.payload());
            } catch (InvalidProtocolBufferException ignored) {
                continue;
            }
            BiometricMatchAudit.Verdict v =
                    BiometricMatchAudit.auditWithChain(bm, chain, EventTypeClassifier.DEFAULT);
            if (v.ok()) {
                bound124++;
                if (evidence124.size() < sampleHashLimit) {
                    evidence124.add(HEX.formatHex(ev.hash().toByteArray()));
                }
            }
        }

        // 12.2(a) — collect distinct session_ids from STARTED events, then run auditFromChain
        // for each. A session_id with both halves on chain + same producer + correct HLC order
        // counts as one covered session.
        Set<String> distinctSessionIds = new LinkedHashSet<>();
        for (CarveEvent ev : chain) {
            if (!Arrays.equals(ev.schemaHash(), LifecycleSchemaHashes.AI_SESSION_EVENT)) continue;
            try {
                AiSessionEvent se = AiSessionEvent.parseFrom(ev.payload());
                if (se.getEventCase() == AiSessionEvent.EventCase.STARTED) {
                    distinctSessionIds.add(se.getStarted().getSessionId());
                }
            } catch (InvalidProtocolBufferException ignored) {
                // not a session event ; skip
            }
        }
        int bound122a = 0;
        List<String> evidence122a = new ArrayList<>();
        for (String sid : distinctSessionIds) {
            OperatorSessionAudit.Verdict v =
                    OperatorSessionAudit.auditFromChain(chain.iterator(), sid, true);
            if (!v.ok()) continue;
            bound122a++;
            if (evidence122a.size() >= sampleHashLimit) continue;
            // Locate the STARTED event for this session_id to use as evidence.
            for (CarveEvent ev : chain) {
                if (!Arrays.equals(ev.schemaHash(), LifecycleSchemaHashes.AI_SESSION_EVENT)) {
                    continue;
                }
                try {
                    AiSessionEvent se = AiSessionEvent.parseFrom(ev.payload());
                    if (se.getEventCase() == AiSessionEvent.EventCase.STARTED
                            && sid.equals(se.getStarted().getSessionId())) {
                        evidence122a.add(HEX.formatHex(ev.hash().toByteArray()));
                        break;
                    }
                } catch (InvalidProtocolBufferException ignored) {
                    // skip
                }
            }
        }

        return new ChainResolvedCounts(
                distinctSessionIds.size(),
                bound122a,
                evidence122a,
                bound122d,
                evidence122d,
                bound124,
                evidence124);
    }

    private static void attributePresence(
            CarveEvent ev,
            String hashHex,
            Map<String, Integer> counts,
            Map<String, List<String>> evidence,
            int sampleHashLimit) {
        byte[] sh = ev.schemaHash();
        bumpIf("12.1", counts, evidence, hashHex, sampleHashLimit);
        if (matchesAny(sh, hashIs("AiSessionStarted"))
                || Arrays.equals(sh, LifecycleSchemaHashes.AI_SESSION_EVENT)) {
            // Both the legacy raw-AiSessionStarted hash and the canonical AI_SESSION_EVENT
            // envelope hash count for 12.2a presence.
            bumpIf("12.2a", counts, evidence, hashHex, sampleHashLimit);
        }
        if (Arrays.equals(sh, LifecycleSchemaHashes.DATASET_REFERENCE)) {
            bumpIf("12.2b", counts, evidence, hashHex, sampleHashLimit);
        }
        if (Arrays.equals(sh, LifecycleSchemaHashes.BIOMETRIC_MATCH)
                || matchesAny(sh, hashIs("AiInferenceEvent"))
                || Arrays.equals(sh, LifecycleSchemaHashes.AI_INFERENCE)) {
            bumpIf("12.2c", counts, evidence, hashHex, sampleHashLimit);
        }
        if (matchesAny(sh, hashIs("HumanOversightEvent"))
                || Arrays.equals(sh, LifecycleSchemaHashes.HUMAN_OVERSIGHT)) {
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
