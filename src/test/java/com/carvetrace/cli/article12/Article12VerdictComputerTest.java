/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.article12;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.ai.proto.AiInferenceEvent;
import com.carvetrace.protocol.ai.proto.AiSessionEnded;
import com.carvetrace.protocol.ai.proto.AiSessionEvent;
import com.carvetrace.protocol.ai.proto.AiSessionStarted;
import com.carvetrace.protocol.ai.proto.EndReason;
import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.carvetrace.protocol.ai.proto.OperatorIdentity;
import com.carvetrace.protocol.ai.proto.OperatorType;
import com.carvetrace.protocol.chain.HashComputer;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.protocol.report.proto.ArticleVerdict;
import com.carvetrace.protocol.report.proto.FrameworkMapping;
import com.carvetrace.verify.chain.OversightBindingResult;
import com.carvetrace.verify.chain.OversightBindingVerifier;
import com.google.protobuf.ByteString;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.FORGEABILITY Phase U1 — pins the chain-resolved verdict contract.
 *
 * <p>Pre-U1 every Article-12 verdict was presence-based : if at least one event of the right
 * schema_hash existed on the chain, the verdict was COVERED. A chain with two HumanOversightEvents
 * — one bound, one unbound — counted "12.2(d) = COVERED, eventsCount=2", but the bundled WASM
 * verifier ({@code verify_oversight_binding}) would reject the second as unbound. The dashboard and
 * the prospect's verifier disagreed.
 *
 * <p>Post-U1 chain-resolved articles (12.2a, 12.2d, 12.4) route through the same audits the bundled
 * WASM kit runs. These tests pin the equality with the verifier's per-event verdict.
 */
class Article12VerdictComputerTest {

    private static byte[] fill32(byte b) {
        byte[] out = new byte[32];
        java.util.Arrays.fill(out, b);
        return out;
    }

    private static CarveEvent buildEvent(
            EventHash parent, long hlc, byte[] schemaHash, byte[] producerKeyFp, byte[] payload) {
        EventHash hash =
                HashComputer.computeHash(
                        parent, hlc, schemaHash, producerKeyFp, payload, List.of());
        return new CarveEvent(
                hash,
                parent,
                hlc,
                schemaHash,
                producerKeyFp,
                payload,
                new byte[0],
                new ArrayList<>());
    }

    private static byte[] aiInferencePayload(String modelId) {
        return AiInferenceEvent.newBuilder()
                .setModelId(modelId)
                .setModelVersionHash(ByteString.copyFrom(fill32((byte) 0x44)))
                .build()
                .toByteArray();
    }

    private static byte[] oversightPayload(EventHash inferenceHash) {
        // Bound oversight : inference_event_hash points at the actual inference hash on chain.
        return HumanOversightEvent.newBuilder()
                .setInferenceEventHash(ByteString.copyFrom(inferenceHash.toByteArray()))
                .setReviewerKeyFingerprint(ByteString.copyFrom(fill32((byte) 0x55)))
                .setReviewerId("alice")
                .setRationale("audited")
                .build()
                .toByteArray();
    }

    private static byte[] unboundOversightPayload() {
        // Unbound : inference_event_hash empty (refused by OversightBindingVerifier).
        return HumanOversightEvent.newBuilder()
                .setReviewerKeyFingerprint(ByteString.copyFrom(fill32((byte) 0x55)))
                .setReviewerId("alice")
                .setRationale("rubber-stamp without inference reference")
                .build()
                .toByteArray();
    }

    private static byte[] sessionStartedPayload(String sessionId) {
        return AiSessionEvent.newBuilder()
                .setStarted(
                        AiSessionStarted.newBuilder()
                                .setSessionId(sessionId)
                                .setStartedHlc(1000L)
                                .setOperator(
                                        OperatorIdentity.newBuilder()
                                                .setType(
                                                        OperatorType.OPERATOR_TYPE_HUMAN_INDIVIDUAL)
                                                .setOperatorPseudonym(
                                                        "a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8"
                                                                + "a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8")
                                                .setOperatorRole("DPO")
                                                .setOperatorKeyFingerprint(
                                                        ByteString.copyFrom(new byte[32]))
                                                .build())
                                .build())
                .build()
                .toByteArray();
    }

    private static byte[] sessionEndedPayload(String sessionId) {
        return AiSessionEvent.newBuilder()
                .setEnded(
                        AiSessionEnded.newBuilder()
                                .setSessionId(sessionId)
                                .setReason(EndReason.NORMAL)
                                .setEndedHlc(2000L)
                                .build())
                .build()
                .toByteArray();
    }

    private static Map<String, ArticleVerdict> byArticle(List<ArticleVerdict> verdicts) {
        var m = new java.util.HashMap<String, ArticleVerdict>();
        for (ArticleVerdict v : verdicts) m.put(v.getArticleReference(), v);
        return m;
    }

    @Test
    void chain_with_one_bound_one_unbound_oversight_reports_PARTIAL_for_12_2d() {
        // THE U1 GAP-CLOSE PROOF. Pre-U1 this chain made 12.2(d) "COVERED" with
        // eventsCount=2 (presence). Post-U1 it reports PARTIAL with bound-count = 1,
        // and the recommendation calls out the unbound delta.
        byte[] producerFp = fill32((byte) 0x11);
        CarveEvent inference =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.AI_INFERENCE,
                        producerFp,
                        aiInferencePayload("m1"));
        CarveEvent bound =
                buildEvent(
                        inference.hash(),
                        110L,
                        LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                        producerFp,
                        oversightPayload(inference.hash()));
        CarveEvent unbound =
                buildEvent(
                        bound.hash(),
                        120L,
                        LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                        producerFp,
                        unboundOversightPayload());

        List<CarveEvent> chain = List.of(inference, bound, unbound);
        Article12VerdictComputer.Result result =
                Article12VerdictComputer.computeWithChain(
                        chain.iterator(), Article12VerdictComputer.ALL_ARTICLES, 10);

        ArticleVerdict v122d = byArticle(result.verdicts()).get("12.2d");
        assertNotNull(v122d);
        assertEquals(
                "PARTIAL",
                v122d.getVerdict(),
                "two presence events + one bound → PARTIAL not COVERED");
        assertEquals(1, v122d.getEventsCount(), "events_count is the BOUND count, not presence");
        assertTrue(
                v122d.getRecommendation().contains("1 of 2"),
                "recommendation must name the unbound delta : " + v122d.getRecommendation());

        // Article14Mapping populated with the binding-gated evidence list.
        FrameworkMapping.Article14Mapping mapping = result.article14Mapping();
        assertEquals(1, mapping.getUnboundOversightCount());
        assertTrue(mapping.getSubsectionsCoveredList().contains("oversight-bound"));
    }

    @Test
    void chain_with_only_unbound_oversight_reports_GAP_for_12_2d_not_COVERED() {
        byte[] producerFp = fill32((byte) 0x11);
        CarveEvent unbound =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                        producerFp,
                        unboundOversightPayload());
        Article12VerdictComputer.Result result =
                Article12VerdictComputer.computeWithChain(
                        List.of(unbound).iterator(), Article12VerdictComputer.ALL_ARTICLES, 10);

        ArticleVerdict v122d = byArticle(result.verdicts()).get("12.2d");
        assertEquals("GAP", v122d.getVerdict(), "presence-only oversight does NOT cover 12.2(d)");
        assertEquals(0, v122d.getEventsCount());
        assertTrue(
                v122d.getRecommendation().contains("not coverage"),
                "recommendation must say presence is not coverage : " + v122d.getRecommendation());
    }

    @Test
    void chain_with_impersonated_session_pair_reports_GAP_for_12_2a() {
        // Honest start from producer X, end spliced by attacker Y. Pre-U1 12.2(a) was
        // COVERED because AiSessionStarted exists. Post-U1 OperatorSessionAudit.auditFromChain
        // sees the producer mismatch, returns ok=false, no covered session.
        byte[] honestProducerFp = fill32((byte) 0x11);
        byte[] attackerProducerFp = fill32((byte) 0xAA);
        CarveEvent start =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        honestProducerFp,
                        sessionStartedPayload("sess-1"));
        CarveEvent forgedEnd =
                buildEvent(
                        start.hash(),
                        200L,
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        attackerProducerFp,
                        sessionEndedPayload("sess-1"));
        Article12VerdictComputer.Result result =
                Article12VerdictComputer.computeWithChain(
                        List.of(start, forgedEnd).iterator(),
                        Article12VerdictComputer.ALL_ARTICLES,
                        10);

        ArticleVerdict v122a = byArticle(result.verdicts()).get("12.2a");
        assertEquals(
                "GAP",
                v122a.getVerdict(),
                "producer-fingerprint mismatch on session pair → not a covered session");
    }

    @Test
    void honest_chain_with_bound_session_pair_reports_COVERED_for_12_2a() {
        byte[] producerFp = fill32((byte) 0x11);
        CarveEvent start =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        producerFp,
                        sessionStartedPayload("sess-1"));
        CarveEvent end =
                buildEvent(
                        start.hash(),
                        200L,
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        producerFp,
                        sessionEndedPayload("sess-1"));
        Article12VerdictComputer.Result result =
                Article12VerdictComputer.computeWithChain(
                        List.of(start, end).iterator(), Article12VerdictComputer.ALL_ARTICLES, 10);

        ArticleVerdict v122a = byArticle(result.verdicts()).get("12.2a");
        assertEquals(
                "COVERED",
                v122a.getVerdict(),
                "honest chain-resolved session pair → COVERED with bound=1");
        assertEquals(1, v122a.getEventsCount());
    }

    @Test
    void article_14_verdict_emitted_with_populated_mapping_post_U2() {
        // U2 contract : "14" is a first-class entry in ALL_ARTICLES and computeWithChain emits
        // an ArticleVerdict for it, derived from Article14Audit. The article14Mapping in Result
        // is also populated so the report builder can call frameworkMapping(...).
        byte[] producerFp = fill32((byte) 0x11);
        CarveEvent inference =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.AI_INFERENCE,
                        producerFp,
                        aiInferencePayload("m1"));
        CarveEvent bound =
                buildEvent(
                        inference.hash(),
                        110L,
                        LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                        producerFp,
                        oversightPayload(inference.hash()));
        List<CarveEvent> chain = List.of(inference, bound);

        assertTrue(
                Article12VerdictComputer.ALL_ARTICLES.contains("14"),
                "Article 14 MUST be in ALL_ARTICLES post-U2");

        Article12VerdictComputer.Result result =
                Article12VerdictComputer.computeWithChain(
                        chain.iterator(), Article12VerdictComputer.ALL_ARTICLES, 10);

        ArticleVerdict v14 = byArticle(result.verdicts()).get("14");
        assertNotNull(v14, "Article 14 verdict MUST be emitted");
        assertEquals(1, v14.getEventsCount(), "bound oversight count = 1");
        // One bound oversight covers "oversight-bound" ; rationale = "audited" covers
        // "oversight-with-rationale" too ; no OVERRIDE action so "override-observed" is
        // uncovered → PARTIAL with that gap reason.
        assertTrue(
                "COVERED".equals(v14.getVerdict()) || "PARTIAL".equals(v14.getVerdict()),
                "honest bound oversight → COVERED or PARTIAL ; got " + v14.getVerdict());

        FrameworkMapping.Article14Mapping mapping = result.article14Mapping();
        assertTrue(
                mapping.getSubsectionsCoveredCount() >= 1,
                "article14 mapping MUST be populated (oversight-bound at minimum)");
        assertEquals(0, mapping.getUnboundOversightCount());
    }

    @Test
    void verdict_count_equals_verifier_count_on_same_chain() {
        // U1 equality contract : the verdict computer's bound-oversight count must equal
        // OversightBindingVerifier's count on the same chain (when all bind). If they ever
        // diverge, the dashboard/report and the prospect's WASM verifier disagree — exactly
        // the U1 finding's surface.
        byte[] producerFp = fill32((byte) 0x11);
        CarveEvent inference =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.AI_INFERENCE,
                        producerFp,
                        aiInferencePayload("m1"));
        CarveEvent bound =
                buildEvent(
                        inference.hash(),
                        110L,
                        LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                        producerFp,
                        oversightPayload(inference.hash()));
        List<CarveEvent> chain = List.of(inference, bound);

        Article12VerdictComputer.Result result =
                Article12VerdictComputer.computeWithChain(
                        chain.iterator(), Article12VerdictComputer.ALL_ARTICLES, 10);
        OversightBindingResult vr = OversightBindingVerifier.verify(chain.iterator());

        ArticleVerdict v122d = byArticle(result.verdicts()).get("12.2d");
        assertTrue(
                vr instanceof OversightBindingResult.Verified,
                "verifier must return Verified on an honest chain");
        long verifierCount = ((OversightBindingResult.Verified) vr).oversightCount();
        assertEquals(
                (int) verifierCount,
                v122d.getEventsCount(),
                "verdict computer bound count must EQUAL the verifier's bound count "
                        + "(U1 equality contract) — divergence here is exactly what the "
                        + "FINAL_AUDIT flagged");
    }
}
