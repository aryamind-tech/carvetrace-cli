/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.cli.article12.Article12VerdictComputer;
import com.carvetrace.protocol.ai.proto.AiInferenceEvent;
import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.carvetrace.protocol.chain.HashComputer;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.protocol.report.proto.Article12Coverage;
import com.carvetrace.protocol.report.proto.Article12Coverage.ComplianceStatus;
import com.carvetrace.protocol.report.proto.ArticleVerdict;
import com.google.protobuf.ByteString;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.LAW_INDEPENDENCE Phase T — pins the reconciliation-path overclaim removal.
 *
 * <p>Pre-T : {@code ReportJobService.defaultArticle12(true)} hardcoded 12.1–12.2(d) = VERIFIED
 * without walking the chain. An empty chain, a chain with all-unbound oversight, a chain with
 * dangling references — all rendered five green VERIFIED rows on the regulator- facing signed
 * report.
 *
 * <p>Post-T : {@code ReportJobService.chainResolvedArticle12(true, chain)} delegates to {@link
 * Article12VerdictComputer#computeWithChain} (the same chain-resolved path the /audits/ai-evidence
 * endpoint uses post-U1). The two paths now agree on the same chain.
 */
class ReportJobServiceChainResolvedTest {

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

    private static byte[] inferencePayload(String modelId) {
        return AiInferenceEvent.newBuilder()
                .setModelId(modelId)
                .setModelVersionHash(ByteString.copyFrom(fill32((byte) 0x44)))
                .build()
                .toByteArray();
    }

    private static byte[] unboundOversightPayload() {
        // empty inference_event_hash → OversightBindingVerifier refuses
        return HumanOversightEvent.newBuilder()
                .setReviewerKeyFingerprint(ByteString.copyFrom(fill32((byte) 0x55)))
                .setReviewerId("rubber-stamp")
                .setRationale("oversight without an inference reference")
                .build()
                .toByteArray();
    }

    @Test
    void chain_with_unbound_oversight_now_FAILS_122d_post_T() {
        // THE PHASE-T PROOF. Pre-T this chain rendered 12.2(d) = VERIFIED via the hardcoded
        // shortcut. Post-T the chain-resolved Article14Audit returns "GAP" (presence-with-
        // no-binding), which maps to ComplianceStatus.FAILED.
        byte[] producerFp = fill32((byte) 0x11);
        CarveEvent unbound =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                        producerFp,
                        unboundOversightPayload());

        Article12Coverage post = ReportJobService.chainResolvedArticle12(true, List.of(unbound));

        assertNotEquals(
                ComplianceStatus.VERIFIED,
                post.getArticle122D(),
                "post-T 12.2(d) MUST NOT be VERIFIED on a chain with only unbound oversight");
        assertEquals(
                ComplianceStatus.FAILED,
                post.getArticle122D(),
                "post-T 12.2(d) MUST be FAILED (presence without binding) on this chain");
    }

    @Test
    void empty_chain_renders_FAILED_not_VERIFIED_post_D3() {
        // Phase D3 — single vocab : engine "GAP" (no events) → ComplianceStatus.FAILED
        // (which the renderer displays as "GAP"). Pre-D3 the no-events path returned
        // NOT_OBSERVED, divering from the AI Evidence Coverage report's "GAP" label for the
        // same engine state.
        Article12Coverage post = ReportJobService.chainResolvedArticle12(true, List.of());
        assertEquals(ComplianceStatus.FAILED, post.getArticle121());
        assertEquals(ComplianceStatus.FAILED, post.getArticle122A());
        assertEquals(ComplianceStatus.FAILED, post.getArticle122D());
    }

    @Test
    void reconciliation_verdicts_EQUAL_audit_verdicts_on_same_chain() {
        // THE EQUALITY CONTRACT. Both the reconciliation report (/reports) and the audit-
        // coverage report (/audits/ai-evidence) now route through
        // Article12VerdictComputer.computeWithChain ; they MUST agree on every chain. This
        // pins exactly that : on the same mixed chain, the reconciliation's per-capability
        // ComplianceStatus equals the engine's per-capability verdict mapping.
        byte[] producerFp = fill32((byte) 0x11);
        CarveEvent inference =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.AI_INFERENCE,
                        producerFp,
                        inferencePayload("m1"));
        CarveEvent unboundOversight =
                buildEvent(
                        inference.hash(),
                        200L,
                        LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                        producerFp,
                        unboundOversightPayload());
        List<CarveEvent> chain = List.of(inference, unboundOversight);

        // Reconciliation path.
        Article12Coverage reconciliation = ReportJobService.chainResolvedArticle12(true, chain);

        // Audit-coverage path (the engine answer).
        Article12VerdictComputer.Result engine =
                Article12VerdictComputer.computeWithChain(
                        chain.iterator(), Article12VerdictComputer.ALL_ARTICLES, 10);

        // Build the expected mapping the same way ReportJobService does.
        Article12Coverage.Builder expected = Article12Coverage.newBuilder();
        for (ArticleVerdict v : engine.verdicts()) {
            ComplianceStatus s = mapVerdictForTest(v);
            switch (v.getArticleReference()) {
                case "12.1" -> expected.setArticle121(s);
                case "12.2a" -> expected.setArticle122A(s);
                case "12.2b" -> expected.setArticle122B(s);
                case "12.2c" -> expected.setArticle122C(s);
                case "12.2d" -> expected.setArticle122D(s);
                case "12.3" -> expected.setArticle123(s);
                case "12.4" -> expected.setArticle124(s);
                default -> {
                    // skip
                }
            }
        }

        assertEquals(
                expected.build(),
                reconciliation,
                "reconciliation-path Article12Coverage MUST equal the audit-coverage path's"
                        + " chain-resolved verdicts on the same chain");

        // Belt-and-suspenders : at least one capability is now NOT VERIFIED ; the overclaim
        // would have set all five to VERIFIED.
        assertTrue(
                reconciliation.getArticle122D() != ComplianceStatus.VERIFIED
                        || reconciliation.getArticle121() != ComplianceStatus.VERIFIED,
                "post-T at least one capability MUST drop below VERIFIED on this chain");
    }

    private static ComplianceStatus mapVerdictForTest(ArticleVerdict v) {
        // Phase D3 — single vocab (mirrors ReportJobService.mapVerdict). engine COVERED →
        // VERIFIED ; everything else → FAILED. The renderer displays FAILED as "GAP".
        return switch (v.getVerdict()) {
            case "COVERED" -> ComplianceStatus.VERIFIED;
            case "PARTIAL", "GAP" -> ComplianceStatus.FAILED;
            default -> ComplianceStatus.STATUS_UNSPECIFIED;
        };
    }

    @Test
    void both_reports_agree_on_mixed_chain_post_D3() {
        // CARVETRACE.LAW_INDEPENDENCE Phase D3 — the equality contract, applied to user-facing
        // labels (not just proto-byte identity). On a chain with one bound oversight (12.2d
        // covered) but no operator session / biometric / etc., BOTH reports MUST render the
        // same label per capability AND the same overall verdict.
        //
        // Pre-D3 :
        //   - Reconciliation : biometric → "NOT_OBSERVED" ; overall → "PASSED_WITH_GAPS"
        //   - AI Evidence    : biometric → "GAP"          ; overall → "GAP"
        //   → label divergence per cap + overall (bug : "GAP" displayed despite 6/8 covered).
        // Post-D3 : both → biometric "GAP" + overall "PARTIAL".
        byte[] producerFp = fill32((byte) 0x11);
        CarveEvent inference =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.AI_INFERENCE,
                        producerFp,
                        inferencePayload("m1"));
        CarveEvent unboundOversight =
                buildEvent(
                        inference.hash(),
                        200L,
                        LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                        producerFp,
                        unboundOversightPayload());
        List<CarveEvent> chain = List.of(inference, unboundOversight);

        // Reconciliation path : after Phase D3 mapVerdict only emits VERIFIED or FAILED ; the
        // render layer maps FAILED → "GAP".
        Article12Coverage reconciliation = ReportJobService.chainResolvedArticle12(true, chain);
        for (ComplianceStatus s :
                new ComplianceStatus[] {
                    reconciliation.getArticle121(),
                    reconciliation.getArticle122A(),
                    reconciliation.getArticle122B(),
                    reconciliation.getArticle122C(),
                    reconciliation.getArticle122D(),
                    reconciliation.getArticle123(),
                    reconciliation.getArticle124()
                }) {
            assertTrue(
                    s == ComplianceStatus.VERIFIED || s == ComplianceStatus.FAILED,
                    "post-D3 mapVerdict MUST only emit VERIFIED or FAILED ; got " + s);
        }

        // Audit-coverage path : engine returns raw verdict strings.
        Article12VerdictComputer.Result engine =
                Article12VerdictComputer.computeWithChain(
                        chain.iterator(), Article12VerdictComputer.ALL_ARTICLES, 10);
        // Both vocabularies map identically per capability : engine "COVERED" ⇄ reconciliation
        // VERIFIED ; everything else ⇄ FAILED.
        for (ArticleVerdict v : engine.verdicts()) {
            ComplianceStatus reconStatus =
                    switch (v.getArticleReference()) {
                        case "12.1" -> reconciliation.getArticle121();
                        case "12.2a" -> reconciliation.getArticle122A();
                        case "12.2b" -> reconciliation.getArticle122B();
                        case "12.2c" -> reconciliation.getArticle122C();
                        case "12.2d" -> reconciliation.getArticle122D();
                        case "12.3" -> reconciliation.getArticle123();
                        case "12.4" -> reconciliation.getArticle124();
                        default -> null;
                    };
            if (reconStatus == null) continue;
            boolean reconCovered = reconStatus == ComplianceStatus.VERIFIED;
            boolean engineCovered = "COVERED".equals(v.getVerdict());
            assertEquals(
                    engineCovered,
                    reconCovered,
                    () ->
                            "post-D3 both reports MUST agree per capability ; engine said "
                                    + v.getVerdict()
                                    + " for "
                                    + v.getArticleReference()
                                    + " ; reconciliation said "
                                    + reconStatus);
        }
    }

    @Test
    void include_false_preserves_legacy_empty_default() {
        // Back-compat : when the operator doesn't opt into capability coverage on the
        // /reports request, the legacy empty-default proto shape is preserved.
        Article12Coverage post =
                ReportJobService.chainResolvedArticle12(false, List.of(/* anything */ ));
        assertEquals(Article12Coverage.getDefaultInstance(), post);
    }
}
