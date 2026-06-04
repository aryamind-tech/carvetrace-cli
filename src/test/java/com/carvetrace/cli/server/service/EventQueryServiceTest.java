/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.EventDetailDto;
import com.carvetrace.cli.server.dto.EventSummaryDto;
import com.carvetrace.cli.server.dto.PageResultDto;
import com.carvetrace.cli.server.error.NotFoundException;
import com.carvetrace.cli.server.testfixture.ServerTestFixture;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EventQueryServiceTest {

    private EventQueryService svc;

    @BeforeEach
    void seed(@TempDir Path tmp) throws Exception {
        KeyPair kp = ServerTestFixture.newKeyPair();
        ServerTestFixture.seedEvents(
                tmp,
                kp,
                "{\"tx_id\":\"t-1\",\"event_type\":\"created\"}",
                "{\"tx_id\":\"t-2\",\"event_type\":\"updated\"}",
                "{\"tx_id\":\"t-3\",\"event_type\":\"created\"}");
        CarveTraceProperties props = ServerTestFixture.props(tmp, null, null);
        svc = new EventQueryService(props);
    }

    @Test
    void page_returns_summaries_in_seq_order() throws Exception {
        PageResultDto<EventSummaryDto> page =
                svc.page(
                        Optional.empty(), 10, Optional.empty(), Optional.empty(), Optional.empty());
        assertThat(page.items()).hasSize(3);
        assertThat(page.hasMore()).isFalse();
        assertThat(page.items().get(0).hash()).isNotBlank();
    }

    @Test
    void page_filters_by_event_type(@TempDir Path typedDir) throws Exception {
        // CARVETRACE.FORGEABILITY Phase U3 — eventType resolves via signed schema_hash, NOT a
        // forgeable "event_type":"…" JSON substring. Seed events with registered hashes so the
        // filter exercises the post-U3 contract (label = "ai.inference" / "ai.oversight").
        KeyPair kp = ServerTestFixture.newKeyPair();
        ServerTestFixture.seedEventWithSchemaHash(
                typedDir, kp, LifecycleSchemaHashes.AI_INFERENCE, new byte[] {0x01});
        ServerTestFixture.seedEventWithSchemaHash(
                typedDir, kp, LifecycleSchemaHashes.HUMAN_OVERSIGHT, new byte[] {0x02});
        ServerTestFixture.seedEventWithSchemaHash(
                typedDir, kp, LifecycleSchemaHashes.AI_INFERENCE, new byte[] {0x03});
        EventQueryService typedSvc =
                new EventQueryService(ServerTestFixture.props(typedDir, null, null));

        PageResultDto<EventSummaryDto> page =
                typedSvc.page(
                        Optional.empty(),
                        10,
                        Optional.of("ai.inference"),
                        Optional.empty(),
                        Optional.empty());
        assertThat(page.items()).hasSize(2);
        assertThat(page.items()).allMatch(e -> "ai.inference".equals(e.eventType()));
    }

    @Test
    void page_filters_by_hlc_window() throws Exception {
        // The 3 seed events were written in quick succession ; capture their actual HLCs and
        // exercise from/to filtering against narrow windows.
        PageResultDto<EventSummaryDto> all =
                svc.page(
                        Optional.empty(), 10, Optional.empty(), Optional.empty(), Optional.empty());
        long firstHlc = all.items().get(0).hlc();
        long secondHlc = all.items().get(1).hlc();
        long lastHlc = all.items().get(2).hlc();
        // Pin to >= second event only — exact-match on secondHlc must be included.
        PageResultDto<EventSummaryDto> fromSecond =
                svc.page(
                        Optional.empty(),
                        10,
                        Optional.empty(),
                        Optional.of(secondHlc),
                        Optional.empty());
        assertThat(fromSecond.items()).hasSize(2);
        assertThat(fromSecond.items().get(0).hlc()).isEqualTo(secondHlc);
        // Cap to <= second event only — first + second visible, third filtered.
        PageResultDto<EventSummaryDto> toSecond =
                svc.page(
                        Optional.empty(),
                        10,
                        Optional.empty(),
                        Optional.empty(),
                        Optional.of(secondHlc));
        assertThat(toSecond.items()).hasSize(2);
        assertThat(toSecond.items().get(1).hlc()).isEqualTo(secondHlc);
        // Window between first and last excluded — only the middle event.
        PageResultDto<EventSummaryDto> windowed =
                svc.page(
                        Optional.empty(),
                        10,
                        Optional.empty(),
                        Optional.of(firstHlc + 1),
                        Optional.of(lastHlc - 1));
        // The window may be empty if HLCs are too close, but it must never return excluded ones.
        assertThat(windowed.items()).allMatch(e -> e.hlc() > firstHlc && e.hlc() < lastHlc);
    }

    @Test
    void by_hash_throws_NotFound_when_unknown() {
        assertThatThrownBy(() -> svc.byHash("0".repeat(64))).isInstanceOf(NotFoundException.class);
    }

    @Test
    void by_tx_id_returns_matching_event() throws Exception {
        EventDetailDto d = svc.byTxId("t-2");
        // CARVETRACE.FORGEABILITY Phase U3 — eventType derives from signed schema_hash, NOT
        // from the JSON payload. The seed events use the default zero schema_hash, so
        // eventType is null (UNRECOGNIZED). The tx_id lookup itself still works (tx_id
        // remains a JSON-scan field — tx_id is operator metadata, not a type discriminator).
        assertThat(d.eventType()).isNull();
        assertThat(d.payloadHex()).isNotBlank();
    }

    @Test
    void chain_head_reports_count_and_hlc_window() throws Exception {
        Map<String, Object> head = svc.chainHead();
        assertThat(head.get("count")).isEqualTo(3L);
        assertThat((long) head.get("firstHlc")).isGreaterThanOrEqualTo(0L);
        assertThat((long) head.get("lastHlc")).isGreaterThanOrEqualTo((long) head.get("firstHlc"));
        assertThat((String) head.get("lastHash")).hasSize(64);
    }

    @Test
    void events_by_type_aggregates_correctly() throws Exception {
        // CARVETRACE.FORGEABILITY Phase U3 — types come from the signed schema_hash registry,
        // never from a JSON content scan. The 3 seed events use zero schema_hash, so they all
        // classify as null → "(untyped)". This pins the post-U3 contract : presence of
        // forgeable "event_type" substrings in JSON payloads does NOT influence the type label.
        Map<String, Long> byType = svc.eventsByType();
        assertThat(byType).containsEntry("(untyped)", 3L);
        assertThat(byType).doesNotContainKey("created");
        assertThat(byType).doesNotContainKey("updated");
    }

    @Test
    void event_type_resolves_via_schemaHash_for_protobuf_payloads(@TempDir Path protoDir)
            throws Exception {
        // Producers that write protobuf payloads (AI inference, human oversight, etc.) cannot be
        // discovered by the JSON-scan path. They are resolved via the schemaHash → label registry,
        // which uses the same discriminator the proof / bundle / AI Act report categorize on.
        KeyPair kp = ServerTestFixture.newKeyPair();
        ServerTestFixture.seedEventWithSchemaHash(
                protoDir, kp, LifecycleSchemaHashes.AI_INFERENCE, new byte[] {0x01, 0x02, 0x03});
        EventQueryService protoSvc =
                new EventQueryService(ServerTestFixture.props(protoDir, null, null));

        Map<String, Long> byType = protoSvc.eventsByType();

        assertThat(byType).containsKey("ai.inference");
        assertThat(byType.get("ai.inference")).isEqualTo(1L);
        assertThat(byType).doesNotContainKey("(untyped)");
    }

    @Test
    void event_type_remains_null_for_unknown_schemaHash(@TempDir Path unknownDir) throws Exception {
        // Genuinely unknown event types (no JSON field, no schemaHash match) still return null —
        // preserves the historical contract for callers that branch on it.
        KeyPair kp = ServerTestFixture.newKeyPair();
        ServerTestFixture.seedEventWithSchemaHash(unknownDir, kp, new byte[32], new byte[] {0x42});
        EventQueryService unknownSvc =
                new EventQueryService(ServerTestFixture.props(unknownDir, null, null));

        Map<String, Long> byType = unknownSvc.eventsByType();

        assertThat(byType).containsKey("(untyped)");
        assertThat(byType).doesNotContainKey("raw_payload");
    }

    @Test
    void findByField_returns_empty_when_index_not_populated() throws Exception {
        // Phase D.1 ships the reader + endpoint with no write hook yet. With the seed events
        // (JSON payloads, no schemaHash in PARSERS, and crucially no extractor wired), the idx:
        // namespace in the eventLog is empty. The query must return an empty page cleanly —
        // no exceptions, no spurious results.
        PageResultDto<EventSummaryDto> page =
                svc.findByField(
                        LifecycleSchemaHashes.AI_INFERENCE,
                        "model_id",
                        "anything",
                        Optional.empty(),
                        50);
        assertThat(page.items()).isEmpty();
        assertThat(page.hasMore()).isFalse();
    }

    @Test
    void findByField_returns_empty_on_unknown_schema() throws Exception {
        // 32 zero bytes is the JSON-payload "default" schemaHash used by ServerTestFixture ;
        // no index entries exist for it either. Still no exception, empty result.
        PageResultDto<EventSummaryDto> page =
                svc.findByField(new byte[32], "any_field", "any_value", Optional.empty(), 50);
        assertThat(page.items()).isEmpty();
    }

    @Test
    void page_returns_empty_when_envelope_log_absent(@TempDir Path emptyDir) throws Exception {
        // Fresh-start scenario: the carve-data dir exists but has no envelopes/
        // sub-dir yet (typical of a brand-new `carvetrace serve` against a
        // /tmp path). EnvelopeLogReader throws "no envelope log at ..." ; the
        // service should swallow that and return an empty page rather than
        // bubbling a 500 to the UI.
        EventQueryService freshSvc =
                new EventQueryService(ServerTestFixture.props(emptyDir, null, null));
        PageResultDto<EventSummaryDto> page =
                freshSvc.page(
                        Optional.empty(), 10, Optional.empty(), Optional.empty(), Optional.empty());
        assertThat(page.items()).isEmpty();
        assertThat(page.hasMore()).isFalse();
        assertThat(page.nextCursor()).isNull();
    }
}
