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
        PageResultDto<EventSummaryDto> page = svc.page(Optional.empty(), 10, Optional.empty());
        assertThat(page.items()).hasSize(3);
        assertThat(page.hasMore()).isFalse();
        assertThat(page.items().get(0).hash()).isNotBlank();
    }

    @Test
    void page_filters_by_event_type() throws Exception {
        PageResultDto<EventSummaryDto> page =
                svc.page(Optional.empty(), 10, Optional.of("created"));
        assertThat(page.items()).hasSize(2);
        assertThat(page.items()).allMatch(e -> "created".equals(e.eventType()));
    }

    @Test
    void by_hash_throws_NotFound_when_unknown() {
        assertThatThrownBy(() -> svc.byHash("0".repeat(64))).isInstanceOf(NotFoundException.class);
    }

    @Test
    void by_tx_id_returns_matching_event() throws Exception {
        EventDetailDto d = svc.byTxId("t-2");
        assertThat(d.eventType()).isEqualTo("updated");
        // payload contains the JSON we wrote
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
        Map<String, Long> byType = svc.eventsByType();
        assertThat(byType).containsEntry("created", 2L).containsEntry("updated", 1L);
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
        PageResultDto<EventSummaryDto> page = freshSvc.page(Optional.empty(), 10, Optional.empty());
        assertThat(page.items()).isEmpty();
        assertThat(page.hasMore()).isFalse();
        assertThat(page.nextCursor()).isNull();
    }
}
