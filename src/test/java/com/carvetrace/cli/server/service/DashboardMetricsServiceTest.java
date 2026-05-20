/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.DashboardCryptoStateDto;
import com.carvetrace.cli.server.dto.DashboardEventsOverTimeDto;
import com.carvetrace.cli.server.dto.DashboardRecentActivityDto;
import com.carvetrace.cli.server.dto.DashboardRiskIndicatorsDto;
import com.carvetrace.cli.server.dto.DashboardTypeDistributionDto;
import com.carvetrace.cli.server.dto.IntegrityResultDto;
import com.carvetrace.cli.server.testfixture.ServerTestFixture;
import java.nio.file.Path;
import java.security.KeyPair;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DashboardMetricsServiceTest {

    @Test
    void recent_activity_returns_most_recent_first_capped_by_limit(@TempDir Path tmp)
            throws Exception {
        DashboardMetricsService svc = newServiceWith(tmp, 3);
        DashboardRecentActivityDto out = svc.getRecentActivity(2);
        assertThat(out.events()).hasSize(2);
        // Most recent first → strictly non-increasing HLC.
        long prev = Long.MAX_VALUE;
        for (DashboardRecentActivityDto.RecentEvent e : out.events()) {
            assertThat(e.hlc()).isLessThanOrEqualTo(prev);
            prev = e.hlc();
        }
    }

    @Test
    void recent_activity_on_empty_chain_returns_empty_list(@TempDir Path tmp) throws Exception {
        // No seedEvents call — envelope log doesn't exist yet.
        DashboardMetricsService svc = newServiceWith(tmp, 0);
        DashboardRecentActivityDto out = svc.getRecentActivity(10);
        assertThat(out.events()).isEmpty();
    }

    @Test
    void type_distribution_counts_events_by_schema_hash(@TempDir Path tmp) throws Exception {
        DashboardMetricsService svc = newServiceWith(tmp, 5);
        DashboardTypeDistributionDto out = svc.getTypeDistribution(0L, Long.MAX_VALUE);
        long total = out.eventTypes().stream().mapToLong(s -> s.count()).sum();
        assertThat(total).isEqualTo(5L);
    }

    @Test
    void events_over_time_buckets_match_window_total(@TempDir Path tmp) throws Exception {
        DashboardMetricsService svc = newServiceWith(tmp, 4);
        DashboardEventsOverTimeDto out = svc.getEventsOverTime(0L, Long.MAX_VALUE, "day");
        long sum =
                out.buckets().stream()
                        .mapToLong(DashboardEventsOverTimeDto.Bucket::totalCount)
                        .sum();
        assertThat(sum).isEqualTo(4L);
        assertThat(out.bucketSpec()).isEqualTo("day");
    }

    @Test
    void risk_indicators_returns_zero_indicators_on_chain_without_inference_events(
            @TempDir Path tmp) throws Exception {
        // Seeded events use a zero schemaHash — they're neither inference-class nor
        // oversight-class per the LifecycleSchemaHashes classification, so the
        // decisions_without_oversight risk indicator should NOT fire.
        DashboardMetricsService svc = newServiceWith(tmp, 3);
        DashboardRiskIndicatorsDto out = svc.getRiskIndicators(0L, Long.MAX_VALUE);
        assertThat(out.indicators()).isEmpty();
    }

    @Test
    void snapshot_cache_dedupes_consecutive_calls(@TempDir Path tmp) throws Exception {
        DashboardMetricsService svc = newServiceWith(tmp, 2);
        DashboardMetricsService.DashboardSnapshot a =
                svc.getOrComputeSnapshot(0L, Long.MAX_VALUE, "day");
        DashboardMetricsService.DashboardSnapshot b =
                svc.getOrComputeSnapshot(0L, Long.MAX_VALUE, "day");
        // Same object reference proves the second call hit the cache rather than recomputing.
        assertThat(a).isSameAs(b);
    }

    @Test
    void crypto_state_falls_back_gracefully_on_empty_chain_and_no_anchors(@TempDir Path tmp)
            throws Exception {
        DashboardMetricsService svc = newServiceWith(tmp, 0);
        DashboardCryptoStateDto out = svc.getCryptoState();
        // ChainStatusService returns a zero-filled head for empty chains (eventCount=0,
        // lastHlc=-1) — the UI surfaces this as the empty-state placeholder. The other two
        // sub-records ARE null when their underlying source is unavailable.
        assertThat(out.chainHead()).isNotNull();
        assertThat(out.chainHead().eventCount()).isZero();
        assertThat(out.latestAnchor()).isNull();
        assertThat(out.integrity()).isNull();
    }

    // ---- helpers ----

    private static DashboardMetricsService newServiceWith(Path tmp, int eventCount)
            throws Exception {
        if (eventCount > 0) {
            KeyPair kp = ServerTestFixture.newKeyPair();
            String[] payloads = new String[eventCount];
            for (int i = 0; i < eventCount; i++) payloads[i] = "{\"tx_id\":\"t-" + i + "\"}";
            ServerTestFixture.seedEvents(tmp, kp, payloads);
        }
        CarveTraceProperties props = ServerTestFixture.props(tmp, null, null);
        ProducerKeyService keyService = new ProducerKeyService(props);
        keyService.load();
        EventQueryService events = new EventQueryService(props);
        ChainStatusService chainStatus = new ChainStatusService(events, keyService, props);
        AnchorQueryService anchorQuery = new AnchorQueryService(props);
        IntegrityService integrity = mock(IntegrityService.class);
        when(integrity.last()).thenReturn(IntegrityResultDto.pending());
        return new DashboardMetricsService(props, chainStatus, anchorQuery, integrity);
    }
}
