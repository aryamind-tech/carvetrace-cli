/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.DashboardCryptoStateDto;
import com.carvetrace.cli.server.dto.DashboardEventsOverTimeDto;
import com.carvetrace.cli.server.dto.DashboardModelDistributionDto;
import com.carvetrace.cli.server.dto.DashboardOversightStatsDto;
import com.carvetrace.cli.server.dto.DashboardRecentActivityDto;
import com.carvetrace.cli.server.dto.DashboardRiskIndicatorsDto;
import com.carvetrace.cli.server.dto.DashboardTypeDistributionDto;
import com.carvetrace.cli.server.persistence.EnvelopeLogReader;
import com.carvetrace.cli.server.persistence.TsaAnchorFileReader;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.protocol.report.proto.FrameworkMapping;
import com.carvetrace.protocol.report.proto.OperationalSummary;
import com.carvetrace.protocol.report.proto.RepresentativeSample;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.sdk.pii.IdentityPseudonymizer;
import com.carvetrace.sdk.report.decoder.PayloadDecoderService;
import com.carvetrace.sdk.report.decoder.PrivacyMode;
import com.carvetrace.sdk.report.rich.ChainEventCursor;
import com.carvetrace.sdk.report.rich.MostRecentSampling;
import com.carvetrace.sdk.report.rich.RichReportComputer;
import com.carvetrace.verify.article12.classifier.EventTypeClassifier;
import com.carvetrace.verify.article14.Article14Audit;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * CARVETRACE.V04.BUSINESS_DASHBOARD Phase 3a — operational metrics aggregator behind the dashboard
 * REST surface ({@link com.carvetrace.cli.server.controller.DashboardController}).
 *
 * <p><b>Compute model</b> : a single {@link RichReportComputer#compute} call (per cache key) yields
 * {@link com.carvetrace.protocol.report.proto.OperationalSummary} + {@link
 * com.carvetrace.protocol.report.proto.RepresentativeSample} ; in parallel, a {@link
 * BucketingChainEventCursor} wrapping the same chain walk accumulates per-time-bucket event counts
 * (so one chain pass produces both the rich layer AND the time-series histogram). The 6 metrics
 * endpoints (events-over-time / type-distribution / model-distribution / oversight-stats /
 * risk-indicators / recent-activity) all slice from this single {@link DashboardSnapshot}.
 *
 * <p><b>Caching</b> (operator Q2 decision) : in-memory 30s TTL. {@link ConcurrentHashMap#compute}
 * dedupes concurrent compute attempts for the same {@code (fromHlc, toHlc, bucketSpec)} key so a
 * burst of dashboard requests during a UI page load triggers exactly one chain walk. Disk-backed
 * incremental index is tracked as future TD ({@code TECHNICAL_DEBT.md}).
 *
 * <p><b>Cold-load guard</b> (operator Q2 decision) : every compute is timed ; computes exceeding
 * {@link #COLD_LOAD_WARNING_MILLIS} are logged at WARN level so SHIP_DASHBOARD.md can quote a
 * measured number. The UI handles "feels slow" via its own skeleton/timeout — backend doesn't abort
 * an in-flight chain walk (RocksDB iteration isn't safely interruptible).
 *
 * <p><b>TsaCoverage honesty</b> : anchors loaded from {@code dataDir/anchors/} via {@link
 * TsaAnchorFileReader} (same source as {@link AnchorQueryService}). When the directory is empty, we
 * still set the {@code tsa_coverage} field but the dashboard surfaces it as "—" in the UI rather
 * than "0% coverage" (the {@code rich_report} renderer's honest-skip pattern from RICH_REPORTS
 * Phase 6.1, ported here).
 */
@Service
public class DashboardMetricsService {

    private static final Logger LOG = LoggerFactory.getLogger(DashboardMetricsService.class);

    private static final HexFormat HEX = HexFormat.of();

    /** Operator Q2 — 30-second cache TTL. */
    static final long CACHE_TTL_MILLIS = 30_000L;

    /** Operator Q2 — log a WARN above this threshold so SHIP can quote the cold-load number. */
    static final long COLD_LOAD_WARNING_MILLIS = 5_000L;

    /** Default representative-sample size for dashboard model/outcome distributions. */
    private static final int DASHBOARD_SAMPLE_SIZE = 50;

    /** Default time window when the caller doesn't specify ?from / ?to. */
    public static final long DEFAULT_WINDOW_MILLIS = 30L * 24 * 3_600 * 1_000;

    /** Bucket sizes — operator-facing strings. */
    static final String BUCKET_HOUR = "hour";

    static final String BUCKET_DAY = "day";

    private final CarveTraceProperties props;
    private final ChainStatusService chainStatus;
    private final AnchorQueryService anchorQuery;
    private final IntegrityService integrity;

    private final ConcurrentHashMap<CacheKey, CachedSnapshot> cache = new ConcurrentHashMap<>();

    public DashboardMetricsService(
            CarveTraceProperties props,
            ChainStatusService chainStatus,
            AnchorQueryService anchorQuery,
            IntegrityService integrity) {
        this.props = props;
        this.chainStatus = chainStatus;
        this.anchorQuery = anchorQuery;
        this.integrity = integrity;
    }

    // ------------------------------------------------------------------
    // Public — one method per endpoint slice
    // ------------------------------------------------------------------

    public DashboardEventsOverTimeDto getEventsOverTime(long fromHlc, long toHlc, String bucket) {
        DashboardSnapshot snap = getOrComputeSnapshot(fromHlc, toHlc, normalizeBucket(bucket));
        List<DashboardEventsOverTimeDto.Bucket> out = new ArrayList<>();
        for (Map.Entry<Long, Map<String, Long>> e : snap.timeBuckets.entrySet()) {
            long total = e.getValue().values().stream().mapToLong(Long::longValue).sum();
            out.add(new DashboardEventsOverTimeDto.Bucket(e.getKey(), total, e.getValue()));
        }
        return new DashboardEventsOverTimeDto(normalizeBucket(bucket), fromHlc, toHlc, out);
    }

    public DashboardTypeDistributionDto getTypeDistribution(long fromHlc, long toHlc) {
        DashboardSnapshot snap = getOrComputeSnapshot(fromHlc, toHlc, BUCKET_DAY);
        OperationalSummary os = snap.rich.operationalSummary();
        // RichReportComputer keys its event-type counts by the raw 32-byte schema_hash hex
        // (RichReportComputer.compute → schemaHashKey). Route each key through the unified
        // EventTypeClassifier so the wire DTO surfaces "ai.inference" / "ai.oversight" / etc.
        // — the same label space as /chain/stats and the report path. Hashes that fall outside
        // the registry stay as hex (faithful representation of an unknown type).
        List<DashboardTypeDistributionDto.EventTypeSlice> types =
                os.getCountsByEventTypeList().stream()
                        .map(
                                e ->
                                        new DashboardTypeDistributionDto.EventTypeSlice(
                                                resolveTypeKeyToLabel(e.getEventType()),
                                                e.getCount()))
                        .toList();
        List<DashboardTypeDistributionDto.OutcomeSlice> outcomes =
                os.getOutcomeDistributionList().stream()
                        .map(
                                o ->
                                        new DashboardTypeDistributionDto.OutcomeSlice(
                                                o.getOutcome(), o.getCount()))
                        .toList();
        return new DashboardTypeDistributionDto(fromHlc, toHlc, types, outcomes);
    }

    /**
     * Resolve a 64-char hex schema_hash key (as emitted by {@link RichReportComputer}) to its
     * canonical type label via {@link EventTypeClassifier#DEFAULT}. Returns the input unchanged if
     * it isn't a valid hex schema_hash or isn't in the registry.
     */
    private static String resolveTypeKeyToLabel(String hexKey) {
        if (hexKey == null || hexKey.length() != 64) return hexKey;
        byte[] bytes;
        try {
            bytes = HEX.parseHex(hexKey);
        } catch (IllegalArgumentException e) {
            return hexKey;
        }
        String label = EventTypeClassifier.DEFAULT.classify(bytes, new byte[0]);
        return (label == null || label.isEmpty()) ? hexKey : label;
    }

    public DashboardModelDistributionDto getModelDistribution(long fromHlc, long toHlc) {
        DashboardSnapshot snap = getOrComputeSnapshot(fromHlc, toHlc, BUCKET_DAY);
        OperationalSummary os = snap.rich.operationalSummary();
        RepresentativeSample sample = snap.rich.representativeSample();
        List<DashboardModelDistributionDto.ModelSlice> models =
                os.getModelDistributionList().stream()
                        .map(
                                m ->
                                        new DashboardModelDistributionDto.ModelSlice(
                                                m.getModelId(),
                                                m.getModelVersion(),
                                                m.getEventCount()))
                        .toList();
        return new DashboardModelDistributionDto(fromHlc, toHlc, sample.getSampleSize(), models);
    }

    public DashboardOversightStatsDto getOversightStats(long fromHlc, long toHlc) {
        DashboardSnapshot snap = getOrComputeSnapshot(fromHlc, toHlc, BUCKET_DAY);
        OperationalSummary os = snap.rich.operationalSummary();
        long inferenceCount = 0L;
        long presenceOversightCount = 0L;
        // Match against the classifier-resolved labels (getTypeDistribution applies the same
        // mapping). Note: getCountsByEventTypeList here still carries hex keys ; the resolution
        // happens at the DTO layer above. We resolve both possible forms (hex AND label) so this
        // counter is robust whether the snapshot is post-processed or not.
        String inferenceHashHex = HEX.formatHex(LifecycleSchemaHashes.AI_INFERENCE);
        String oversightHashHex = HEX.formatHex(LifecycleSchemaHashes.HUMAN_OVERSIGHT);
        for (OperationalSummary.EventTypeCount c : os.getCountsByEventTypeList()) {
            String key = c.getEventType();
            if (key.equals(inferenceHashHex) || "ai.inference".equals(key)) {
                inferenceCount = c.getCount();
            } else if (key.equals(oversightHashHex) || "ai.oversight".equals(key)) {
                presenceOversightCount = c.getCount();
            }
        }
        // CARVETRACE.FORGEABILITY Phase U1 (2026-06-04) — coverage = bound-verified, not
        // presence. Pre-U1 the dashboard's "Oversight coverage" tile read
        // `oversight / inference` from presence counts. Post-U1 we run the same
        // OversightBindingVerifier the bundled WASM verifier runs, count ONLY bound
        // oversights, and show `bound / inference`. A chain with an unbound oversight
        // (empty inference_event_hash) now correctly reads as uncovered.
        long boundOversightCount = computeBoundOversightCount(fromHlc, toHlc);
        long without = Math.max(0L, inferenceCount - boundOversightCount);
        double coverageRate =
                inferenceCount == 0L ? 0.0 : (double) boundOversightCount / (double) inferenceCount;
        return new DashboardOversightStatsDto(
                fromHlc, toHlc, coverageRate, inferenceCount, boundOversightCount, without);
    }

    /**
     * Run {@link Article14Audit} over the period's events and return the bound-verified oversight
     * count (the {@code Article14Mapping.events_per_subsection} value for the {@code 14.4(a)}
     * subsection — which is exactly the per-event bound tally). The audit's binding rule is the
     * same one the bundled WASM verifier runs ; using its tally guarantees the dashboard metric and
     * the prospect's verifier agree.
     *
     * <p>Defense-in-depth : on missing envelope log → 0 rather than throwing, matching the rest of
     * {@code DashboardMetricsService}'s soft-fail discipline.
     */
    private long computeBoundOversightCount(long fromHlc, long toHlc) {
        try (EnvelopeLogReader reader = new EnvelopeLogReader(Path.of(props.getDataPath()))) {
            List<CarveEvent> period = new ArrayList<>();
            for (Iterator<CarveEvent> it = reader.iterator(); it.hasNext(); ) {
                CarveEvent ev = it.next();
                if (ev.hlc() < fromHlc || ev.hlc() > toHlc) continue;
                period.add(ev);
            }
            Article14Audit.Verdict v = Article14Audit.audit(period.iterator());
            FrameworkMapping.Article14Mapping mapping = v.mapping();
            for (int i = 0; i < mapping.getSubsectionsCoveredCount(); i++) {
                if ("oversight-bound".equals(mapping.getSubsectionsCovered(i))) {
                    return mapping.getEventsPerSubsection(i);
                }
            }
            return 0L;
        } catch (IOException ignored) {
            return 0L;
        }
    }

    public DashboardRiskIndicatorsDto getRiskIndicators(long fromHlc, long toHlc) {
        DashboardSnapshot snap = getOrComputeSnapshot(fromHlc, toHlc, BUCKET_DAY);
        List<DashboardRiskIndicatorsDto.RiskIndicator> indicators = new ArrayList<>();
        for (OperationalSummary.RiskIndicator ri :
                snap.rich.operationalSummary().getRiskIndicatorsList()) {
            List<String> hashes =
                    ri.getSampleEventHashesList().stream()
                            .map(b -> HEX.formatHex(b.toByteArray()))
                            .toList();
            indicators.add(
                    new DashboardRiskIndicatorsDto.RiskIndicator(
                            ri.getIndicatorType(), ri.getCount(), hashes));
        }
        return new DashboardRiskIndicatorsDto(fromHlc, toHlc, indicators);
    }

    /**
     * Recent activity is cheap (last N envelope-log entries) so it doesn't share the snapshot cache
     * — every request walks the chain to capture writes that landed since the last call.
     *
     * <p>Uses an {@link java.util.ArrayDeque} sliding window so dropping the oldest entry is O(1)
     * per event ({@code ArrayList.remove(0)} would push a 1M-event walk into O(N²) territory).
     */
    public DashboardRecentActivityDto getRecentActivity(int limit) {
        int cap = Math.max(1, Math.min(limit, 100));
        java.util.ArrayDeque<DashboardRecentActivityDto.RecentEvent> rolling =
                new java.util.ArrayDeque<>(cap + 1);
        try (EnvelopeLogReader reader = new EnvelopeLogReader(Path.of(props.getDataPath()))) {
            long seq = -1L;
            for (Iterator<CarveEvent> it = reader.iterator(); it.hasNext(); ) {
                CarveEvent ev = it.next();
                seq++;
                if (rolling.size() == cap) rolling.removeFirst();
                String resolved = EventQueryService.resolveEventType(ev);
                rolling.addLast(
                        new DashboardRecentActivityDto.RecentEvent(
                                HEX.formatHex(ev.hash().toByteArray()),
                                seq,
                                ev.hlc(),
                                resolved == null ? "" : resolved));
            }
        } catch (IOException io) {
            if (io.getMessage() == null || !io.getMessage().contains("no envelope log")) {
                throw new RuntimeException(io);
            }
        }
        List<DashboardRecentActivityDto.RecentEvent> out = new ArrayList<>(rolling);
        // Most-recent first.
        out.sort(Comparator.comparingLong(DashboardRecentActivityDto.RecentEvent::hlc).reversed());
        return new DashboardRecentActivityDto(out);
    }

    public DashboardCryptoStateDto getCryptoState() {
        DashboardCryptoStateDto.ChainHead head = null;
        DashboardCryptoStateDto.LatestAnchor latest = null;
        DashboardCryptoStateDto.IntegritySummary integritySummary = null;
        try {
            var status = chainStatus.status();
            // currentSeq is (count-1) per ChainStatusService.status() ; the dashboard surfaces
            // a 1-based event count so the "X events" badge matches the user's mental model.
            long count = status.currentSeq() < 0 ? 0L : status.currentSeq() + 1L;
            head =
                    new DashboardCryptoStateDto.ChainHead(
                            count, status.lastEventHlc(), status.currentHead());
        } catch (IOException ignored) {
            // empty chain — head stays null, UI shows empty state
        }
        try {
            var l = anchorQuery.latest();
            latest =
                    new DashboardCryptoStateDto.LatestAnchor(
                            l.anchorTimeHlc(), l.btcBlockHeight(), l.tsaProvider(), l.ageSeconds());
        } catch (Exception ignored) {
            // no anchors yet — latest stays null
        }
        var ir = integrity.last();
        if (ir != null && ir.status() != null && !"PENDING".equals(ir.status())) {
            long checkedAt = ir.lastCheckedAt() == null ? 0L : ir.lastCheckedAt().toEpochMilli();
            integritySummary =
                    new DashboardCryptoStateDto.IntegritySummary(
                            ir.status(), ir.eventsChecked(), checkedAt);
        }
        return new DashboardCryptoStateDto(head, latest, integritySummary);
    }

    // ------------------------------------------------------------------
    // Snapshot cache
    // ------------------------------------------------------------------

    record CacheKey(long fromHlc, long toHlc, String bucket) {}

    /** Bundle of one chain walk's outputs — fed by {@link #computeSnapshot}. */
    record DashboardSnapshot(
            RichReportComputer.RichLayer rich,
            /**
             * Ordered by bucket start ascending. Value : map of eventType (hex schema hash) →
             * count.
             */
            TreeMap<Long, Map<String, Long>> timeBuckets) {}

    private record CachedSnapshot(DashboardSnapshot snapshot, long computedAtMillis) {
        boolean isFresh() {
            return System.currentTimeMillis() - computedAtMillis < CACHE_TTL_MILLIS;
        }
    }

    DashboardSnapshot getOrComputeSnapshot(long fromHlc, long toHlc, String bucket) {
        CacheKey key = new CacheKey(fromHlc, toHlc, bucket);
        CachedSnapshot existing = cache.get(key);
        if (existing != null && existing.isFresh()) return existing.snapshot;
        // Dedupe concurrent computes — only one walk per key at a time. ConcurrentHashMap.compute
        // holds the per-bin lock for the entire compute, so a 100k-event walk can stall callers ;
        // acceptable for v0.4 (operator-grade traffic). Background warmer with non-blocking fast-
        // path is tracked as a follow-up TD.
        return cache.compute(
                        key,
                        (k, v) -> {
                            if (v != null && v.isFresh()) return v;
                            long start = System.currentTimeMillis();
                            DashboardSnapshot fresh = computeSnapshot(k);
                            long elapsed = System.currentTimeMillis() - start;
                            if (elapsed > COLD_LOAD_WARNING_MILLIS) {
                                LOG.warn(
                                        "dashboard cold-load {} ms for key {} — exceeds {} ms"
                                                + " threshold ; consider disk-backed incremental"
                                                + " index (TD)",
                                        elapsed,
                                        k,
                                        COLD_LOAD_WARNING_MILLIS);
                            } else {
                                LOG.debug(
                                        "dashboard snapshot computed in {} ms for key {}",
                                        elapsed,
                                        k);
                            }
                            return new CachedSnapshot(fresh, System.currentTimeMillis());
                        })
                .snapshot;
    }

    private DashboardSnapshot computeSnapshot(CacheKey key) {
        long bucketMillis = BUCKET_HOUR.equals(key.bucket) ? 3_600_000L : 86_400_000L; // hour | day
        List<TsaAnchor> anchors;
        try {
            anchors = TsaAnchorFileReader.readAll(Path.of(props.getDataPath()).resolve("anchors"));
        } catch (IOException io) {
            anchors = List.of();
        }
        // Canonical AI Act framing — single source of truth shared with HTTP audit, CLI
        // coverage-report, and bundle export. See EventClassification.aiActStandard().
        RichReportComputer.EventClassification classification =
                RichReportComputer.EventClassification.aiActStandard();

        try (EnvelopeLogReader reader = new EnvelopeLogReader(Path.of(props.getDataPath()))) {
            BucketingChainEventCursor cursor =
                    new BucketingChainEventCursor(reader, key.fromHlc, key.toHlc, bucketMillis);
            RichReportComputer.RichLayer rich =
                    RichReportComputer.compute(
                            cursor,
                            PayloadDecoderService.withDefaults(),
                            IdentityPseudonymizer.INSTANCE,
                            PrivacyMode.INTERNAL,
                            new MostRecentSampling(DASHBOARD_SAMPLE_SIZE),
                            classification,
                            anchors,
                            "configured",
                            false);
            return new DashboardSnapshot(rich, cursor.buckets());
        } catch (IOException io) {
            if (io.getMessage() != null && io.getMessage().contains("no envelope log")) {
                // Empty chain — return a fully-zeroed snapshot rather than failing the request.
                return new DashboardSnapshot(emptyRichLayer(anchors), new TreeMap<>());
            }
            throw new RuntimeException(io);
        }
    }

    private static RichReportComputer.RichLayer emptyRichLayer(List<TsaAnchor> anchors) {
        return new RichReportComputer.RichLayer(
                OperationalSummary.getDefaultInstance(),
                RepresentativeSample.newBuilder().setSampleSize(0).build(),
                com.carvetrace.protocol.report.proto.TsaCoverage.newBuilder()
                        .setAnchorCount(anchors.size())
                        .setCoverageFraction(1.0)
                        .setCadence("configured")
                        .build(),
                "internal");
    }

    private static String normalizeBucket(String b) {
        if (b == null) return BUCKET_DAY;
        String s = b.trim().toLowerCase();
        return BUCKET_HOUR.equals(s) ? BUCKET_HOUR : BUCKET_DAY;
    }

    // ------------------------------------------------------------------
    // Side-effecting adapter — accumulates time-bucket counts while
    // RichReportComputer consumes the cursor. Single chain walk → both
    // outputs.
    // ------------------------------------------------------------------

    private static final class BucketingChainEventCursor implements ChainEventCursor {
        private final EnvelopeLogReader reader;
        private final long fromHlc;
        private final long toHlc;
        private final long bucketMillis;
        private final TreeMap<Long, Map<String, Long>> buckets = new TreeMap<>();

        BucketingChainEventCursor(
                EnvelopeLogReader reader, long fromHlc, long toHlc, long bucketMillis) {
            this.reader = reader;
            this.fromHlc = fromHlc;
            this.toHlc = toHlc;
            this.bucketMillis = bucketMillis;
        }

        TreeMap<Long, Map<String, Long>> buckets() {
            return buckets;
        }

        @Override
        public Iterator<IndexedEvent> iterator() {
            Iterator<CarveEvent> base = reader.iterator();
            return new Iterator<IndexedEvent>() {
                long chainSeq = -1L;
                IndexedEvent nextOne = advance();

                private IndexedEvent advance() {
                    while (base.hasNext()) {
                        CarveEvent ev = base.next();
                        chainSeq++;
                        if (ev.hlc() < fromHlc || ev.hlc() > toHlc) continue;
                        long bucketStart = ev.hlc() - (ev.hlc() % bucketMillis);
                        // Same classifier-unification as getTypeDistribution : the per-bucket
                        // legend in the TimeSeriesChart must speak the canonical label space
                        // (ai.inference, ai.oversight, …), not raw schema_hash hex.
                        String typeLabel = EventQueryService.resolveEventType(ev);
                        if (typeLabel == null || typeLabel.isEmpty()) {
                            typeLabel =
                                    ev.schemaHash() == null || ev.schemaHash().length == 0
                                            ? ""
                                            : HEX.formatHex(ev.schemaHash());
                        }
                        buckets.computeIfAbsent(bucketStart, k -> new LinkedHashMap<>())
                                .merge(typeLabel, 1L, Long::sum);
                        return new IndexedEvent(ev, chainSeq);
                    }
                    return null;
                }

                @Override
                public boolean hasNext() {
                    return nextOne != null;
                }

                @Override
                public IndexedEvent next() {
                    if (nextOne == null) throw new NoSuchElementException();
                    IndexedEvent out = nextOne;
                    nextOne = advance();
                    return out;
                }
            };
        }
    }
}
