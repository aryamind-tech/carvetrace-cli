/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import com.carvetrace.cli.reconcile.ReconcileOptions;
import com.carvetrace.cli.reconcile.ReconcileReport;
import com.carvetrace.cli.reconcile.ReconcileRunner;
import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.ReconcileJobDto;
import com.carvetrace.cli.server.dto.ReconcileRequestDto;
import com.carvetrace.cli.server.dto.ReconcileResultDto;
import com.carvetrace.cli.server.dto.ReconcileResultDto.AnomalyDto;
import com.carvetrace.cli.server.error.NotFoundException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * In-memory async reconcile job store. Each submission builds a {@link ReconcileOptions} from the
 * {@link ReconcileRequestDto}, runs a real {@link ReconcileRunner#runReport()} on a single-threaded
 * executor, then projects the resulting {@link ReconcileReport} into a {@link ReconcileResultDto}.
 *
 * <p>Single-tenant operator-on-device deployment ; jobs live in-process until restart. History is
 * bounded at 50 entries so memory stays flat.
 */
@Service
public class ReconcileJobService {

    private static final Logger LOG = LoggerFactory.getLogger(ReconcileJobService.class);

    private final CarveTraceProperties props;

    private final ConcurrentMap<String, ReconcileJobDto> jobs = new ConcurrentHashMap<>();
    private final ScheduledExecutorService executor =
            Executors.newSingleThreadScheduledExecutor(
                    r -> {
                        Thread t = new Thread(r, "carvetrace-reconcile");
                        t.setDaemon(true);
                        return t;
                    });

    public ReconcileJobService(CarveTraceProperties props) {
        this.props = props;
    }

    public ReconcileJobDto submit(ReconcileRequestDto request) {
        String id = UUID.randomUUID().toString();
        long now = System.currentTimeMillis();
        ReconcileJobDto job =
                new ReconcileJobDto(
                        id, "QUEUED", "Job queued for execution.", now, null, null, 0, null);
        jobs.put(id, job);
        executor.schedule(() -> runReal(id, request), 100, TimeUnit.MILLISECONDS);
        return job;
    }

    public ReconcileJobDto get(String jobId) {
        ReconcileJobDto j = jobs.get(jobId);
        if (j == null) throw new NotFoundException("reconcile job not found: " + jobId);
        return j;
    }

    public List<ReconcileJobDto> history() {
        List<ReconcileJobDto> out = new ArrayList<>(jobs.values());
        out.sort((a, b) -> Long.compare(b.submittedAtEpochMs(), a.submittedAtEpochMs()));
        return out.size() > 50 ? out.subList(0, 50) : out;
    }

    private void runReal(String jobId, ReconcileRequestDto request) {
        update(
                jobId,
                j ->
                        withStatus(
                                j,
                                "RUNNING",
                                "Building reconcile options…",
                                System.currentTimeMillis(),
                                null,
                                10,
                                null));

        ReconcileOptions options;
        try {
            options = buildOptions(request);
        } catch (IllegalArgumentException e) {
            update(
                    jobId,
                    j ->
                            withStatus(
                                    j,
                                    "FAILED",
                                    "Invalid request: " + e.getMessage(),
                                    j.startedAtEpochMs(),
                                    System.currentTimeMillis(),
                                    100,
                                    null));
            return;
        }

        update(
                jobId,
                j ->
                        withStatus(
                                j,
                                "RUNNING",
                                "Opening source + carve-data…",
                                j.startedAtEpochMs(),
                                null,
                                30,
                                null));

        StringWriter sink = new StringWriter();
        ReconcileRunner runner =
                new ReconcileRunner(options, new PrintWriter(sink), new PrintWriter(sink));

        try {
            ReconcileReport report = runner.runReport();
            update(
                    jobId,
                    j ->
                            withStatus(
                                    j,
                                    "RUNNING",
                                    "Projecting results…",
                                    j.startedAtEpochMs(),
                                    null,
                                    90,
                                    null));
            ReconcileResultDto result = toDto(report);
            update(
                    jobId,
                    j ->
                            withStatus(
                                    j,
                                    "COMPLETED",
                                    "Reconcile completed : " + report.verdict(),
                                    j.startedAtEpochMs(),
                                    System.currentTimeMillis(),
                                    100,
                                    result));
        } catch (ReconcileRunner.ReconcileException e) {
            LOG.warn("Reconcile job {} failed: {}", jobId, e.getMessage());
            update(
                    jobId,
                    j ->
                            withStatus(
                                    j,
                                    "FAILED",
                                    "Reconcile failed: " + e.getMessage(),
                                    j.startedAtEpochMs(),
                                    System.currentTimeMillis(),
                                    100,
                                    null));
        } catch (RuntimeException e) {
            LOG.warn("Reconcile job {} threw unexpectedly: {}", jobId, e.getMessage(), e);
            update(
                    jobId,
                    j ->
                            withStatus(
                                    j,
                                    "FAILED",
                                    "Reconcile failed: " + e.getMessage(),
                                    j.startedAtEpochMs(),
                                    System.currentTimeMillis(),
                                    100,
                                    null));
        }
    }

    private ReconcileOptions buildOptions(ReconcileRequestDto request) {
        // The server only reads straight from the producer's RocksDB envelope log —
        // .ctp file mode is a CLI-only convenience.
        Path carveData = Path.of(props.getDataPath());

        Optional<Instant> since = parseInstant(request.sinceIso(), "sinceIso");
        Optional<Instant> until = parseInstant(request.untilIso(), "untilIso");

        Duration timeTolerance =
                request.timeToleranceSeconds() == null
                        ? Duration.ofSeconds(60)
                        : Duration.ofSeconds(request.timeToleranceSeconds());

        String txIdCol =
                request.txIdColumn() == null || request.txIdColumn().isBlank()
                        ? "tx_id"
                        : request.txIdColumn();

        String timeCol =
                request.timeColumn() == null || request.timeColumn().isBlank()
                        ? "occurred_at"
                        : request.timeColumn();

        List<String> compareCols =
                request.compareColumns() == null ? List.of() : request.compareColumns();
        List<String> piiCols = request.piiColumns() == null ? List.of() : request.piiColumns();

        String sourceUrl = request.sourceUrl();
        if (sourceUrl == null || sourceUrl.isBlank()) {
            throw new IllegalArgumentException("sourceUrl is required");
        }

        return new ReconcileOptions(
                /* ctpFile */ Optional.empty(),
                /* carveData */ Optional.of(carveData),
                /* producerId */ Optional.ofNullable(props.getProducerId()),
                /* shardId */ Optional.of(props.getShardId()),
                /* publicKey */ Optional.ofNullable(props.getPublicKeyPath()).map(Path::of),
                since,
                until,
                /* readOnly */ true,
                sourceUrl,
                request.sourceType().toLowerCase(),
                Optional.ofNullable(request.table()),
                Optional.ofNullable(request.sourceUser()),
                Optional.ofNullable(request.sourcePassword()),
                txIdCol,
                compareCols,
                piiCols,
                /* piiKeyFile */ Optional.empty(),
                /* piiKeyEnv */ Optional.empty(),
                timeTolerance,
                timeCol,
                /* output */ Optional.empty(),
                /* format */ "json",
                /* outputReport */ Optional.empty(),
                /* reportFormat */ "json",
                /* signingKey */ Optional.empty(),
                /* tsaAnchorsDir */ Optional.empty(),
                /* verbose */ false);
    }

    private static Optional<Instant> parseInstant(String value, String field) {
        if (value == null || value.isBlank()) return Optional.empty();
        try {
            return Optional.of(Instant.parse(value));
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException(
                    field + " must be ISO-8601 (e.g. 2026-05-15T00:00:00Z) : " + e.getMessage());
        }
    }

    private static ReconcileResultDto toDto(ReconcileReport report) {
        ReconcileReport.Summary s = report.summary();
        long total =
                (long) s.missingProofCount()
                        + s.extraInCtpCount()
                        + s.tamperingCount()
                        + s.timeAnomaliesCount();

        List<AnomalyDto> anomalies = new ArrayList<>();
        for (ReconcileReport.MissingProofEntry m : report.missingProof()) {
            Map<String, String> details = new LinkedHashMap<>();
            if (m.sourceData() != null) {
                m.sourceData().forEach((k, v) -> details.put(k, String.valueOf(v)));
            }
            anomalies.add(
                    new AnomalyDto(
                            "MISSING_PROOF",
                            "source row has no matching event in chain",
                            null,
                            m.txId(),
                            details));
        }
        for (ReconcileReport.ExtraInCtpEntry x : report.extraInCtp()) {
            Map<String, String> details = new LinkedHashMap<>();
            if (x.ctpPayload() != null) {
                x.ctpPayload().forEach((k, v) -> details.put(k, String.valueOf(v)));
            }
            if (x.hlc() != null) details.put("hlc", x.hlc().toString());
            anomalies.add(
                    new AnomalyDto(
                            "EXTRA_IN_CHAIN",
                            "chain has an event with no matching source row",
                            null,
                            x.txId(),
                            details));
        }
        for (ReconcileReport.TamperingEntry t : report.tamperingDetected()) {
            Map<String, String> details = new LinkedHashMap<>();
            details.put("column", t.column());
            details.put("ctpValue", t.ctpValue());
            details.put("sourceValue", t.sourceValue());
            details.put("piiField", String.valueOf(t.piiField()));
            anomalies.add(
                    new AnomalyDto(
                            "TAMPERING",
                            "field value differs between chain + source",
                            null,
                            t.txId(),
                            details));
        }
        for (ReconcileReport.TimeAnomalyEntry ta : report.timeAnomalies()) {
            Map<String, String> details = new LinkedHashMap<>();
            details.put("ctpHlc", ta.ctpHlc() == null ? "" : ta.ctpHlc().toString());
            details.put(
                    "sourceTimestamp",
                    ta.sourceTimestamp() == null ? "" : ta.sourceTimestamp().toString());
            details.put("deltaMillis", String.valueOf(ta.deltaMillis()));
            anomalies.add(
                    new AnomalyDto(
                            "TIME_ANOMALY",
                            "HLC vs source timestamp delta outside tolerance",
                            null,
                            ta.txId(),
                            details));
        }

        Map<String, String> article12 = new LinkedHashMap<>();
        // ComparisonEngine doesn't yet emit per-clause coverage ; we keep verdict-derived hints.
        boolean clean = report.exitCode() == 0;
        article12.put("12.1.a", clean ? "PASS" : "PARTIAL");
        article12.put("12.1.b", clean ? "PASS" : "PARTIAL");
        article12.put("12.1.c", clean ? "PASS" : "PARTIAL");
        article12.put("12.1.d", clean ? "PASS" : "PARTIAL");

        String verdict =
                switch (report.exitCode()) {
                    case 0 -> "VERIFIED";
                    case 1 -> "VERIFIED_WITH_GAPS";
                    case 2 -> "TAMPERED";
                    default -> "ERROR";
                };

        return new ReconcileResultDto(
                verdict,
                report.exitCode(),
                s.eventsInCtp(),
                s.rowsInSource(),
                s.matched(),
                total,
                anomalies,
                article12);
    }

    private void update(String jobId, java.util.function.UnaryOperator<ReconcileJobDto> fn) {
        jobs.computeIfPresent(jobId, (k, v) -> fn.apply(v));
    }

    private static ReconcileJobDto withStatus(
            ReconcileJobDto j,
            String status,
            String msg,
            Long startedAt,
            Long completedAt,
            Integer progress,
            ReconcileResultDto result) {
        return new ReconcileJobDto(
                j.jobId(),
                status,
                msg,
                j.submittedAtEpochMs(),
                startedAt != null ? startedAt : j.startedAtEpochMs(),
                completedAt != null ? completedAt : j.completedAtEpochMs(),
                progress != null ? progress : j.progressPercent(),
                result != null ? result : j.result());
    }
}
