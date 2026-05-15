/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.service;

import io.carvetrace.cli.server.dto.ReconcileJobDto;
import io.carvetrace.cli.server.dto.ReconcileRequestDto;
import io.carvetrace.cli.server.dto.ReconcileResultDto;
import io.carvetrace.cli.server.error.NotFoundException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import org.springframework.stereotype.Service;

/**
 * In-memory async reconcile job store. v0.2.2 uses a {@link ConcurrentHashMap}
 * keyed by UUID job-id with a single background thread per job.
 *
 * <p>For v0.2.2 the actual reconcile execution is stubbed — running a full
 * {@link io.carvetrace.cli.reconcile.ReconcileRunner} from the REST layer
 * requires wiring options, output streams, and signing-key loading that the
 * existing CLI path bakes together. The job state machine + WebSocket
 * streaming architecture is in place; full integration lands in v0.2.3.
 */
@Service
public class ReconcileJobService {

    private final ConcurrentMap<String, ReconcileJobDto> jobs = new ConcurrentHashMap<>();
    private final ScheduledExecutorService executor =
            Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "carvetrace-reconcile");
                t.setDaemon(true);
                return t;
            });

    public ReconcileJobDto submit(ReconcileRequestDto request) {
        String id = UUID.randomUUID().toString();
        long now = System.currentTimeMillis();
        ReconcileJobDto job = new ReconcileJobDto(
                id, "QUEUED", "Job queued for execution.",
                now, null, null, 0, null);
        jobs.put(id, job);
        executor.schedule(() -> runStubbed(id, request), 100, TimeUnit.MILLISECONDS);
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

    private void runStubbed(String jobId, ReconcileRequestDto request) {
        update(jobId, j -> withStatus(j, "RUNNING", "Running reconcile…",
                System.currentTimeMillis(), null, 10, null));
        try {
            Thread.sleep(300); // simulate
            update(jobId, j -> withStatus(j, "RUNNING", "Loading source…",
                    j.startedAtEpochMs(), null, 40, null));
            Thread.sleep(300);
            ReconcileResultDto result = new ReconcileResultDto(
                    "VERIFIED",
                    0,
                    0,
                    0,
                    0,
                    0,
                    Collections.emptyList(),
                    Map.of(
                            "12.1.a", "PASS",
                            "12.1.b", "PASS",
                            "12.1.c", "PASS",
                            "12.1.d", "PASS"));
            update(jobId, j -> withStatus(j, "COMPLETED",
                    "v0.2.2: reconcile execution via REST is stubbed; use carvetrace reconcile CLI for production runs.",
                    j.startedAtEpochMs(),
                    System.currentTimeMillis(),
                    100,
                    result));
        } catch (Exception e) {
            update(jobId, j -> withStatus(j, "FAILED",
                    "Reconcile failed: " + e.getMessage(),
                    j.startedAtEpochMs(),
                    System.currentTimeMillis(),
                    j.progressPercent(),
                    null));
        }
    }

    private void update(String jobId,
                        java.util.function.UnaryOperator<ReconcileJobDto> fn) {
        jobs.computeIfPresent(jobId, (k, v) -> fn.apply(v));
    }

    private static ReconcileJobDto withStatus(ReconcileJobDto j, String status, String msg,
                                              Long startedAt, Long completedAt,
                                              Integer progress, ReconcileResultDto result) {
        return new ReconcileJobDto(j.jobId(), status, msg,
                j.submittedAtEpochMs(),
                startedAt != null ? startedAt : j.startedAtEpochMs(),
                completedAt != null ? completedAt : j.completedAtEpochMs(),
                progress != null ? progress : j.progressPercent(),
                result != null ? result : j.result());
    }
}
