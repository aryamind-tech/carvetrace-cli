/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.service;

import io.carvetrace.cli.server.dto.ReportJobDto;
import io.carvetrace.cli.server.dto.ReportRequestDto;
import io.carvetrace.cli.server.error.NotFoundException;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import org.springframework.stereotype.Service;

/**
 * In-memory async report job store + tiny per-job byte buffer (keyed by jobId).
 * v0.2.2 produces minimal sample reports; full {@link io.carvetrace.verify.report.CanonicalReportBuilder}
 * wiring lands in v0.2.3.
 */
@Service
public class ReportJobService {

    private final ConcurrentMap<String, ReportJobDto> jobs = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, byte[]> downloads = new ConcurrentHashMap<>();
    private final ScheduledExecutorService executor =
            Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "carvetrace-report");
                t.setDaemon(true);
                return t;
            });

    public ReportJobDto submit(ReportRequestDto req) {
        String id = UUID.randomUUID().toString();
        long now = System.currentTimeMillis();
        ReportJobDto job = new ReportJobDto(id, "QUEUED", req.format(), null,
                null, now, null, "Queued.");
        jobs.put(id, job);
        executor.schedule(() -> runStub(id, req), 100, TimeUnit.MILLISECONDS);
        return job;
    }

    public ReportJobDto get(String jobId) {
        ReportJobDto j = jobs.get(jobId);
        if (j == null) throw new NotFoundException("report job not found: " + jobId);
        return j;
    }

    public byte[] download(String jobId) {
        byte[] body = downloads.get(jobId);
        if (body == null) throw new NotFoundException("report not found or not ready: " + jobId);
        return body;
    }

    public List<ReportJobDto> history() {
        List<ReportJobDto> out = new ArrayList<>(jobs.values());
        out.sort((a, b) -> Long.compare(b.submittedAtEpochMs(), a.submittedAtEpochMs()));
        return out.size() > 50 ? out.subList(0, 50) : out;
    }

    private void runStub(String jobId, ReportRequestDto req) {
        try {
            Thread.sleep(200);
            byte[] body = sampleReport(req.format()).getBytes();
            downloads.put(jobId, body);
            jobs.computeIfPresent(jobId, (k, v) -> new ReportJobDto(
                    v.jobId(), "COMPLETED", req.format(), (long) body.length,
                    "/api/v1/reports/" + jobId + "/download",
                    v.submittedAtEpochMs(), System.currentTimeMillis(),
                    "v0.2.2: stubbed report content. Full CanonicalReportBuilder integration in v0.2.3."));
        } catch (Exception e) {
            jobs.computeIfPresent(jobId, (k, v) -> new ReportJobDto(
                    v.jobId(), "FAILED", req.format(), null, null,
                    v.submittedAtEpochMs(), System.currentTimeMillis(),
                    "Report generation failed: " + e.getMessage()));
        }
    }

    private static String sampleReport(String format) {
        return switch (format == null ? "md" : format.toLowerCase()) {
            case "json" -> "{\"placeholder\": \"v0.2.2 stub report\"}";
            case "html" -> "<!doctype html><meta charset=utf-8><title>CarveTrace report</title>"
                    + "<p>v0.2.2 stub report.</p>";
            case "pdf" -> "%PDF-1.4\n% v0.2.2 stub. Not a real PDF.\n";
            default -> "# CarveTrace report\n\nv0.2.2 stub report.\n";
        };
    }
}
