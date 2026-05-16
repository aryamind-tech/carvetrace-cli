/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.ReconcileJobDto;
import com.carvetrace.cli.server.dto.ReconcileRequestDto;
import com.carvetrace.cli.server.testfixture.ServerTestFixture;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ReconcileJobServiceTest {

    @Test
    void submit_with_missing_source_url_marks_job_FAILED(@TempDir Path tmp) throws Exception {
        CarveTraceProperties props = ServerTestFixture.props(tmp, null, null);
        ReconcileJobService svc = new ReconcileJobService(props);
        ReconcileJobDto submitted =
                svc.submit(
                        new ReconcileRequestDto(
                                "csv",
                                null,
                                null,
                                null,
                                null,
                                "tx_id",
                                java.util.List.of(),
                                java.util.List.of(),
                                null,
                                null,
                                null,
                                null));

        ReconcileJobDto done = awaitTerminal(svc, submitted.jobId(), 5_000);
        assertThat(done.status()).isEqualTo("FAILED");
        assertThat(done.message()).contains("sourceUrl");
    }

    @Test
    void submit_with_bad_iso_marks_job_FAILED(@TempDir Path tmp) throws Exception {
        CarveTraceProperties props = ServerTestFixture.props(tmp, null, null);
        ReconcileJobService svc = new ReconcileJobService(props);
        ReconcileJobDto submitted =
                svc.submit(
                        new ReconcileRequestDto(
                                "csv",
                                "/tmp/source.csv",
                                null,
                                null,
                                null,
                                "tx_id",
                                java.util.List.of(),
                                java.util.List.of(),
                                "not-an-iso-instant",
                                null,
                                null,
                                null));

        ReconcileJobDto done = awaitTerminal(svc, submitted.jobId(), 5_000);
        assertThat(done.status()).isEqualTo("FAILED");
        assertThat(done.message()).containsIgnoringCase("ISO-8601");
    }

    private static ReconcileJobDto awaitTerminal(
            ReconcileJobService svc, String jobId, long timeoutMs) throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            ReconcileJobDto j = svc.get(jobId);
            if ("COMPLETED".equals(j.status()) || "FAILED".equals(j.status())) return j;
            Thread.sleep(100);
        }
        throw new AssertionError(
                "reconcile job did not reach a terminal state within " + timeoutMs + "ms");
    }
}
