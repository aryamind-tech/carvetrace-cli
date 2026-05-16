/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.ReportJobDto;
import com.carvetrace.cli.server.dto.ReportRequestDto;
import com.carvetrace.cli.server.testfixture.ServerTestFixture;
import java.nio.file.Path;
import java.security.KeyPair;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ReportJobServiceTest {

    @Test
    void without_signing_key_fails_with_remediation_message(@TempDir Path tmp) throws Exception {
        KeyPair kp = ServerTestFixture.newKeyPair();
        ServerTestFixture.seedEvents(tmp, kp, "{\"tx_id\":\"t-1\"}");

        CarveTraceProperties props = ServerTestFixture.props(tmp, null, null);
        ProducerSigningKeyService sign = new ProducerSigningKeyService(props);
        sign.load();
        EventQueryService events = new EventQueryService(props);

        ReportJobService svc = new ReportJobService(events, sign, props);
        ReportJobDto submitted =
                svc.submit(new ReportRequestDto(null, null, "json", false, false, false));

        ReportJobDto done = awaitTerminal(svc, submitted.jobId(), 5_000);
        assertThat(done.status()).isEqualTo("FAILED");
        assertThat(done.message()).contains("--signing-key");
    }

    @Test
    void with_signing_key_produces_signed_report(@TempDir Path tmp) throws Exception {
        KeyPair kp = ServerTestFixture.newKeyPair();
        Path priv = ServerTestFixture.writePrivateKeyPem(tmp, kp);
        ServerTestFixture.seedEvents(
                tmp,
                kp,
                "{\"tx_id\":\"t-1\",\"event_type\":\"x\"}",
                "{\"tx_id\":\"t-2\",\"event_type\":\"x\"}");

        CarveTraceProperties props = ServerTestFixture.props(tmp, null, priv.toString());
        ProducerSigningKeyService sign = new ProducerSigningKeyService(props);
        sign.load();
        EventQueryService events = new EventQueryService(props);

        ReportJobService svc = new ReportJobService(events, sign, props);
        ReportJobDto submitted =
                svc.submit(new ReportRequestDto(null, null, "json", true, false, true));

        ReportJobDto done = awaitTerminal(svc, submitted.jobId(), 20_000);
        assertThat(done.status()).isEqualTo("COMPLETED");
        assertThat(done.sizeBytes()).isNotNull().isGreaterThan(0L);
        byte[] body = svc.download(submitted.jobId());
        assertThat(body).isNotEmpty();
    }

    private static ReportJobDto awaitTerminal(ReportJobService svc, String jobId, long timeoutMs)
            throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            ReportJobDto j = svc.get(jobId);
            if ("COMPLETED".equals(j.status()) || "FAILED".equals(j.status())) return j;
            Thread.sleep(100);
        }
        throw new AssertionError(
                "report job did not reach a terminal state within " + timeoutMs + "ms");
    }
}
