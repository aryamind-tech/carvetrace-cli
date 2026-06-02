/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.AiEvidenceAuditRequestDto;
import com.carvetrace.cli.server.dto.AiEvidenceAuditResultDto;
import com.carvetrace.cli.server.testfixture.ServerTestFixture;
import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * CARVETRACE.V04.BUSINESS_DASHBOARD Phase 3a — verifies that {@link AiEvidenceAuditService} now
 * attaches the {@link com.carvetrace.sdk.report.rich.RichReportComputer} layers (operational
 * summary, representative sample, privacy mode) onto the produced report (TD-010 closure).
 *
 * <p>Pre-TD-010 closure : the HTTP service emitted verdict-only proto-bytes. Downstream renderers
 * parsing the downloaded {@code .pb} saw empty rich sections. These tests guard the closure : the
 * proto-binary downloadable via the HTTP path now contains a populated {@code operational_summary}
 * and {@code representative_sample}.
 */
class AiEvidenceAuditServiceTest {

    @Test
    void run_attaches_operational_summary_and_representative_sample(@TempDir Path tmp)
            throws Exception {
        KeyPair kp = ServerTestFixture.newKeyPair();
        Path signingKey = ServerTestFixture.writePrivateKeyPem(tmp, kp);
        ServerTestFixture.seedEvents(
                tmp, kp, "{\"tx_id\":\"t-1\"}", "{\"tx_id\":\"t-2\"}", "{\"tx_id\":\"t-3\"}");

        CarveTraceProperties props =
                ServerTestFixture.props(tmp, null, signingKey.toAbsolutePath().toString());
        ProducerSigningKeyService signing = new ProducerSigningKeyService(props);
        signing.load();
        AiEvidenceAuditService svc = new AiEvidenceAuditService(props, signing);

        AiEvidenceAuditResultDto result =
                svc.run(new AiEvidenceAuditRequestDto(0L, 0L, List.of("all"), "pdf", false));
        assertThat(result.canonicalHash()).hasSize(64);

        // The DTO surface is unchanged (verdicts only) — the rich layers ride inside the
        // proto-binary downloadable via service.download(canonicalHash, "proto").
        byte[] protoBytes = svc.download(result.canonicalHash(), "proto").body();
        AiEvidenceCoverageReport parsed = AiEvidenceCoverageReport.parseFrom(protoBytes);

        // TD-010 closure guard : operational summary populated.
        assertThat(parsed.hasOperationalSummary()).isTrue();
        assertThat(parsed.getOperationalSummary().getTotalEvents()).isEqualTo(3L);
        // Representative sample populated with sample_size > 0.
        assertThat(parsed.hasRepresentativeSample()).isTrue();
        assertThat(parsed.getRepresentativeSample().getSampleSize()).isGreaterThan(0);
        // Privacy mode declared (default = internal per the service).
        assertThat(parsed.getPrivacyMode()).isEqualTo("internal");
    }

    @Test
    void run_omits_tsa_coverage_when_no_anchors_present(@TempDir Path tmp) throws Exception {
        // Honest-skip behaviour : with no anchors/ dir, the produced report omits tsa_coverage
        // rather than emitting "0/0 anchors, 0% coverage" — same pattern as the CLI's
        // coverage-report command (RICH_REPORTS Phase 6.1).
        KeyPair kp = ServerTestFixture.newKeyPair();
        Path signingKey = ServerTestFixture.writePrivateKeyPem(tmp, kp);
        ServerTestFixture.seedEvents(tmp, kp, "{\"tx_id\":\"t-1\"}");

        CarveTraceProperties props =
                ServerTestFixture.props(tmp, null, signingKey.toAbsolutePath().toString());
        ProducerSigningKeyService signing = new ProducerSigningKeyService(props);
        signing.load();
        AiEvidenceAuditService svc = new AiEvidenceAuditService(props, signing);

        AiEvidenceAuditResultDto result =
                svc.run(new AiEvidenceAuditRequestDto(0L, 0L, List.of("all"), "pdf", false));
        AiEvidenceCoverageReport parsed =
                AiEvidenceCoverageReport.parseFrom(
                        svc.download(result.canonicalHash(), "proto").body());

        assertThat(parsed.hasTsaCoverage()).isFalse();
    }

    @Test
    void existing_verdict_dto_shape_preserved(@TempDir Path tmp) throws Exception {
        // Regression guard : adding the rich-layer attachment must NOT change the DTO contract
        // the UI's CoverageReport.test.tsx assertions depend on (article verdicts, canonical
        // hash, download URL, etc.).
        KeyPair kp = ServerTestFixture.newKeyPair();
        Path signingKey = ServerTestFixture.writePrivateKeyPem(tmp, kp);
        ServerTestFixture.seedEvents(tmp, kp, "{\"tx_id\":\"t-1\"}");

        CarveTraceProperties props =
                ServerTestFixture.props(tmp, null, signingKey.toAbsolutePath().toString());
        ProducerSigningKeyService signing = new ProducerSigningKeyService(props);
        signing.load();
        AiEvidenceAuditService svc = new AiEvidenceAuditService(props, signing);

        AiEvidenceAuditResultDto result =
                svc.run(new AiEvidenceAuditRequestDto(0L, 0L, List.of("all"), "pdf", false));
        assertThat(result.reportType()).isEqualTo("article-12-coverage");
        assertThat(result.articleVerdicts()).isNotEmpty();
        assertThat(result.downloadUrl()).startsWith("/api/v1/audits/article-12/");
        assertThat(result.articlesTotal()).isGreaterThan(0);
    }
}
