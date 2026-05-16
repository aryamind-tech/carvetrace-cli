/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.VerifyResultDto;
import com.carvetrace.cli.server.testfixture.ServerTestFixture;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class VerifyApiServiceTest {

    @Test
    void unknown_bytes_return_ERROR_verdict(@TempDir Path tmp) {
        CarveTraceProperties props = ServerTestFixture.props(tmp, null, null);
        ProducerKeyService key = new ProducerKeyService(props);
        key.load();

        VerifyApiService svc = new VerifyApiService(key);
        VerifyResultDto r = svc.verify("garbage.bin", "definitely not a report".getBytes());

        assertThat(r.result()).isEqualTo("ERROR");
        assertThat(r.checks()).containsEntry("file_format", "FAIL");
        assertThat(r.failure()).isNotNull();
        assertThat(r.failure().check()).isEqualTo("file_format");
    }

    @Test
    void filename_is_echoed_on_error(@TempDir Path tmp) {
        CarveTraceProperties props = ServerTestFixture.props(tmp, null, null);
        ProducerKeyService key = new ProducerKeyService(props);
        key.load();

        VerifyApiService svc = new VerifyApiService(key);
        VerifyResultDto r = svc.verify("my-evidence.pdf", "%PDF-1.4\nbroken".getBytes());

        assertThat(r.filename()).isEqualTo("my-evidence.pdf");
        assertThat(r.format()).isEqualTo("pdf");
        // PDF was sniffed by magic byte but doesn't parse as a rendered report or ctp.
        assertThat(r.result()).isEqualTo("ERROR");
    }

    @Test
    void empty_payload_returns_ERROR(@TempDir Path tmp) {
        CarveTraceProperties props = ServerTestFixture.props(tmp, null, null);
        ProducerKeyService key = new ProducerKeyService(props);
        key.load();

        VerifyApiService svc = new VerifyApiService(key);
        VerifyResultDto r = svc.verify(null, new byte[0]);

        assertThat(r.result()).isEqualTo("ERROR");
        assertThat(r.fileSha256()).hasSize(64);
    }

    @Test
    void filename_extension_drives_format_detection(@TempDir Path tmp) {
        CarveTraceProperties props = ServerTestFixture.props(tmp, null, null);
        ProducerKeyService key = new ProducerKeyService(props);
        key.load();

        VerifyApiService svc = new VerifyApiService(key);
        assertThat(svc.verify("evidence.html", "<html/>".getBytes()).format()).isEqualTo("html");
        assertThat(svc.verify("evidence.md", "# r".getBytes()).format()).isEqualTo("md");
        assertThat(svc.verify("evidence.json", "{}".getBytes()).format()).isEqualTo("json");
    }
}
