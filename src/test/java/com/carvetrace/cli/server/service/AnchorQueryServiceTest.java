/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.AnchorDto;
import com.carvetrace.cli.server.error.NotFoundException;
import com.carvetrace.cli.server.testfixture.ServerTestFixture;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.google.protobuf.ByteString;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AnchorQueryServiceTest {

    @Test
    void list_returns_empty_when_anchors_dir_missing(@TempDir Path tmp) throws Exception {
        CarveTraceProperties props = ServerTestFixture.props(tmp, null, null);
        AnchorQueryService svc = new AnchorQueryService(props);
        assertThat(svc.list()).isEmpty();
    }

    @Test
    void list_reads_persisted_anchors_sorted_newest_first(@TempDir Path tmp) throws Exception {
        CarveTraceProperties props = ServerTestFixture.props(tmp, null, null);
        Path anchorsDir = tmp.resolve("anchors");
        Files.createDirectories(anchorsDir);

        TsaAnchor older =
                TsaAnchor.newBuilder()
                        .setAnchorTimeHlc(1_000L)
                        .setChainHeadAtAnchor(ByteString.copyFrom(new byte[32]))
                        .setTsaProvider("foo-tsa")
                        .build();
        TsaAnchor newer =
                TsaAnchor.newBuilder()
                        .setAnchorTimeHlc(2_000L)
                        .setChainHeadAtAnchor(ByteString.copyFrom(new byte[32]))
                        .setTsaProvider("bar-tsa")
                        .build();
        Files.write(anchorsDir.resolve("anchor-1000.tsaa"), older.toByteArray());
        Files.write(anchorsDir.resolve("anchor-2000.tsaa"), newer.toByteArray());

        AnchorQueryService svc = new AnchorQueryService(props);
        assertThat(svc.list())
                .extracting(AnchorDto::tsaProvider)
                .containsExactly("bar-tsa", "foo-tsa");

        assertThat(svc.latest().tsaProvider()).isEqualTo("bar-tsa");
    }

    @Test
    void latest_throws_NotFound_when_anchors_dir_empty(@TempDir Path tmp) {
        CarveTraceProperties props = ServerTestFixture.props(tmp, null, null);
        AnchorQueryService svc = new AnchorQueryService(props);
        assertThatThrownBy(svc::latest).isInstanceOf(NotFoundException.class);
    }
}
