/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.service;

import io.carvetrace.cli.server.config.CarveTraceProperties;
import io.carvetrace.cli.server.dto.AnchorDto;
import io.carvetrace.cli.server.error.NotFoundException;
import io.carvetrace.protocol.report.proto.TsaAnchor;
import io.carvetrace.verify.tsa.TsaAnchorService;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import org.springframework.stereotype.Service;

/**
 * Reads anchor files via {@link TsaAnchorService#readAll()}. The actual
 * scheduler that produces new anchors lives in the Spring Boot starter
 * and runs in the producer JVM — the web UI exposes monitoring, not the
 * scheduler itself (yet).
 */
@Service
public class AnchorQueryService {

    private final CarveTraceProperties props;

    public AnchorQueryService(CarveTraceProperties props) {
        this.props = props;
    }

    public List<AnchorDto> list() throws IOException {
        Path anchorsDir = Path.of(props.getDataPath()).resolve("anchors");
        if (!anchorsDir.toFile().isDirectory()) return List.of();
        // Re-use TsaAnchorService.readAll which already handles malformed files gracefully.
        TsaAnchorService svc = new TsaAnchorService(
                io.carvetrace.verify.tsa.TsaClient.builder()
                        .addProvider("noop", "http://localhost:0")
                        .build(),
                () -> new byte[32],
                anchorsDir);
        List<TsaAnchor> raw = svc.readAll();
        List<AnchorDto> out = new ArrayList<>(raw.size());
        long now = System.currentTimeMillis();
        for (TsaAnchor a : raw) {
            out.add(new AnchorDto(
                    a.getAnchorTimeHlc(),
                    toHex(a.getChainHeadAtAnchor().toByteArray()),
                    a.getTsaProvider(),
                    Math.max(0L, (now - a.getAnchorTimeHlc()) / 1000),
                    "UNVERIFIED"));
        }
        out.sort(Comparator.comparingLong(AnchorDto::anchorTimeHlc).reversed());
        return out;
    }

    public AnchorDto latest() throws IOException {
        List<AnchorDto> all = list();
        if (all.isEmpty()) throw new NotFoundException("no anchors yet");
        return all.get(0);
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }
}
