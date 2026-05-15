/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.service;

import io.carvetrace.cli.server.dto.SpotlightProofDto;
import io.carvetrace.cli.server.error.NotFoundException;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import org.springframework.stereotype.Service;

/**
 * Wraps {@link io.carvetrace.verify.spotlight.SpotlightProofBuilder} for the
 * prove-event endpoint. v0.2.2 returns a stub; full builder wiring lands
 * with v0.2.3 once the builder API exposes a programmatic façade that
 * doesn't require the CLI command lifecycle.
 */
@Service
public class SpotlightService {

    private final ConcurrentMap<String, SpotlightProofDto> jobs = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, byte[]> downloads = new ConcurrentHashMap<>();

    public SpotlightProofDto submit(String eventHashOrTxId, String format) {
        String id = UUID.randomUUID().toString();
        byte[] stub = ("# CarveTrace spotlight proof (v0.2.2 stub)\n"
                + "subject: " + eventHashOrTxId + "\n"
                + "format: " + format + "\n").getBytes();
        downloads.put(id, stub);
        SpotlightProofDto dto = new SpotlightProofDto(
                id,
                "COMPLETED",
                eventHashOrTxId.length() == 64 ? eventHashOrTxId : null,
                eventHashOrTxId.length() != 64 ? eventHashOrTxId : null,
                format,
                (long) stub.length,
                "/api/v1/prove-event/" + id + "/download",
                "v0.2.2: stub proof. Full SpotlightProofBuilder integration in v0.2.3.");
        jobs.put(id, dto);
        return dto;
    }

    public byte[] download(String jobId) {
        byte[] body = downloads.get(jobId);
        if (body == null) throw new NotFoundException("proof not found: " + jobId);
        return body;
    }
}
