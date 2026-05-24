/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.service.ProducerKeyService;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Read-only view of effective runtime configuration. v0.2.2 adds the producer key fingerprint +
 * build provenance so the Settings page can surface both binding and identity information.
 */
@RestController
@RequestMapping("/api/v1/settings")
public class SettingsController {

    private final CarveTraceProperties props;
    private final ProducerKeyService keyService;

    @Value("${server.port:8080}")
    int port;

    @Value("${server.address:127.0.0.1}")
    String bindAddress;

    public SettingsController(CarveTraceProperties props, ProducerKeyService keyService) {
        this.props = props;
        this.keyService = keyService;
    }

    @GetMapping
    @PreAuthorize("hasRole('VIEWER')")
    public Map<String, Object> settings() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dataPath", props.getDataPath());
        out.put("producerId", props.getProducerId());
        out.put("shardId", props.getShardId());
        out.put("publicKeyPath", props.getPublicKeyPath());
        out.put("publicKeyFingerprint", keyService.fingerprintHex());
        out.put("publicKeyLoaded", keyService.isLoaded());
        out.put("serverBind", bindAddress);
        out.put("serverPort", port);

        Map<String, String> build = loadBuildInfo();
        out.put("version", build.getOrDefault("version", "v0.2.2"));
        out.put("buildTimestamp", build.getOrDefault("buildTimestamp", ""));
        out.put("buildCommit", build.getOrDefault("buildCommit", ""));

        // CLI-side TSA defaults — what the `report` command would use when --tsa-provider-url is
        // unset. These are the cli serve's local knowledge ; the UI uses them to render the
        // "Default providers" tile on the Anchoring page. NOTE : this does NOT reflect the
        // producer / ingestion service's TSA state (that's a separate process, no inter-process
        // signal). The Anchoring page's empty-state copy remains the honest answer for
        // "is TSA enabled in this deployment".
        out.put("cliReportTsaDefaults", com.carvetrace.cli.tsa.TsaDefaults.PROVIDERS);

        // Payload-field index catalog — what the UI's per-type filter form (Events page) renders
        // as schema dropdown + field list. Single source of truth shared with the ingestion
        // service's AiActPayloadFieldExtractor via com.carvetrace.sdk.aiact.AiActIndexableFields.
        // Adding a new indexable field in that catalog auto-propagates here at next cli restart.
        out.put("indexableSchemas", com.carvetrace.sdk.aiact.AiActIndexableFields.SCHEMAS);
        return out;
    }

    private static Map<String, String> loadBuildInfo() {
        Map<String, String> out = new LinkedHashMap<>();
        Properties p = new Properties();
        try (var in = SettingsController.class.getResourceAsStream("/build-info.properties")) {
            if (in != null) {
                p.load(in);
                out.put("version", p.getProperty("version", "v0.2.2"));
                out.put("buildTimestamp", p.getProperty("build.timestamp", ""));
                out.put("buildCommit", p.getProperty("build.commit", ""));
            }
        } catch (IOException ignored) {
            // build-info.properties is optional ; fall back to defaults.
        }
        return out;
    }
}
