/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.AnchorDto;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.verify.tsa.TsaAnchorService;
import com.carvetrace.verify.tsa.TsaClient;
import jakarta.annotation.PostConstruct;
import java.io.IOException;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * Manual TSA-anchor trigger : reads the current chain head, requests a fresh timestamp from one of
 * the configured providers, persists the resulting {@link TsaAnchor} to {@code dataDir/anchors/}.
 *
 * <p>Requires at least one {@code --tsa-provider name=url} on the serve command. Without any
 * providers configured, {@link #isAvailable()} returns false and the controller returns a FAILED
 * job dto with a clear remediation message.
 */
@Service
public class ManualAnchorService {

    private static final Logger LOG = LoggerFactory.getLogger(ManualAnchorService.class);
    private static final HexFormat HEX = HexFormat.of();

    private final EventQueryService events;
    private final CarveTraceProperties props;

    private TsaAnchorService anchorService;

    public ManualAnchorService(EventQueryService events, CarveTraceProperties props) {
        this.events = events;
        this.props = props;
    }

    @PostConstruct
    void init() {
        List<String> providers = props.getTsaProviders();
        if (providers == null || providers.isEmpty()) {
            LOG.info(
                    "ManualAnchorService: --tsa-provider not configured ; "
                            + "POST /anchors/manual will return FAILED.");
            return;
        }
        TsaClient.Builder builder = TsaClient.builder();
        int added = 0;
        for (String spec : providers) {
            int eq = spec.indexOf('=');
            if (eq <= 0 || eq == spec.length() - 1) {
                LOG.warn(
                        "ManualAnchorService: ignoring malformed --tsa-provider '{}' "
                                + "(expected name=url)",
                        spec);
                continue;
            }
            String name = spec.substring(0, eq).trim();
            String url = spec.substring(eq + 1).trim();
            builder.addProvider(name, url);
            added++;
        }
        if (added == 0) {
            LOG.warn(
                    "ManualAnchorService: all --tsa-provider values were malformed ; "
                            + "manual anchoring disabled.");
            return;
        }
        try {
            TsaClient client = builder.build();
            Path anchorsDir = Path.of(props.getDataPath()).resolve("anchors");
            this.anchorService = new TsaAnchorService(client, this::currentChainHead, anchorsDir);
            LOG.info(
                    "ManualAnchorService: ready with {} TSA provider(s) ; anchors dir = {}",
                    added,
                    anchorsDir);
        } catch (IOException e) {
            LOG.warn("ManualAnchorService: failed to create anchors dir: {}", e.getMessage());
        }
    }

    public boolean isAvailable() {
        return anchorService != null;
    }

    public AnchorDto anchor() throws Exception {
        if (anchorService == null) {
            throw new IllegalStateException(
                    "manual anchoring not configured ; restart `carvetrace serve` "
                            + "with --tsa-provider <name=url>");
        }
        TsaAnchor a = anchorService.anchor();
        return new AnchorDto(
                a.getAnchorTimeHlc(),
                HEX.formatHex(a.getChainHeadAtAnchor().toByteArray()),
                a.getTsaProvider(),
                0L,
                "JUST_ANCHORED");
    }

    private byte[] currentChainHead() {
        try {
            String hex = (String) events.chainHead().getOrDefault("lastHash", "");
            if (hex == null || hex.isEmpty()) return new byte[32];
            return HEX.parseHex(hex);
        } catch (IOException e) {
            return new byte[32];
        }
    }
}
