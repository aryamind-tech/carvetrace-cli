/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.controller;

import io.carvetrace.cli.server.config.CarveTraceProperties;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/settings")
public class SettingsController {

    private final CarveTraceProperties props;

    @Value("${server.port:8080}") int port;
    @Value("${server.address:127.0.0.1}") String bindAddress;

    public SettingsController(CarveTraceProperties props) {
        this.props = props;
    }

    @GetMapping
    public Map<String, Object> settings() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dataPath", props.getDataPath());
        out.put("producerId", props.getProducerId());
        out.put("shardId", props.getShardId());
        out.put("publicKeyPath", props.getPublicKeyPath());
        out.put("serverBind", bindAddress);
        out.put("serverPort", port);
        out.put("version", "v0.2.2");
        return out;
    }
}
