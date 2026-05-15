/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.config;

import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * Properties bound from {@code carvetrace.*} system properties, set by
 * {@link io.carvetrace.cli.server.cmd.ServeCommand} from picocli flags.
 *
 * <p>The serve command supplies these; Spring populates them at startup. Beans
 * downstream read this single config object instead of resolving environment
 * variables themselves.
 */
@Component
@ConfigurationProperties(prefix = "carvetrace")
public class CarveTraceProperties {
    private String dataPath;
    private String producerId = "default";
    private int shardId = 0;
    private String publicKeyPath;
    private String signingKeyPath;
    private List<String> tsaProviders = new ArrayList<>();

    public String getDataPath() { return dataPath; }
    public void setDataPath(String dataPath) { this.dataPath = dataPath; }

    public String getProducerId() { return producerId; }
    public void setProducerId(String producerId) { this.producerId = producerId; }

    public int getShardId() { return shardId; }
    public void setShardId(int shardId) { this.shardId = shardId; }

    public String getPublicKeyPath() { return publicKeyPath; }
    public void setPublicKeyPath(String publicKeyPath) { this.publicKeyPath = publicKeyPath; }

    public String getSigningKeyPath() { return signingKeyPath; }
    public void setSigningKeyPath(String signingKeyPath) { this.signingKeyPath = signingKeyPath; }

    public List<String> getTsaProviders() { return tsaProviders; }
    public void setTsaProviders(List<String> tsaProviders) { this.tsaProviders = tsaProviders; }
}
