/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.config;

import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * Properties bound from {@code carvetrace.*} system properties, set by {@link
 * com.carvetrace.cli.server.cmd.ServeCommand} from picocli flags.
 *
 * <p>The serve command supplies these; Spring populates them at startup. Beans downstream read this
 * single config object instead of resolving environment variables themselves.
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

    /**
     * v0.2.3 — when true, the server will start with a non-loopback bind even when RBAC is
     * disabled. ServeCommand sets this from the explicit {@code --i-accept-no-auth} flag ; defaults
     * to false so the safe path is the default.
     */
    private boolean acceptNoAuth = false;

    /**
     * Echo of {@code server.address} so {@link com.carvetrace.cli.server.auth.StartupSecurityCheck}
     * can inspect it.
     */
    private String serverBind = "127.0.0.1";

    public String getDataPath() {
        return dataPath;
    }

    public void setDataPath(String dataPath) {
        this.dataPath = dataPath;
    }

    public String getProducerId() {
        return producerId;
    }

    public void setProducerId(String producerId) {
        this.producerId = producerId;
    }

    public int getShardId() {
        return shardId;
    }

    public void setShardId(int shardId) {
        this.shardId = shardId;
    }

    public String getPublicKeyPath() {
        return publicKeyPath;
    }

    public void setPublicKeyPath(String publicKeyPath) {
        this.publicKeyPath = publicKeyPath;
    }

    public String getSigningKeyPath() {
        return signingKeyPath;
    }

    public void setSigningKeyPath(String signingKeyPath) {
        this.signingKeyPath = signingKeyPath;
    }

    public List<String> getTsaProviders() {
        return tsaProviders;
    }

    public void setTsaProviders(List<String> tsaProviders) {
        this.tsaProviders = tsaProviders;
    }

    public boolean isAcceptNoAuth() {
        return acceptNoAuth;
    }

    public void setAcceptNoAuth(boolean acceptNoAuth) {
        this.acceptNoAuth = acceptNoAuth;
    }

    public String getServerBind() {
        return serverBind;
    }

    public void setServerBind(String serverBind) {
        this.serverBind = serverBind;
    }

    /**
     * CARVETRACE.UI.PROD_GRADE_ESSENTIAL — operator-configured directory where generated reports
     * persist alongside the in-memory store. Empty string disables on-disk persistence
     * (memory-only).
     */
    private String reportsDir = "";

    public String getReportsDir() {
        return reportsDir;
    }

    public void setReportsDir(String reportsDir) {
        this.reportsDir = reportsDir == null ? "" : reportsDir;
    }
}
