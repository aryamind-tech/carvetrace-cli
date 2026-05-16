/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.auth;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Properties bound from {@code carvetrace.auth.*}. v0.2.3 AUDIT.FIX G.2 decouples the SPA's 401
 * redirect target from the hardcoded {@code /oauth2/sign_in} oauth2-proxy path so non-oauth2-proxy
 * deployments (Authelia, Pomerium, App-Gateway-OIDC, etc.) can point users at their own login URL.
 *
 * <p>Default value preserves backward compatibility with the v0.2.3 oauth2-proxy assumption.
 */
@ConfigurationProperties(prefix = "carvetrace.auth")
public class AuthProperties {

    /**
     * URL the SPA redirects to when an API call returns 401. Relative or absolute. The SPA appends
     * {@code ?rd=<encoded current path>} so the IdP can route back after sign-in. Typical values :
     *
     * <ul>
     *   <li>{@code /oauth2/sign_in} — oauth2-proxy (default).
     *   <li>{@code /authelia/} — Authelia.
     *   <li>{@code https://idp.example.com/login} — direct redirect to IdP.
     * </ul>
     */
    private String signInUrl = "/oauth2/sign_in";

    public String getSignInUrl() {
        return signInUrl;
    }

    public void setSignInUrl(String signInUrl) {
        this.signInUrl = signInUrl;
    }
}
