/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.dto;

import java.util.List;

/**
 * Auth-introspection payload returned by {@code GET /api/v1/auth/me}.
 *
 * <p>{@code permittedOperations} drives the SPA's {@code useCanPerform}
 * hook. {@code signInUrl} (v0.2.3 AUDIT.FIX G.2) lets the SPA route
 * 401 responses to the operator-configured login endpoint regardless
 * of which proxy stack (oauth2-proxy, Authelia, direct OIDC) sits in
 * front of CarveTrace.
 */
public record CurrentUserDto(
        String username,
        String role,
        List<String> groups,
        List<String> permittedOperations,
        String signInUrl) {}
