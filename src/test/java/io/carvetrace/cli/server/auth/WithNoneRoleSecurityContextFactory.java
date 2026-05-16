/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.auth;

import io.carvetrace.cli.server.auth.AuthHeaderFilter.AuthenticatedPrincipal;
import java.util.List;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.test.context.support.WithSecurityContextFactory;

/**
 * Builds a {@link SecurityContext} whose Authentication has a username +
 * {@link AuthenticatedPrincipal} with {@link Role#NONE}, but ZERO
 * {@code ROLE_*} granted authorities. Reproduces the
 * authenticated-but-unmapped state established by {@link AuthHeaderFilter}.
 */
public class WithNoneRoleSecurityContextFactory
        implements WithSecurityContextFactory<WithNoneRole> {

    @Override
    public SecurityContext createSecurityContext(WithNoneRole annotation) {
        SecurityContext ctx = SecurityContextHolder.createEmptyContext();
        UsernamePasswordAuthenticationToken token =
                new UsernamePasswordAuthenticationToken(
                        annotation.username(), null, List.of());
        token.setDetails(new AuthenticatedPrincipal(
                annotation.username(), Role.NONE, List.of()));
        ctx.setAuthentication(token);
        return ctx;
    }
}
