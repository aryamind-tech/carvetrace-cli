/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.auth;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Translates reverse-proxy authentication headers into a Spring Security {@link
 * AbstractAuthenticationToken} carrying the user's resolved {@link Role}. Runs once per request,
 * before the standard authentication filter chain.
 *
 * <p>Three header sources are supported (selected via {@link RbacProperties#getHeaderSource()}) :
 *
 * <ul>
 *   <li>{@code oauth2-proxy} — {@code X-Auth-Request-User} + {@code X-Auth-Request-Groups}
 *       (default).
 *   <li>{@code traefik} — {@code X-Forwarded-User} + {@code X-Forwarded-Groups}.
 *   <li>{@code custom} — operator-chosen header names.
 * </ul>
 *
 * <p>When the request arrives from loopback with no auth headers and {@link
 * RbacProperties#isAllowBypassOnLocalhost()} is true, the filter auto-promotes to ADMIN to keep
 * local development frictionless. The {@link StartupSecurityCheck} guarantees this bypass cannot
 * escape onto a public bind without explicit operator opt-in.
 */
public class AuthHeaderFilter extends OncePerRequestFilter {

    public static final String LOCAL_DEV_USER = "local-dev";
    private static final Logger LOG = LoggerFactory.getLogger(AuthHeaderFilter.class);

    private final RbacProperties rbac;
    private final AuditLogger audit;

    public AuthHeaderFilter(RbacProperties rbac, AuditLogger audit) {
        this.rbac = rbac;
        this.audit = audit;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        // When RBAC is wholly disabled (operator opt-out, dev mode), treat every
        // request as ADMIN ; subsequent @PreAuthorize checks therefore always pass.
        // v0.2.3 AUDIT.FIX B.2 : emit a marker audit entry so dev-mode access is
        // still recorded — compliance pipelines can filter on the outcome verb.
        if (!rbac.isEnabled()) {
            setAuthentication(LOCAL_DEV_USER, List.of(), Role.ADMIN);
            audit.logAccess("rbac-disabled", Role.ADMIN, request,
                    "ACCESS_GRANTED_RBAC_DISABLED");
            chain.doFilter(request, response);
            return;
        }

        String user = extractUser(request);
        List<String> groups = extractGroups(request);

        if (user == null || user.isBlank()) {
            // Local-dev bypass : loopback + no auth headers + bypass-on-localhost.
            if (rbac.isAllowBypassOnLocalhost() && isLoopback(request)) {
                setAuthentication(LOCAL_DEV_USER, List.of(), Role.ADMIN);
                // v0.2.3 AUDIT.FIX B.2 : marker outcome so bypass access is auditable.
                audit.logAccess(LOCAL_DEV_USER, Role.ADMIN, request,
                        "ACCESS_GRANTED_LOCAL_BYPASS");
                chain.doFilter(request, response);
                return;
            }
            // No identity and no bypass — let the request through without an
            // authentication ; Spring Security's authorization layer will reject
            // it with 401 via the standard mechanism. GlobalExceptionHandler
            // maps that to RFC 7807.
            SecurityContextHolder.clearContext();
            chain.doFilter(request, response);
            return;
        }

        Role role = mapToRole(groups);
        if (role == Role.NONE) {
            // Authenticated but no matching role — establish an authentication
            // carrying NO role authorities. @PreAuthorize then fails with
            // AccessDeniedException → 403 (the user IS authenticated, they
            // just lack a CarveTrace role).
            audit.logDenial(user, role, request, null);
            setAuthentication(user, groups, Role.NONE);
            chain.doFilter(request, response);
            return;
        }

        setAuthentication(user, groups, role);
        audit.logAccess(user, role, request);
        chain.doFilter(request, response);
    }

    // ---- header parsing ----

    private String extractUser(HttpServletRequest request) {
        return switch (rbac.getHeaderSource()) {
            case "oauth2-proxy" ->
                    firstNonBlank(
                            request.getHeader("X-Auth-Request-User"),
                            request.getHeader("X-Auth-Request-Email"));
            case "traefik" ->
                    firstNonBlank(
                            request.getHeader("X-Forwarded-User"),
                            request.getHeader("X-Forwarded-Email"));
            case "custom" ->
                    rbac.getCustomUserHeader() == null
                            ? null
                            : request.getHeader(rbac.getCustomUserHeader());
            default -> {
                LOG.warn(
                        "Unknown header-source '{}' ; treating as unauthenticated",
                        rbac.getHeaderSource());
                yield null;
            }
        };
    }

    private List<String> extractGroups(HttpServletRequest request) {
        String raw =
                switch (rbac.getHeaderSource()) {
                    case "oauth2-proxy" -> request.getHeader("X-Auth-Request-Groups");
                    case "traefik" -> request.getHeader("X-Forwarded-Groups");
                    case "custom" ->
                            rbac.getCustomGroupsHeader() == null
                                    ? null
                                    : request.getHeader(rbac.getCustomGroupsHeader());
                    default -> null;
                };
        if (raw == null || raw.isBlank()) return List.of();
        List<String> out = new ArrayList<>();
        for (String g : raw.split(",")) {
            String trimmed = g.trim();
            if (!trimmed.isEmpty()) out.add(trimmed);
        }
        return out;
    }

    // ---- role mapping (most-privileged-wins) ----

    Role mapToRole(List<String> groups) {
        for (Role r : new Role[] {Role.ADMIN, Role.OPERATOR, Role.VIEWER}) {
            List<String> mapped = rbac.groupsFor(r);
            for (String g : groups) {
                if (mapped.contains(g)) return r;
            }
        }
        return Role.NONE;
    }

    private static void setAuthentication(String user, List<String> groups, Role role) {
        List<GrantedAuthority> authorities = new ArrayList<>();
        // Grant every role authority up to and including the user's resolved
        // tier so a hasRole('VIEWER') check passes for OPERATOR + ADMIN
        // without forcing every @PreAuthorize to encode the hierarchy. This
        // mirrors Role.canExercise() at the Spring-Security layer.
        for (Role r : new Role[] {Role.VIEWER, Role.OPERATOR, Role.ADMIN}) {
            if (role.canExercise(r)) {
                authorities.add(new SimpleGrantedAuthority(r.springAuthority()));
            }
        }
        // Also expose each upstream group as a raw authority so future
        // permission-aware code can target groups directly.
        for (String g : groups) authorities.add(new SimpleGrantedAuthority("GROUP_" + g));

        AbstractAuthenticationToken token =
                new UsernamePasswordAuthenticationToken(user, null, authorities);
        token.setDetails(new AuthenticatedPrincipal(user, role, List.copyOf(groups)));
        SecurityContextHolder.getContext().setAuthentication(token);
    }

    static boolean isLoopback(HttpServletRequest request) {
        // v0.2.3 AUDIT.FIX E : delegate to LoopbackUtil so this class and
        // StartupSecurityCheck share the same strict loopback definition.
        // Previously this method accepted any `127.x.x.x` ; the new policy
        // is canonical-only, matching the startup check (the safer side).
        return LoopbackUtil.isLoopback(request.getRemoteAddr());
    }

    private static String firstNonBlank(String... candidates) {
        for (String c : candidates) {
            if (c != null && !c.isBlank()) return c;
        }
        return null;
    }

    /** Per-request principal — {@link AbstractAuthenticationToken#getDetails()}. */
    public record AuthenticatedPrincipal(String user, Role role, List<String> groups) {
        public AuthenticatedPrincipal {
            groups = groups == null ? List.of() : List.copyOf(groups);
        }
    }

    // Visible-for-test helpers : let unit tests pull the groups header parser
    // out without standing up an HTTP request.
    static List<String> parseGroups(String raw) {
        if (raw == null || raw.isBlank()) return List.of();
        return Arrays.stream(raw.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList();
    }
}
