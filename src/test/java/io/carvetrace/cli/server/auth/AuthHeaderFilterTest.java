/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import io.carvetrace.cli.server.auth.AuthHeaderFilter.AuthenticatedPrincipal;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import java.io.IOException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

class AuthHeaderFilterTest {

    private RbacProperties props;
    private AuditLogger audit;

    @BeforeEach
    void setUp() {
        props = new RbacProperties();
        Map<String, List<String>> mappings = new HashMap<>();
        mappings.put("VIEWER", List.of("audit-readers"));
        mappings.put("OPERATOR", List.of("ops"));
        mappings.put("ADMIN", List.of("admins"));
        props.setRoleMappings(mappings);
        // Spy so we can verify audit invocations while keeping the real
        // implementation for the other tests.
        audit = org.mockito.Mockito.spy(new AuditLogger());
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void oauth2_proxy_headers_populate_role_and_principal() throws ServletException, IOException {
        props.setHeaderSource("oauth2-proxy");
        MockHttpServletRequest req = req("/api/v1/events");
        req.addHeader("X-Auth-Request-User", "alice@example.com");
        req.addHeader("X-Auth-Request-Groups", "audit-readers");

        runFilter(req);

        Authentication a = SecurityContextHolder.getContext().getAuthentication();
        assertThat(a).isNotNull();
        assertThat(a.getName()).isEqualTo("alice@example.com");
        assertThat(((AuthenticatedPrincipal) a.getDetails()).role()).isEqualTo(Role.VIEWER);
        assertThat(a.getAuthorities()).anyMatch(g -> "ROLE_VIEWER".equals(g.getAuthority()));
    }

    @Test
    void traefik_headers_resolve_through_forwarded_user_and_groups()
            throws ServletException, IOException {
        props.setHeaderSource("traefik");
        MockHttpServletRequest req = req("/api/v1/reconcile");
        req.addHeader("X-Forwarded-User", "bob@example.com");
        req.addHeader("X-Forwarded-Groups", "compliance-readers, ops");

        runFilter(req);

        AuthenticatedPrincipal p =
                (AuthenticatedPrincipal)
                        SecurityContextHolder.getContext().getAuthentication().getDetails();
        assertThat(p.user()).isEqualTo("bob@example.com");
        assertThat(p.role()).isEqualTo(Role.OPERATOR);
        assertThat(p.groups()).containsExactlyInAnyOrder("compliance-readers", "ops");
    }

    @Test
    void custom_headers_use_configured_names() throws ServletException, IOException {
        props.setHeaderSource("custom");
        props.setCustomUserHeader("X-User");
        props.setCustomGroupsHeader("X-Groups");
        MockHttpServletRequest req = req("/api/v1/events");
        req.addHeader("X-User", "carol@example.com");
        req.addHeader("X-Groups", "admins");

        runFilter(req);

        AuthenticatedPrincipal p =
                (AuthenticatedPrincipal)
                        SecurityContextHolder.getContext().getAuthentication().getDetails();
        assertThat(p.role()).isEqualTo(Role.ADMIN);
    }

    @Test
    void missing_user_header_on_loopback_with_bypass_promotes_to_admin()
            throws ServletException, IOException {
        props.setAllowBypassOnLocalhost(true);
        MockHttpServletRequest req = req("/api/v1/events");
        req.setRemoteAddr("127.0.0.1");

        runFilter(req);

        AuthenticatedPrincipal p =
                (AuthenticatedPrincipal)
                        SecurityContextHolder.getContext().getAuthentication().getDetails();
        assertThat(p.user()).isEqualTo(AuthHeaderFilter.LOCAL_DEV_USER);
        assertThat(p.role()).isEqualTo(Role.ADMIN);
    }

    @Test
    void missing_user_header_on_public_bind_leaves_context_empty()
            throws ServletException, IOException {
        props.setAllowBypassOnLocalhost(true);
        MockHttpServletRequest req = req("/api/v1/events");
        req.setRemoteAddr("10.0.0.5");

        runFilter(req);

        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test
    void authenticated_user_with_no_matching_group_gets_NONE_role()
            throws ServletException, IOException {
        MockHttpServletRequest req = req("/api/v1/events");
        req.addHeader("X-Auth-Request-User", "intruder@example.com");
        req.addHeader("X-Auth-Request-Groups", "marketing,finance");

        runFilter(req);

        // Authentication populated (user IS authenticated) but with no
        // role authorities ; @PreAuthorize then fails → 403. This is the
        // contract documented in /tmp/carvetrace-auth-shipped.md Phase 7.
        Authentication a = SecurityContextHolder.getContext().getAuthentication();
        assertThat(a).isNotNull();
        AuthenticatedPrincipal p = (AuthenticatedPrincipal) a.getDetails();
        assertThat(p.user()).isEqualTo("intruder@example.com");
        assertThat(p.role()).isEqualTo(Role.NONE);
        assertThat(a.getAuthorities()).noneMatch(g -> g.getAuthority().startsWith("ROLE_"));
    }

    @Test
    void disabled_rbac_treats_every_request_as_admin() throws ServletException, IOException {
        props.setEnabled(false);
        MockHttpServletRequest req = req("/api/v1/events");
        req.setRemoteAddr("203.0.113.10");

        runFilter(req);

        AuthenticatedPrincipal p =
                (AuthenticatedPrincipal)
                        SecurityContextHolder.getContext().getAuthentication().getDetails();
        assertThat(p.role()).isEqualTo(Role.ADMIN);
    }

    @Test
    void groups_with_whitespace_trim_correctly() throws ServletException, IOException {
        MockHttpServletRequest req = req("/api/v1/events");
        req.addHeader("X-Auth-Request-User", "dave@example.com");
        req.addHeader("X-Auth-Request-Groups", "  ops ,  admins  ");

        runFilter(req);

        AuthenticatedPrincipal p =
                (AuthenticatedPrincipal)
                        SecurityContextHolder.getContext().getAuthentication().getDetails();
        // Most-privileged wins.
        assertThat(p.role()).isEqualTo(Role.ADMIN);
        assertThat(p.groups()).containsExactly("ops", "admins");
    }

    /**
     * Bug 1 (Phase 7 fix) unit-level coverage : an ADMIN user must receive
     * the full hierarchy of ROLE_* authorities so {@code hasRole('VIEWER')}
     * checks pass without a separate RoleHierarchy bean.
     */
    @Test
    void admin_user_gets_all_role_authorities() throws ServletException, IOException {
        MockHttpServletRequest req = req("/api/v1/events");
        req.addHeader("X-Auth-Request-User", "carol@example.com");
        req.addHeader("X-Auth-Request-Groups", "admins");

        runFilter(req);

        Authentication a = SecurityContextHolder.getContext().getAuthentication();
        assertThat(a.getAuthorities())
                .extracting(g -> g.getAuthority())
                .contains("ROLE_VIEWER", "ROLE_OPERATOR", "ROLE_ADMIN");
    }

    /** Bug 1 unit-level : OPERATOR also grants ROLE_VIEWER + ROLE_OPERATOR (not ROLE_ADMIN). */
    @Test
    void operator_user_gets_viewer_and_operator_authorities_but_not_admin()
            throws ServletException, IOException {
        MockHttpServletRequest req = req("/api/v1/events");
        req.addHeader("X-Auth-Request-User", "bob@example.com");
        req.addHeader("X-Auth-Request-Groups", "ops");

        runFilter(req);

        Authentication a = SecurityContextHolder.getContext().getAuthentication();
        assertThat(a.getAuthorities())
                .extracting(g -> g.getAuthority())
                .contains("ROLE_VIEWER", "ROLE_OPERATOR")
                .doesNotContain("ROLE_ADMIN");
    }

    /**
     * AUDIT.FIX B.2 : when RBAC is disabled, the fast-path that promotes
     * every request to ADMIN must still emit an audit entry. The outcome
     * verb {@code ACCESS_GRANTED_RBAC_DISABLED} lets compliance pipelines
     * filter dev access without re-parsing principal labels.
     */
    @Test
    void rbac_disabled_mode_emits_audit_entry() throws ServletException, IOException {
        props.setEnabled(false);
        MockHttpServletRequest req = req("/api/v1/events");
        req.setRemoteAddr("203.0.113.10");

        runFilter(req);

        org.mockito.Mockito.verify(audit)
                .logAccess(
                        org.mockito.ArgumentMatchers.eq("rbac-disabled"),
                        org.mockito.ArgumentMatchers.eq(Role.ADMIN),
                        org.mockito.ArgumentMatchers.any(),
                        org.mockito.ArgumentMatchers.eq("ACCESS_GRANTED_RBAC_DISABLED"));
    }

    /**
     * AUDIT.FIX B.2 : localhost bypass must also emit an audit entry with
     * a distinct outcome marker.
     */
    @Test
    void localhost_bypass_emits_audit_entry() throws ServletException, IOException {
        props.setAllowBypassOnLocalhost(true);
        MockHttpServletRequest req = req("/api/v1/events");
        req.setRemoteAddr("127.0.0.1");

        runFilter(req);

        org.mockito.Mockito.verify(audit)
                .logAccess(
                        org.mockito.ArgumentMatchers.eq(AuthHeaderFilter.LOCAL_DEV_USER),
                        org.mockito.ArgumentMatchers.eq(Role.ADMIN),
                        org.mockito.ArgumentMatchers.any(),
                        org.mockito.ArgumentMatchers.eq("ACCESS_GRANTED_LOCAL_BYPASS"));
    }

    // ---- helpers ----

    private void runFilter(MockHttpServletRequest req) throws ServletException, IOException {
        AuthHeaderFilter filter = new AuthHeaderFilter(props, audit);
        MockHttpServletResponse resp = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);
        filter.doFilter(req, resp, chain);
    }

    private static MockHttpServletRequest req(String uri) {
        MockHttpServletRequest r = new MockHttpServletRequest("GET", uri);
        r.setRemoteAddr("203.0.113.42");
        return r;
    }
}
