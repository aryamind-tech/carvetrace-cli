/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.auth;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Properties bound from {@code carvetrace.rbac.*} ; populates the three-tier role model from a
 * customer-managed mapping between SSO groups and CarveTrace roles.
 *
 * <p>Example {@code application.yml} :
 *
 * <pre>{@code
 * carvetrace:
 *   rbac:
 *     enabled: true
 *     header-source: oauth2-proxy
 *     role-mappings:
 *       viewer: [compliance-readers, auditors]
 *       operator: [carvetrace-operators]
 *       admin: [platform-team]
 *     allow-bypass-on-localhost: true
 * }</pre>
 *
 * <p>Map keys are matched case-insensitively in {@link #groupsFor(Role)}, so {@code viewer} +
 * {@code Viewer} + {@code VIEWER} all resolve to the same role.
 */
@ConfigurationProperties(prefix = "carvetrace.rbac")
public class RbacProperties {

    /** Master switch ; when false, every request is treated as ADMIN (local dev mode). */
    private boolean enabled = true;

    /** {@code oauth2-proxy}, {@code traefik}, or {@code custom}. */
    private String headerSource = "oauth2-proxy";

    /** Used when {@code headerSource=custom}. */
    private String customUserHeader;

    /** Used when {@code headerSource=custom}. */
    private String customGroupsHeader;

    /**
     * Role → list of groups mapping. Role key is one of {@code viewer} / {@code operator} / {@code
     * admin} (case-insensitive in the lookup ; Spring Boot relaxed-binding tends to lower-case map
     * keys when binding from {@code application.yml} or {@code SPRING_APPLICATION_JSON}).
     */
    private Map<String, List<String>> roleMappings = new HashMap<>();

    /** Role assigned when no group matches ; defaults to NONE which yields 403. */
    private String defaultRole = "NONE";

    /**
     * When true (default), requests from 127.0.0.1 / ::1 with no auth headers are auto-promoted to
     * ADMIN for developer convenience. The startup security check still refuses to start on a
     * non-loopback bind without RBAC.
     */
    private boolean allowBypassOnLocalhost = true;

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public String getHeaderSource() {
        return headerSource;
    }

    public void setHeaderSource(String headerSource) {
        this.headerSource = headerSource;
    }

    public String getCustomUserHeader() {
        return customUserHeader;
    }

    public void setCustomUserHeader(String customUserHeader) {
        this.customUserHeader = customUserHeader;
    }

    public String getCustomGroupsHeader() {
        return customGroupsHeader;
    }

    public void setCustomGroupsHeader(String customGroupsHeader) {
        this.customGroupsHeader = customGroupsHeader;
    }

    public Map<String, List<String>> getRoleMappings() {
        return roleMappings;
    }

    public void setRoleMappings(Map<String, List<String>> roleMappings) {
        this.roleMappings = roleMappings;
    }

    public String getDefaultRole() {
        return defaultRole;
    }

    public void setDefaultRole(String defaultRole) {
        this.defaultRole = defaultRole;
    }

    public boolean isAllowBypassOnLocalhost() {
        return allowBypassOnLocalhost;
    }

    public void setAllowBypassOnLocalhost(boolean allowBypassOnLocalhost) {
        this.allowBypassOnLocalhost = allowBypassOnLocalhost;
    }

    /**
     * Returns the group list for {@code role}, or an empty list if unmapped. Case-insensitive on
     * the role key so the customer's YAML can use any case convention without breaking the binding.
     */
    public List<String> groupsFor(Role role) {
        if (roleMappings == null) return List.of();
        List<String> exact = roleMappings.get(role.name());
        if (exact != null) return exact;
        List<String> lower = roleMappings.get(role.name().toLowerCase());
        if (lower != null) return lower;
        // Fallback : full-scan case-insensitive — relaxed binding might land
        // somewhere unexpected.
        for (Map.Entry<String, List<String>> e : roleMappings.entrySet()) {
            if (e.getKey() != null && e.getKey().equalsIgnoreCase(role.name())) {
                return e.getValue();
            }
        }
        return List.of();
    }

    /**
     * Legacy compat (test fixtures + YAML using the older nested shape). Allows roleMappings
     * entries of the form {@code admin.groups: [...]} to populate this map by routing through a
     * synthetic RoleMapping wrapper that delegates to the list field.
     */
    public static class RoleMapping {
        private List<String> groups = new ArrayList<>();

        public List<String> getGroups() {
            return groups;
        }

        public void setGroups(List<String> groups) {
            this.groups = groups;
        }
    }
}
