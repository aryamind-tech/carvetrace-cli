/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.auth;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * Properties bound from {@code carvetrace.rbac.*} ; populates the
 * three-tier role model from a customer-managed mapping between SSO
 * groups and CarveTrace roles.
 *
 * <p>Example {@code application.yml} (the operator distribution flips
 * these via Spring's {@code @ConfigurationProperties} binding ;
 * properties can also be supplied via {@code --carvetrace.rbac.*}
 * system properties from {@link io.carvetrace.cli.server.cmd.ServeCommand}) :
 *
 * <pre>{@code
 * carvetrace:
 *   rbac:
 *     enabled: true
 *     header-source: oauth2-proxy   # or traefik / custom
 *     role-mappings:
 *       VIEWER:
 *         groups: [compliance-readers, auditors]
 *       OPERATOR:
 *         groups: [carvetrace-operators]
 *       ADMIN:
 *         groups: [platform-team]
 *     allow-bypass-on-localhost: true
 * }</pre>
 */
@Component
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

    /** Group → role mapping. Keys are {@link Role#name()} (case-sensitive). */
    private Map<String, RoleMapping> roleMappings = new HashMap<>();

    /** Role assigned when no group matches ; defaults to NONE which yields 403. */
    private String defaultRole = "NONE";

    /**
     * When true (default), requests from 127.0.0.1 / ::1 with no auth headers
     * are auto-promoted to ADMIN for developer convenience. The startup security
     * check still refuses to start on a non-loopback bind without RBAC.
     */
    private boolean allowBypassOnLocalhost = true;

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    public String getHeaderSource() { return headerSource; }
    public void setHeaderSource(String headerSource) { this.headerSource = headerSource; }

    public String getCustomUserHeader() { return customUserHeader; }
    public void setCustomUserHeader(String customUserHeader) {
        this.customUserHeader = customUserHeader;
    }

    public String getCustomGroupsHeader() { return customGroupsHeader; }
    public void setCustomGroupsHeader(String customGroupsHeader) {
        this.customGroupsHeader = customGroupsHeader;
    }

    public Map<String, RoleMapping> getRoleMappings() { return roleMappings; }
    public void setRoleMappings(Map<String, RoleMapping> roleMappings) {
        this.roleMappings = roleMappings;
    }

    public String getDefaultRole() { return defaultRole; }
    public void setDefaultRole(String defaultRole) { this.defaultRole = defaultRole; }

    public boolean isAllowBypassOnLocalhost() { return allowBypassOnLocalhost; }
    public void setAllowBypassOnLocalhost(boolean allowBypassOnLocalhost) {
        this.allowBypassOnLocalhost = allowBypassOnLocalhost;
    }

    /** Convenience : returns the group list for {@code role}, or an empty list if unmapped. */
    public List<String> groupsFor(Role role) {
        RoleMapping m = roleMappings.get(role.name());
        return m == null ? List.of() : m.getGroups();
    }

    /**
     * Inner shape so YAML's {@code VIEWER.groups: [...]} binds cleanly. A bare
     * {@code Map<String,List<String>>} also works but breaks Spring Boot's
     * relaxed-binding when the YAML uses kebab-case nested under uppercase keys.
     */
    public static class RoleMapping {
        private List<String> groups = new ArrayList<>();

        public List<String> getGroups() { return groups; }
        public void setGroups(List<String> groups) { this.groups = groups; }
    }
}
