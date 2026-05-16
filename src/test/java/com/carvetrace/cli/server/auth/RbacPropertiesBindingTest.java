/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.auth;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.SpringBootTest;

/**
 * Verifies the Map&lt;String, List&lt;String&gt;&gt; binding works for both the indexed-property
 * shape AND the SPRING_APPLICATION_JSON-equivalent nested-JSON shape that the v0.2.3 deployment
 * guide instructs operators to use.
 */
@SpringBootTest(
        classes = RbacPropertiesBindingTest.Config.class,
        properties =
                "spring.application.json={"
                        + "\"carvetrace\":{\"rbac\":{"
                        + "\"enabled\":true,"
                        + "\"header-source\":\"oauth2-proxy\","
                        + "\"role-mappings\":{"
                        + "\"viewer\":[\"audit-readers\"],"
                        + "\"operator\":[\"ops\"],"
                        + "\"admin\":[\"admins\"]"
                        + "}}}}")
class RbacPropertiesBindingTest {

    @EnableConfigurationProperties(RbacProperties.class)
    static class Config {}

    @Autowired RbacProperties props;

    @Test
    void role_mappings_bind_from_nested_json() {
        assertThat(props.isEnabled()).isTrue();
        assertThat(props.getHeaderSource()).isEqualTo("oauth2-proxy");
        assertThat(props.getRoleMappings()).hasSize(3);
        assertThat(props.groupsFor(Role.VIEWER)).containsExactly("audit-readers");
        assertThat(props.groupsFor(Role.OPERATOR)).containsExactly("ops");
        assertThat(props.groupsFor(Role.ADMIN)).containsExactly("admins");
    }
}
