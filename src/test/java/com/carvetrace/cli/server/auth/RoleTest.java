/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.auth;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class RoleTest {

    @Test
    void admin_can_exercise_every_lower_role() {
        assertThat(Role.ADMIN.canExercise(Role.VIEWER)).isTrue();
        assertThat(Role.ADMIN.canExercise(Role.OPERATOR)).isTrue();
        assertThat(Role.ADMIN.canExercise(Role.ADMIN)).isTrue();
    }

    @Test
    void operator_can_exercise_viewer_and_self_but_not_admin() {
        assertThat(Role.OPERATOR.canExercise(Role.VIEWER)).isTrue();
        assertThat(Role.OPERATOR.canExercise(Role.OPERATOR)).isTrue();
        assertThat(Role.OPERATOR.canExercise(Role.ADMIN)).isFalse();
    }

    @Test
    void viewer_cannot_exercise_higher_roles() {
        assertThat(Role.VIEWER.canExercise(Role.VIEWER)).isTrue();
        assertThat(Role.VIEWER.canExercise(Role.OPERATOR)).isFalse();
        assertThat(Role.VIEWER.canExercise(Role.ADMIN)).isFalse();
    }

    @Test
    void none_cannot_exercise_any_role() {
        assertThat(Role.NONE.canExercise(Role.VIEWER)).isFalse();
        assertThat(Role.NONE.canExercise(Role.OPERATOR)).isFalse();
        assertThat(Role.NONE.canExercise(Role.ADMIN)).isFalse();
    }

    @Test
    void spring_authority_uses_role_prefix() {
        assertThat(Role.VIEWER.springAuthority()).isEqualTo("ROLE_VIEWER");
        assertThat(Role.OPERATOR.springAuthority()).isEqualTo("ROLE_OPERATOR");
        assertThat(Role.ADMIN.springAuthority()).isEqualTo("ROLE_ADMIN");
    }
}
