/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 *
 * This file is part of Carvetrace commercial software.
 * Use is governed by the proprietary license at the repository root
 * (see LICENSE file). Commercial license terms apply.
 *
 * Unauthorized copying, distribution, modification, or use of this
 * file, via any medium, is strictly prohibited.
 */
package com.carvetrace.cli.nonexistence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.carvetrace.verify.nonexistence.NonExistencePredicate;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class PredicateParserTest {

    private static final String HEX_A = "a".repeat(64);
    private static final String HEX_B = "b".repeat(64);
    private static final String HEX_C = "c".repeat(64);

    @Test
    @DisplayName("single atom: schemaHash=<hex> parses to SchemaHashMatches")
    void singleAtom() {
        NonExistencePredicate p = PredicateParser.parse("schemaHash=" + HEX_A);
        assertThat(p).isInstanceOf(NonExistencePredicate.SchemaHashMatches.class);
    }

    @Test
    @DisplayName("eventType is an alias for schemaHash")
    void eventTypeAlias() {
        NonExistencePredicate p = PredicateParser.parse("eventType=" + HEX_A);
        assertThat(p).isInstanceOf(NonExistencePredicate.SchemaHashMatches.class);
    }

    @Test
    @DisplayName("intendedAfter parses to IntendedAfterContains")
    void intendedAfter() {
        NonExistencePredicate p = PredicateParser.parse("intendedAfter=" + HEX_A);
        assertThat(p).isInstanceOf(NonExistencePredicate.IntendedAfterContains.class);
    }

    @Test
    @DisplayName("signedBy parses to SignedBy")
    void signedBy() {
        NonExistencePredicate p = PredicateParser.parse("signedBy=" + HEX_A);
        assertThat(p).isInstanceOf(NonExistencePredicate.SignedBy.class);
    }

    @Test
    @DisplayName("payload accepts arbitrary-length hex (no 32-byte requirement)")
    void payloadAtom() {
        NonExistencePredicate p = PredicateParser.parse("payload=deadbeef");
        assertThat(p).isInstanceOf(NonExistencePredicate.PayloadContainsPattern.class);
    }

    @Test
    @DisplayName("AND composition produces an And node")
    void andComposition() {
        NonExistencePredicate p =
                PredicateParser.parse("schemaHash=" + HEX_A + " AND signedBy=" + HEX_B);
        assertThat(p).isInstanceOf(NonExistencePredicate.And.class);
        NonExistencePredicate.And a = (NonExistencePredicate.And) p;
        assertThat(a.predicates()).hasSize(2);
    }

    @Test
    @DisplayName("OR composition produces an Or node")
    void orComposition() {
        NonExistencePredicate p =
                PredicateParser.parse("schemaHash=" + HEX_A + " OR schemaHash=" + HEX_B);
        assertThat(p).isInstanceOf(NonExistencePredicate.Or.class);
    }

    @Test
    @DisplayName("AND binds tighter than OR")
    void andBindsTighterThanOr() {
        // a AND b OR c → Or(And(a, b), c)
        NonExistencePredicate p =
                PredicateParser.parse(
                        "schemaHash="
                                + HEX_A
                                + " AND signedBy="
                                + HEX_B
                                + " OR intendedAfter="
                                + HEX_C);
        assertThat(p).isInstanceOf(NonExistencePredicate.Or.class);
        NonExistencePredicate.Or or = (NonExistencePredicate.Or) p;
        assertThat(or.predicates()).hasSize(2);
        assertThat(or.predicates().get(0)).isInstanceOf(NonExistencePredicate.And.class);
        assertThat(or.predicates().get(1))
                .isInstanceOf(NonExistencePredicate.IntendedAfterContains.class);
    }

    @Test
    @DisplayName("multiple AND atoms collapse into a single And node")
    void multipleAnd() {
        NonExistencePredicate p =
                PredicateParser.parse(
                        "schemaHash="
                                + HEX_A
                                + " AND signedBy="
                                + HEX_B
                                + " AND intendedAfter="
                                + HEX_C);
        assertThat(p).isInstanceOf(NonExistencePredicate.And.class);
        assertThat(((NonExistencePredicate.And) p).predicates()).hasSize(3);
    }

    @Test
    @DisplayName("empty / blank / null expressions are rejected")
    void emptyRejected() {
        assertThatThrownBy(() -> PredicateParser.parse(""))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> PredicateParser.parse("   "))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> PredicateParser.parse(null))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("missing '=' in atom is rejected with a useful message")
    void missingEquals() {
        assertThatThrownBy(() -> PredicateParser.parse("schemaHash" + HEX_A))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("missing '='");
    }

    @Test
    @DisplayName("unknown atom key is rejected")
    void unknownKey() {
        assertThatThrownBy(() -> PredicateParser.parse("foo=" + HEX_A))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("unknown atom key");
    }

    @Test
    @DisplayName("non-32-byte hash for keyed primitives is rejected")
    void wrongLengthHash() {
        assertThatThrownBy(() -> PredicateParser.parse("schemaHash=deadbeef"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("32 bytes");
    }

    @Test
    @DisplayName("dangling AND / OR is rejected")
    void danglingOperator() {
        assertThatThrownBy(() -> PredicateParser.parse("schemaHash=" + HEX_A + " AND"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> PredicateParser.parse("AND schemaHash=" + HEX_A))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> PredicateParser.parse("schemaHash=" + HEX_A + " OR"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> PredicateParser.parse("OR schemaHash=" + HEX_A))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("invalid hex is rejected")
    void badHex() {
        assertThatThrownBy(() -> PredicateParser.parse("schemaHash=zzzz"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("missing AND/OR between atoms is rejected")
    void missingOperator() {
        assertThatThrownBy(
                        () -> PredicateParser.parse("schemaHash=" + HEX_A + " schemaHash=" + HEX_B))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
