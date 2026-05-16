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

import com.carvetrace.verify.nonexistence.NonExistencePredicate;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

/**
 * Tiny predicate-DSL parser for {@code carvetrace non-existence verify --predicate "<expr>"}
 * (D51.5).
 *
 * <p>Grammar (intentionally small — a full parser-combinator would invite scope creep; if customer
 * queries demand more, a structured JSON predicate file becomes the right answer):
 *
 * <pre>
 *   expr   := orExpr
 *   orExpr := andExpr ( "OR" andExpr )*
 *   andExpr:= atom ( "AND" atom )*
 *   atom   := KEY "=" HEX
 *   KEY    := "eventType" | "schemaHash" | "intendedAfter" | "signedBy" | "payload"
 *   HEX    := lowercase or uppercase hex string
 * </pre>
 *
 * <p>{@code AND} binds tighter than {@code OR} (classical boolean precedence). No parentheses, no
 * NOT — negation is the proof's PASS/FAIL semantics. {@code AND} and {@code OR} MUST be uppercase
 * to disambiguate them from hex literals (which are lowercase by convention) and from any future
 * field name.
 *
 * <p>{@code eventType} and {@code schemaHash} are aliases: both produce a {@link
 * NonExistencePredicate.SchemaHashMatches} primitive — see D51.2 on why the two collapse.
 *
 * <p>For {@code payload=<hex>}, the value is the literal byte sequence to search for inside the
 * event payload (no encoding, no length prefix). For all other keys the value is a 32-byte SHA-256
 * hash encoded as 64 hex characters.
 */
public final class PredicateParser {

    private PredicateParser() {}

    /**
     * Parse {@code expr} into a {@link NonExistencePredicate}. Throws {@link
     * IllegalArgumentException} with a human-readable message on any syntactic or semantic error.
     */
    public static NonExistencePredicate parse(String expr) {
        if (expr == null || expr.isBlank()) {
            throw new IllegalArgumentException("predicate expression must not be empty");
        }
        // Tokenize: split on whitespace, preserving the AND/OR/atom structure.
        String[] raw = expr.trim().split("\\s+");
        List<String> tokens = new ArrayList<>();
        for (String r : raw) {
            if (!r.isEmpty()) tokens.add(r);
        }
        if (tokens.isEmpty()) {
            throw new IllegalArgumentException("predicate expression must not be empty");
        }
        return parseOr(tokens);
    }

    /** Parse a sequence of AND-clauses joined by {@code OR}. */
    private static NonExistencePredicate parseOr(List<String> tokens) {
        List<NonExistencePredicate> orChildren = new ArrayList<>();
        List<String> current = new ArrayList<>();
        for (String tok : tokens) {
            if ("OR".equals(tok)) {
                if (current.isEmpty()) {
                    throw new IllegalArgumentException(
                            "predicate: OR cannot appear without a left-hand operand");
                }
                orChildren.add(parseAnd(current));
                current = new ArrayList<>();
            } else {
                current.add(tok);
            }
        }
        if (current.isEmpty()) {
            throw new IllegalArgumentException(
                    "predicate: OR cannot appear without a right-hand operand");
        }
        orChildren.add(parseAnd(current));
        if (orChildren.size() == 1) {
            return orChildren.get(0);
        }
        return new NonExistencePredicate.Or(orChildren);
    }

    /** Parse a sequence of atoms joined by {@code AND}. */
    private static NonExistencePredicate parseAnd(List<String> tokens) {
        List<NonExistencePredicate> andChildren = new ArrayList<>();
        boolean expectAtom = true;
        for (String tok : tokens) {
            if ("AND".equals(tok)) {
                if (expectAtom) {
                    throw new IllegalArgumentException(
                            "predicate: AND cannot appear without a left-hand operand");
                }
                expectAtom = true;
            } else {
                if (!expectAtom) {
                    throw new IllegalArgumentException(
                            "predicate: missing AND/OR keyword between atoms near '" + tok + "'");
                }
                andChildren.add(parseAtom(tok));
                expectAtom = false;
            }
        }
        if (expectAtom) {
            throw new IllegalArgumentException(
                    "predicate: AND cannot appear without a right-hand operand");
        }
        if (andChildren.size() == 1) {
            return andChildren.get(0);
        }
        return new NonExistencePredicate.And(andChildren);
    }

    /** Parse a single {@code key=<hex>} atom. */
    private static NonExistencePredicate parseAtom(String tok) {
        int eq = tok.indexOf('=');
        if (eq < 0) {
            throw new IllegalArgumentException(
                    "predicate: atom missing '=' (expected key=<hex>): '" + tok + "'");
        }
        String key = tok.substring(0, eq);
        String value = tok.substring(eq + 1);
        if (value.isEmpty()) {
            throw new IllegalArgumentException("predicate: atom '" + tok + "' missing hex value");
        }
        byte[] bytes;
        try {
            bytes = HexFormat.of().parseHex(value.toLowerCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(
                    "predicate: atom '" + tok + "' value is not valid hex");
        }
        return switch (key) {
            case "eventType", "schemaHash" -> {
                require32(bytes, key);
                yield new NonExistencePredicate.SchemaHashMatches(bytes);
            }
            case "intendedAfter" -> {
                require32(bytes, key);
                yield new NonExistencePredicate.IntendedAfterContains(bytes);
            }
            case "signedBy" -> {
                require32(bytes, key);
                yield new NonExistencePredicate.SignedBy(bytes);
            }
            case "payload" -> {
                if (bytes.length == 0) {
                    throw new IllegalArgumentException(
                            "predicate: payload value must be non-empty hex");
                }
                yield new NonExistencePredicate.PayloadContainsPattern(bytes);
            }
            default ->
                    throw new IllegalArgumentException(
                            "predicate: unknown atom key '"
                                    + key
                                    + "' (expected one of:"
                                    + " eventType, schemaHash, intendedAfter, signedBy,"
                                    + " payload)");
        };
    }

    private static void require32(byte[] bytes, String key) {
        if (bytes.length != 32) {
            throw new IllegalArgumentException(
                    "predicate: '"
                            + key
                            + "' value must be exactly 32 bytes (64 hex chars), got "
                            + bytes.length);
        }
    }
}
