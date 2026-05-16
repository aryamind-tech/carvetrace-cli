/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile;

/**
 * Verdict from {@code carvetrace reconcile}. Sealed: every concrete result maps to a specific CLI
 * exit code per the RECONCILE.SHIP spec.
 *
 * <ul>
 *   <li>{@link Passed} → exit 0
 *   <li>{@link PassedWithGaps} → exit 1
 *   <li>{@link Tampered} → exit 2
 *   <li>{@link Error} → exit 3
 * </ul>
 */
public sealed interface ReconcileResult {

    int exitCode();

    String verdict();

    record Passed() implements ReconcileResult {
        @Override
        public int exitCode() {
            return 0;
        }

        @Override
        public String verdict() {
            return "RECONCILIATION_PASSED";
        }
    }

    record PassedWithGaps(int gapCount) implements ReconcileResult {
        @Override
        public int exitCode() {
            return 1;
        }

        @Override
        public String verdict() {
            return "RECONCILIATION_PASSED_WITH_" + gapCount + "_GAPS";
        }
    }

    record Tampered(int tamperCount) implements ReconcileResult {
        @Override
        public int exitCode() {
            return 2;
        }

        @Override
        public String verdict() {
            return "TAMPERING_DETECTED_" + tamperCount + "_CASES";
        }
    }

    record Error(String message) implements ReconcileResult {
        @Override
        public int exitCode() {
            return 3;
        }

        @Override
        public String verdict() {
            return "RECONCILIATION_ERROR: " + message;
        }
    }
}
