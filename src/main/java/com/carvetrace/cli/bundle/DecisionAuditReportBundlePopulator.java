/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.bundle;

import java.security.PrivateKey;

/**
 * CARVETRACE.V04.BUNDLE_EXPORT Phase 4a — placeholder for the decision-audit-report flavour of
 * {@link ReportBundlePopulator}.
 *
 * <p><b>v0.4 scope decision</b> : decision-audit bundle is deferred to v0.5. The {@link
 * com.carvetrace.cli.annexiv.AiDecisionAuditReportCommand} contains ~720 lines with substantial
 * inline aggregation (HumanOversightStatistics, BiometricMatchStatistics,
 * OperatorActivityStatistics, sessionsByOperatorType, distinctMatcherHashes, biasObservations,
 * tamperingObservations …) that would need extraction into a shared service to fuel a populator
 * without duplicating the aggregation logic. That extraction is a ~3h refactor that pushes Phase 4a
 * beyond its 10-15h budget. The {@code decision-audit-report --format bundle} flag returns a clear
 * error pointing operators at {@code coverage-report --format bundle} for v0.4 and noting v0.5 as
 * the planned closure.
 */
public final class DecisionAuditReportBundlePopulator implements ReportBundlePopulator {

    public static final String DEFERRAL_MESSAGE =
            "decision-audit-report --format bundle is deferred to v0.5.\n"
                    + "\n"
                    + "Reason : the decision-audit-report command's aggregation pipeline (per-model\n"
                    + "and per-dataset stats, biometric / oversight / operator activity rollups,\n"
                    + "bias and tampering observations) would need extraction into a shared service\n"
                    + "to fuel a bundle populator without duplicating ~600 lines of aggregation logic.\n"
                    + "That refactor is scheduled for v0.5 paired with the bundle privacy wrapper\n"
                    + "work (TD-012).\n"
                    + "\n"
                    + "Workaround : use coverage-report --format bundle for v0.4 evidence bundles. The\n"
                    + "rendered report inside the bundle includes Article 12 + Annex IV mappings via\n"
                    + "framework_mappings_present in the manifest. For deeper Annex IV statistics,\n"
                    + "export individual decision-audit reports (--format pdf / --format json) outside\n"
                    + "the bundle.\n";

    @Override
    public PopulatedReport populate(BundleSpec spec, PrivateKey privateKey, byte[] fingerprint) {
        throw new UnsupportedOperationException(DEFERRAL_MESSAGE);
    }
}
