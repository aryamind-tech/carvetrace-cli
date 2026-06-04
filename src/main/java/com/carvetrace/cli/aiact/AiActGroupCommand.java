/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import com.carvetrace.cli.annexiv.AiDecisionAuditReportCommand;
import picocli.CommandLine.Command;
import picocli.CommandLine.HelpCommand;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Spec;

/**
 * CARVETRACE.CLI.AI_ACT_INTEGRATION — {@code carvetrace ai-act} group command.
 *
 * <p>Groups all Article 12 / Annex IV sub-commands under a single namespace for compliance-officer
 * discoverability. Each sub-command remains available at the top level (e.g. {@code carvetrace
 * model-register}) as a backward-compat alias for the existing CLI surface.
 *
 * <h2>Examples</h2>
 *
 * <pre>{@code
 * # Generate a monthly Annex IV supplement
 * carvetrace ai-act report --range 2026-04-01..2026-04-30 --format pdf
 *
 * # Audit Article 12 obligations (12.2(a) operator + 12.4 biometric for now)
 * carvetrace ai-act audit --article 12.2a --session-started s.pb --session-ended e.pb
 *
 * # Register a new model going to production
 * carvetrace ai-act model-register \
 *     --carve-data /var/lib/carvetrace/payments \
 *     --signing-key /etc/carvetrace/keys/producer.pem \
 *     --model-id credit-scoring-v3 \
 *     --version 3.0.1 \
 *     --version-hash a3f5...
 * }</pre>
 */
@Command(
        name = "audit",
        aliases = {"ai-act"},
        description =
                "Evidence-coverage auditing : capability verdicts, audit-trail reports, model"
                        + " registration, dataset reference, bias monitoring, operator-session"
                        + " audit, biometric audit, model-provenance audit, oversight audit.",
        mixinStandardHelpOptions = true,
        subcommands = {
            HelpCommand.class,
            AiDecisionAuditReportCommand.class,
            ModelRegisterCommand.class,
            DatasetReferenceCommand.class,
            BiasAttestCommand.class,
            OperatorAuditCommand.class,
            BiometricAuditCommand.class,
            ModelCoverageAuditCommand.class,
            KeyCompromiseAuditCommand.class,
            AiActAuditCommand.class,
        })
public final class AiActGroupCommand implements Runnable {

    @Spec CommandSpec spec;

    @Override
    public void run() {
        spec.commandLine().usage(spec.commandLine().getOut());
    }
}
