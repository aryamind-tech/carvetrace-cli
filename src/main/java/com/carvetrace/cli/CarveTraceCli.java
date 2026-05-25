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
package com.carvetrace.cli;

import com.carvetrace.cli.spi.CarveSubcommand;
import java.util.ServiceLoader;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Spec;

@Command(
        name = "carvetrace",
        mixinStandardHelpOptions = true,
        versionProvider = CarveTraceCli.VersionProvider.class,
        description = "CarveTrace operator CLI — retention, evidence, key, lifecycle.")
public final class CarveTraceCli implements Runnable {

    static final String VERSION = "carvetrace-cli v0.1.0";

    @Spec CommandSpec spec;

    @Override
    public void run() {
        spec.commandLine().usage(spec.commandLine().getOut());
    }

    public static void main(String[] args) {
        warnIfDeprecatedAlias(args);
        System.exit(buildCommandLine().execute(args));
    }

    /**
     * CARVETRACE.V04.REBRAND Phase 3 — differentiated deprecation warnings for the historical CLI
     * verbs accepted as aliases. Surfaces a per-alias message so customers know whether they're
     * using the v0.3 original name (sunset 2027-01-01) or the v0.3-intermediate name (deprecated in
     * v0.4).
     *
     * <p>Operator decision : aliases live in the picocli {@code @Command(aliases = {...})} array on
     * each subcommand ; the differentiated WARN lives here, before parse dispatch, because
     * picocli's parse-result API doesn't preserve which alias was typed (it normalises to the
     * primary name).
     */
    static void warnIfDeprecatedAlias(String[] args) {
        if (args.length == 0) {
            return;
        }
        String verb = args[0];
        switch (verb) {
            case "report" ->
                    // 'report' has been an alias since v0.3-intermediate. As of the
                    // TD-RECONCILE-REPORT-GHOST cleanup the canonical name is
                    // 'chain-audit-report' (truth-telling: the command is a chain-only audit,
                    // not a reconciliation against an external source).
                    System.err.println(
                            "WARNING: 'report' is deprecated since v0.4. Use 'chain-audit-report'"
                                    + " instead. This alias will be removed in v0.5 (Sunset:"
                                    + " 2027-01-01).");
            case "reconcile-report" ->
                    // 'reconcile-report' was the v0.4 primary verb up to the TD-RECONCILE-
                    // REPORT-GHOST cleanup. Renamed to 'chain-audit-report' because the verb
                    // name + description promised external-source comparison the command never
                    // performed. Longer sunset (2027-07-01) than 'report' because this was the
                    // primary verb until the rename.
                    System.err.println(
                            "WARNING: 'reconcile-report' is deprecated. Use 'chain-audit-report'"
                                    + " instead — the command is a chain-only audit, not a"
                                    + " reconciliation against an external source. This alias"
                                    + " will be removed (Sunset: 2027-07-01).");
            case "article-12-coverage" ->
                    // 'article-12-coverage' is an alias on coverage-report (the new v0.4 AI
                    // Act evidence coverage command). Semantically correct destination.
                    System.err.println(
                            "WARNING: 'article-12-coverage' is deprecated since v0.3 intermediate."
                                    + " Use 'coverage-report' instead. Removed in v0.5 (Sunset:"
                                    + " 2027-01-01).");
            case "ai-act-report" ->
                    System.err.println(
                            "WARNING: 'ai-act-report' is deprecated since v0.4."
                                    + " Use 'decision-audit-report' instead."
                                    + " This alias will be removed in v0.5 (Sunset: 2027-01-01).");
            case "annex-iv-supplement" ->
                    System.err.println(
                            "WARNING: 'annex-iv-supplement' is deprecated since v0.3 intermediate."
                                    + " Use 'decision-audit-report' instead. Removed in v0.5"
                                    + " (Sunset: 2027-01-01).");
            default -> {
                /* current name or unknown verb — no warning */
            }
        }
    }

    public static CommandLine buildCommandLine() {
        CommandLine cmd = new CommandLine(new CarveTraceCli());
        ServiceLoader.load(CarveSubcommand.class).forEach(sub -> cmd.addSubcommand(sub.command()));
        return cmd;
    }

    static final class VersionProvider implements CommandLine.IVersionProvider {
        @Override
        public String[] getVersion() {
            return new String[] {VERSION};
        }
    }
}
