/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 *
 * This file is part of Onde commercial software.
 * Use is governed by the proprietary license at the repository root
 * (see LICENSE file). Commercial license terms apply.
 *
 * Unauthorized copying, distribution, modification, or use of this
 * file, via any medium, is strictly prohibited.
 */
package io.carvetrace.cli;

import io.carvetrace.cli.spi.CarveSubcommand;
import java.util.ServiceLoader;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Spec;

@Command(
        name = "onde",
        mixinStandardHelpOptions = true,
        versionProvider = CarveTraceCli.VersionProvider.class,
        description = "Onde operator CLI — tag, trust, migrate, lifecycle, witness.")
public final class CarveTraceCli implements Runnable {

    static final String VERSION = "onde-cli v0.1.0 — no commands implemented yet";

    @Spec CommandSpec spec;

    @Override
    public void run() {
        spec.commandLine().usage(spec.commandLine().getOut());
    }

    public static void main(String[] args) {
        System.exit(buildCommandLine().execute(args));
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
