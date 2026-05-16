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
