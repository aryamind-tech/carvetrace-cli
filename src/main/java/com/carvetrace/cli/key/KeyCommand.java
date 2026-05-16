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
package com.carvetrace.cli.key;

import com.carvetrace.protocol.crypto.KeyFingerprint;
import com.carvetrace.sdk.pkcs11.Pkcs11EventSigner;
import com.carvetrace.sdk.pkcs11.Pkcs11Exception;
import com.carvetrace.sdk.pkcs11.Pkcs11KeyGenerator;
import java.io.PrintWriter;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.Base64;
import java.util.HexFormat;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParentCommand;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace key} — operator-facing commands for hardware-backed key management (D52, prompt
 * 09.16). Two subcommands at v0.1.0:
 *
 * <ul>
 *   <li>{@code gen --pkcs11 --library=... --slot=... --alias=... [--pin-env=...]} — generate a
 *       fresh ECDSA P-256 keypair on the HSM. The private scalar never leaves the token; the public
 *       key (PEM) and 32-byte SHA-256 fingerprint are printed to stdout for downstream registration
 *       with a Witness or trust store.
 *   <li>{@code info --pkcs11 --library=... --slot=... --alias=... [--pin-env=...]} — re-read an
 *       existing alias and print the public key + fingerprint. Useful for provisioning workflows
 *       that need to register the key from a workstation that doesn't keep a local copy of the
 *       public key file.
 * </ul>
 *
 * <p>The PIN is sourced from an environment variable named on the command line (default {@code
 * CARVETRACE_PKCS11_PIN}). It is NEVER accepted on the command line so it cannot leak into shell
 * history, syslog, or process listings.
 */
@Command(
        name = "key",
        description = "HSM-backed key management (D52 / prompt 09.16): gen, info.",
        subcommands = {KeyCommand.Gen.class, KeyCommand.Info.class},
        mixinStandardHelpOptions = true)
public final class KeyCommand implements Runnable {

    @Spec CommandLine.Model.CommandSpec spec;

    @Override
    public void run() {
        spec.commandLine().usage(spec.commandLine().getOut());
    }

    // ------------------------------------------------------------------------
    // gen
    // ------------------------------------------------------------------------

    @Command(
            name = "gen",
            description =
                    "Generate a new ECDSA P-256 keypair on a PKCS#11 token. The private key never"
                            + " leaves the HSM; the public key + fingerprint are printed for"
                            + " trust-store registration.",
            mixinStandardHelpOptions = true)
    static final class Gen implements Callable<Integer> {

        @ParentCommand KeyCommand parent;

        @Option(
                names = "--pkcs11",
                description =
                        "Generate on a PKCS#11 token (the only key-source supported at v0.1.0;"
                                + " kept as an explicit flag so future --tpm / --secure-enclave"
                                + " options remain back-compatible).",
                defaultValue = "true")
        boolean usePkcs11;

        @Option(
                names = "--library",
                required = true,
                description =
                        "Absolute path to the vendor PKCS#11 library (e.g."
                                + " /usr/lib/softhsm/libsofthsm2.so,"
                                + " /usr/lib/libCloudHsmPkcs11.so).")
        Path library;

        @Option(names = "--slot", description = "PKCS#11 slot id (default 0).", defaultValue = "0")
        int slot;

        @Option(
                names = "--alias",
                required = true,
                description =
                        "CKA_LABEL to apply to the new private + public key objects on the"
                                + " token. Must not already exist; the command refuses to"
                                + " overwrite.")
        String alias;

        @Option(
                names = "--pin-env",
                description = "Env var holding the user PIN (default CARVETRACE_PKCS11_PIN).",
                defaultValue = "CARVETRACE_PKCS11_PIN")
        String pinEnv;

        @Override
        public Integer call() {
            PrintWriter out = parent.spec.commandLine().getOut();
            PrintWriter err = parent.spec.commandLine().getErr();
            char[] pin = readPin(pinEnv, err);
            if (pin == null) {
                return 2;
            }
            try {
                Pkcs11KeyGenerator.Result result =
                        Pkcs11KeyGenerator.generate(library, slot, pin, alias);
                printPublicKeyAndFingerprint(out, result.keyAlias(), result.publicKey());
                return 0;
            } catch (Pkcs11Exception e) {
                err.println("error: " + e.getMessage());
                return 1;
            }
        }
    }

    // ------------------------------------------------------------------------
    // info
    // ------------------------------------------------------------------------

    @Command(
            name = "info",
            description =
                    "Print the public key + fingerprint for an existing PKCS#11 alias. The token"
                            + " must store a certificate alongside the key (carvetracegen does that"
                            + " automatically); without a cert there is no public key to read.",
            mixinStandardHelpOptions = true)
    static final class Info implements Callable<Integer> {

        @ParentCommand KeyCommand parent;

        @Option(names = "--pkcs11", defaultValue = "true", description = "PKCS#11-backed key.")
        boolean usePkcs11;

        @Option(
                names = "--library",
                required = true,
                description = "Absolute path to the vendor PKCS#11 library.")
        Path library;

        @Option(names = "--slot", defaultValue = "0", description = "PKCS#11 slot id (default 0).")
        int slot;

        @Option(
                names = "--alias",
                required = true,
                description = "CKA_LABEL of the existing private-key object.")
        String alias;

        @Option(
                names = "--pin-env",
                defaultValue = "CARVETRACE_PKCS11_PIN",
                description = "Env var holding the user PIN (default CARVETRACE_PKCS11_PIN).")
        String pinEnv;

        @Override
        public Integer call() {
            PrintWriter out = parent.spec.commandLine().getOut();
            PrintWriter err = parent.spec.commandLine().getErr();
            char[] pin = readPin(pinEnv, err);
            if (pin == null) {
                return 2;
            }
            try {
                Pkcs11EventSigner signer = Pkcs11EventSigner.forSlot(library, slot, pin, alias);
                PublicKey pub = signer.publicKey();
                if (pub == null) {
                    err.println(
                            "error: alias '"
                                    + alias
                                    + "' on slot "
                                    + slot
                                    + " has no associated public key — the token must store a"
                                    + " certificate (created automatically by `carvetrace key gen"
                                    + " --pkcs11`).");
                    return 1;
                }
                printPublicKeyAndFingerprint(out, signer.keyAlias(), pub);
                return 0;
            } catch (Pkcs11Exception e) {
                err.println("error: " + e.getMessage());
                return 1;
            }
        }
    }

    // ------------------------------------------------------------------------
    // helpers
    // ------------------------------------------------------------------------

    /**
     * Resolve the PIN from the named env var. Returns {@code null} (and emits an error) if the env
     * var is unset or empty — the caller should propagate exit code 2 in that case.
     */
    private static char[] readPin(String pinEnv, PrintWriter err) {
        String pin = System.getenv(pinEnv);
        if (pin == null || pin.isEmpty()) {
            err.println(
                    "error: env var "
                            + pinEnv
                            + " is unset or empty — set it before running this command (e.g."
                            + " `export "
                            + pinEnv
                            + "=...`).");
            return null;
        }
        return pin.toCharArray();
    }

    /**
     * Print the public key in PEM form and the 32-byte SHA-256 fingerprint (hex) to {@code out}.
     * The format is stable so downstream automation can parse it.
     */
    private static void printPublicKeyAndFingerprint(PrintWriter out, String alias, PublicKey pub) {
        byte[] fingerprint = KeyFingerprint.fingerprint(pub);
        HexFormat hex = HexFormat.of();
        out.println("alias=" + alias);
        out.println("fingerprint=" + hex.formatHex(fingerprint));
        out.println("public_key_pem=");
        out.println("-----BEGIN PUBLIC KEY-----");
        String b64 = Base64.getEncoder().encodeToString(pub.getEncoded());
        for (int i = 0; i < b64.length(); i += 64) {
            out.println(b64.substring(i, Math.min(i + 64, b64.length())));
        }
        out.println("-----END PUBLIC KEY-----");
        out.flush();
    }
}
