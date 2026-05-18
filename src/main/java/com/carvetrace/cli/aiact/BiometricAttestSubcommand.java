/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import com.carvetrace.cli.spi.CarveSubcommand;

/** ServiceLoader entry point for {@code carvetrace biometric-attest} (Article 12.4 emission). */
public final class BiometricAttestSubcommand implements CarveSubcommand {
    @Override
    public Object command() {
        return new BiometricAttestCommand();
    }
}
