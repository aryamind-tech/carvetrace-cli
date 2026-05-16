# Contributing

This is a placeholder. Detailed contribution guidelines (sign-off, branch
naming, review expectations, release process) will follow once the
project is past its initial bootstrap.

For now, the only hard requirement is that the build, format, and lint
checks pass before a PR can merge. CI runs the same commands documented
below.

## Prerequisites

  - JDK 21 (Temurin recommended)
  - Maven 3.9+

## Build

    mvn clean verify

Compiles all modules, runs unit and integration tests, and runs the
quality checks bound to the `verify` phase (spotless, checkstyle).

## Format

Code style is enforced by [spotless](https://github.com/diffplug/spotless)
with [google-java-format](https://github.com/google/google-java-format)
in AOSP style (4-space indent, 100-char line target).

Re-format before committing:

    mvn spotless:apply

Verify without modifying files (this is what CI runs):

    mvn spotless:check

## Lint

A minimal [checkstyle](https://checkstyle.org/) ruleset
(`carvetrace-checkstyle.xml`, shared verbatim across all five Carvetrace repos)
catches the few things google-java-format cannot: star imports, unused
imports, and overlong lines (>120 characters).

    mvn checkstyle:check

## CI

Every push and pull request runs:

    mvn spotless:check checkstyle:check clean verify

PRs cannot merge until this command passes.
