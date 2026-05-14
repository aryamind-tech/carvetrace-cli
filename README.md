# Onde CLI

Operator command-line tooling for Onde Witness and Onde Store deployments. Tag, trust,
migrate, rotate keys, run lifecycle commands, and produce Witness proofs from a Store cluster
— all from a single binary.

## Quickstart

After building locally:

```bash
mvn -DskipTests package
./target/onde --help
```

`mvn package` produces a single executable file at `target/onde` — a fat jar with a small
POSIX shell stub prepended so it runs directly on Linux and macOS. On Windows, run it as
`java -jar target/onde`.

> **Distribution.** Per [`STRATEGY_DECISIONS.md`](https://github.com/aryamind-tech/onde/blob/main/STRATEGY_DECISIONS.md),
> Onde CLI is proprietary commercial tooling bundled with Witness / Store engagements. The
> binary is delivered to paying customers via signed direct delivery (private container
> registry or signed tar archive). The public GitHub repo exists for SCM and customer
> reference; it is not the official distribution channel.

## Installation

`onde-cli` is proprietary software shipped to licensed customers through three channels
(per Onde technical spec §10.2.1 / D55). Pick the channel that matches your deployment
profile; D55.2 records the recommended channel per customer profile.

### Container-embedded (recommended for cluster operators)

If you run Onde Witness or Onde Store via the official container images, `onde-cli` is
already included at `/opt/onde/bin/onde-cli.jar`:

```bash
kubectl exec my-onde-witness -- java -jar /opt/onde/bin/onde-cli.jar verify proof.ctp
```

No separate installation. This is the path of least friction when shell access to the
running container is available.

### Standalone jar (recommended for audit workstations and air-gapped sites)

Your delivery package includes `cli/onde-cli-{version}.jar` plus a detached PGP signature.
Verify the signature against the Aryamind release key before installing — anti-fraud
evidence infrastructure customers should verify their tooling integrity (D55.3):

```bash
gpg --verify cli/onde-cli-0.1.0.jar.asc cli/onde-cli-0.1.0.jar
sudo mkdir -p /usr/local/lib/onde
sudo cp cli/onde-cli-0.1.0.jar /usr/local/lib/onde/onde-cli.jar
sudo tee /usr/local/bin/onde > /dev/null <<'EOF'
#!/usr/bin/env bash
exec java -jar /usr/local/lib/onde/onde-cli.jar "$@"
EOF
sudo chmod +x /usr/local/bin/onde
onde --version
```

The Aryamind release key fingerprint and import instructions are in the delivery package's
`SIGNING_KEY.txt` (see also Onde technical spec §10.4).

Suitable for audit workstations, jump / bastion hosts, multi-region operators, and
air-gapped environments where shell access to the running container is intentionally
restricted.

### Customer-internal Maven (advanced)

If your organisation operates a private Maven repository (Nexus, Artifactory, GitHub
Packages with authentication), you may publish `onde-cli` internally from the artefacts in
your delivery package. Aryamind does not manage this; consult your internal Maven
repository administrator.

> **Not Maven Central.** `onde-cli` is NOT published to Maven Central — the §10.3
> "no Maven Central for proprietary artefacts" rule applies. The open-source `onde-verify`
> CLI is published to Maven Central separately for verification of `.ctp` files; it is the
> open counterpart to operator-side `onde-cli`.

## What this is

`onde-cli` is operator tooling — the commands an SRE or DBA runs while operating an Onde
Witness or Onde Store deployment. Its commands span every operational concern:

- **Tagging** — name a position in a producer's log so it can be cited later in audit reports
- **Trust** — out-of-band cross-organisation contact cards (post-MVP via Onde Connect)
- **Migrate** — move a producer's authoritative shard between Store nodes
- **Lifecycle** — operator control of the local node (start, join, status, snapshot, replay)
- **Witness wrapper** — produce `.ctp` proofs from a Store cluster's chain
- **Key rotation** — rotate a producer's signing key with proof of continuity

Subcommands are discovered at runtime via Java `ServiceLoader`, so customer-specific
extensions can be packaged as additional jars on the classpath without forking the CLI.

This is **not** the open-source verification CLI — that lives in
[`onde-verify`](https://github.com/aryamind-tech/onde-verify) (Apache 2.0) and ships as
`target/onde-verify-0.1.0-SNAPSHOT-cli.jar`. End users verifying `.ctp` files use that CLI;
operators running Onde infrastructure use this one.

## Status

- **Version**: `0.1.0-SNAPSHOT`. Scaffold + first subcommands landed; the full surface above
  is delivered incrementally on customer demand.
- **License**: Proprietary commercial. Source available to paying customers under NDA.
  Distribution: private direct delivery — see
  [`STRATEGY_DECISIONS.md`](https://github.com/aryamind-tech/onde/blob/main/STRATEGY_DECISIONS.md).
- **Coordinates** (for the implementation, not redistribution): `io.carvetrace:onde-cli:0.1.0-SNAPSHOT`.

## Planned subcommands

These are sketched in the Onde technical spec (T33 §22.3 and T27 §18.2) and are added one at
a time as customer engagements drive the prioritisation. The signatures below are the target
shape; not all are implemented yet:

```sh
# Tagging — name a position in a log so it can be cited later
onde tag create   --log=payments --at=a3f9c2d --name=2026-Q1-close
onde tag list     --log=payments

# Trust — out-of-band cross-organisation contact cards (T27, post-MVP via Onde Connect)
onde trust add    payment-processor.onde
onde trust list
onde trust revoke acme

# Migrate — move a producer's authoritative shard between nodes
onde migrate      --producer=payment-service --to=node-3

# Lifecycle — operator control of the local node
onde start        --data-dir=/var/onde --port=7000
onde join         --backup=node2:7001
onde status
onde snapshot     --id=snap-001
onde replay       --log=payments --from=a3f9c2d

# Witness wrapper — produce offline cryptographic proofs from a Store cluster
onde witness      --log=payments --from=2026-01-01 --output=proof.ctp

# Key rotation
onde rotate-key   --producer=payment-service --new-key=new.pem

# Comparison — compare two .ctp streams (delegates to onde-verify)
onde compare      --source=src.ctp --target=tgt.ctp --report=report.json
```

## Evidence package bundling

For investigations, audits, or legal handoffs that need to convey multiple `.ctp`
proofs as a single forensic-grade artefact with chain-of-custody metadata,
`onde evidence-package` bundles the proofs into a flat ZIP:

```sh
onde evidence-package \
    --output investigation_2026_q1.zip \
    --proofs claim_jan.ctp,claim_feb.ctp,claim_mar.ctp \
    --case-reference INV-2026-0042 \
    --custodian "Acme Corp Internal Audit" \
    --include-public-keys
```

Output layout (deliberately a flat ZIP, never an opaque container — the original
`.ctp` files must always be extractable and independently verifiable with the open
[`onde-verify`](https://github.com/aryamind-tech/onde-verify) tool):

```
manifest.json                  chain-of-custody metadata (case ref, custodian, per-file hashes)
chain_of_custody.txt           same content as manifest.json, human-readable
evidence_summary.html          combined HTML evidence summary across all proofs
evidence_summary.pdf           same content as PDF
verify_instructions.md         step-by-step recipe for an independent verifier
proofs/<basename>.ctp          each input .ctp file, byte-identical to input
public_keys/<fingerprint>.pem  extracted producer keys (when --include-public-keys)
manifest.sig                   optional ECDSA signature of manifest.json (see below)
```

Optional **custodian signing** — when supplied, signs `manifest.json` with the
custodian's key (software via `--custodian-signing-key=<pkcs8.pem>` or hardware via
`--pkcs11-library` + `--pkcs11-slot` + `--pkcs11-alias` + `--pin-env`, wired through
the D52 `Pkcs11EventSigner`). The two flags are mutually exclusive.

Verification by an independent party (no Onde infrastructure required):

```sh
unzip investigation_2026_q1.zip -d evidence/
cd evidence/
for f in proofs/*.ctp; do onde-verify "$f"; done
# optional: verify the manifest signature
openssl dgst -sha256 -verify <custodian.pub.pem> -signature manifest.sig manifest.json
```

## Documentation

The Witness operator guide is consolidated in
[`onde-witness/docs/configuration.md`](https://github.com/aryamind-tech/onde-witness/blob/main/docs/configuration.md).
Store deployment + operations runbook docs land in `onde-store/docs/` per prompts 08.02
and 08.03.

## License

Proprietary commercial — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE) (under finalisation
per prompt 09.03).

---

## For module maintainers

### Build

```bash
( cd ../onde-protocol         && mvn -DskipTests install )
( cd ../onde-verify           && mvn -DskipTests install )
( cd ../onde-sdk-java         && mvn -DskipTests install )
( cd ../onde-store            && mvn -DskipTests install )
( cd .                        && mvn clean package )
./target/onde --version
./target/onde --help
```

The binary name is set in one place — the `<onde.binary.name>` property in `pom.xml`. Change
it there and the shade plugin and launcher assembly both pick it up.

### Adding a subcommand

Subcommands are discovered at runtime via `ServiceLoader`. To add one:

1. Create a picocli `@Command`-annotated class (e.g. `TagCommand`).
2. Implement `io.carvetrace.cli.spi.OndeSubcommand` in a small adapter that returns a new
   `TagCommand` from `command()`.
3. Register the adapter's fully-qualified class name in
   `src/main/resources/META-INF/services/io.carvetrace.cli.spi.OndeSubcommand`.

The shade plugin's `ServicesResourceTransformer` merges service files across modules, so
subcommands packaged as separate jars compose cleanly on the classpath.
