# CarveTrace Helm chart

Self-hosted Kubernetes deployment of the CarveTrace operator UI server
(`carvetrace serve`) — the EU AI Act Article 12 + 14 evidence platform.

This chart is for **customers who run their own Kubernetes cluster** and want
a managed-by-Helm deployment of the commercial CarveTrace runtime. The chart
is **not** the path for the open-source verifier (that runs entirely in the
auditor's browser at <https://verify.carvetrace.com>) — it is the path for
the producer-side operator UI + chain runtime.

## Prerequisites

- Kubernetes 1.25+ (PSA baseline tested).
- A StorageClass capable of `ReadWriteOnce` PVCs. SSD-backed for production
  workloads.
- A producer signing key pair (PKCS#8 PEM EC P-256). Generated once at
  deployment time, custody retained by the Customer in an external secret
  manager (Vault / AWS KMS / GCP Secret Manager / Azure Key Vault).
- A trusted reverse proxy in front of the Service when running with
  `serve.rbacEnabled=true` (default). The chart does not provide auth ; it
  trusts the upstream proxy's auth headers (oauth2-proxy / Traefik
  forward-auth / custom).

## Install

```bash
# 1. Create namespace.
kubectl create namespace carvetrace

# 2. Generate the producer key pair (one-off, custody retained by you).
openssl ecparam -name prime256v1 -genkey -noout -out producer-key.pem
openssl ec -in producer-key.pem -pubout -out producer-pub.pem

# 3. Create the Secret holding the key pair. In production, back this with
#    External-Secrets Operator pointing at your KMS.
kubectl -n carvetrace create secret generic carvetrace-producer-key \
  --from-file=producer-key.pem=./producer-key.pem \
  --from-file=producer-pub.pem=./producer-pub.pem

# 4. Install the chart.
helm install carvetrace ./charts/carvetrace \
  --namespace carvetrace \
  --set producer.id=my-producer \
  --set chainStorage.size=50Gi

# 5. Smoke test.
kubectl -n carvetrace exec -it carvetrace-0 -- \
  /app/carvetrace integrity --carve-data /var/lib/carvetrace/chain
```

## Common customizations

### Front with your own reverse proxy

```yaml
serve:
  rbacEnabled: true
  rbacHeaderSource: oauth2-proxy

ingress:
  enabled: true
  className: nginx
  hosts:
    - host: carvetrace.internal.acme.com
      paths:
        - path: /
          pathType: Prefix
  tls:
    - secretName: carvetrace-tls
      hosts:
        - carvetrace.internal.acme.com
```

### Pin to a specific image registry

```yaml
image:
  repository: your-registry.example.com/carvetrace
  tag: "0.4.0"
imagePullSecrets:
  - name: your-registry-pull-secret
```

### Production storage profile

```yaml
chainStorage:
  size: 200Gi
  storageClassName: gp3-ssd
  accessModes:
    - ReadWriteOnce

tsaAnchors:
  size: 10Gi
  storageClassName: gp3-ssd

resources:
  requests:
    cpu: "1000m"
    memory: "2Gi"
  limits:
    cpu: "4000m"
    memory: "8Gi"
```

## What this chart does NOT do

- It does not provision external timestamping authority (RFC 3161) accounts.
  Configure those via the operator UI or via flags on the `carvetrace`
  command line (see the [TSA cadence configuration guide](https://github.com/aryamind-tech/carvetrace/blob/main/docs/tsa-cadence-configuration.md)).
- It does not provision the producer signing key. The Customer creates the
  PEM key pair and the Kubernetes Secret out-of-band, before installing.
- It does not implement authentication. CarveTrace trusts the upstream
  reverse proxy. See the [auth deployment guide](https://github.com/aryamind-tech/carvetrace/blob/main/docs/auth-deployment-guide.md).
- It does not back up the chain dir. Use your Kubernetes-native backup
  tooling (Velero, Stash) against the `chain` PVC. The chain is append-only
  and small enough that even hourly snapshots are cheap.

## Operational scaling

A single Helm release serves a single producer. To run multiple producers
(e.g. one per high-risk AI system), install the chart multiple times with
distinct `producer.id` + release name :

```bash
helm install carvetrace-cv-screen ./charts/carvetrace \
  --namespace carvetrace \
  --set producer.id=cv-screening

helm install carvetrace-credit ./charts/carvetrace \
  --namespace carvetrace \
  --set producer.id=credit-decisioning
```

Each release gets its own PVCs, its own Service, its own ingress. The
operator UI shows the chain for that specific producer.

## License

This chart is licensed under the Aryamind SARL commercial license, alongside
the runtime image it deploys. See `/carvetrace/LICENSING.md` for the matrix.
The open-source verifier (Apache 2.0) is at <https://github.com/aryamind-tech/carvetrace-verify-wasm>.
