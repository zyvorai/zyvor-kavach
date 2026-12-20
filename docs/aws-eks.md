# Running Kavach on AWS (EKS)

**Status: written from the chart and the code, not yet run on a live EKS cluster.** The chart renders (`helm lint`,
`helm template` with the values below) and the binary cross-compiles for amd64 and arm64. Nothing here has been
applied to a real cluster; the checks in [Verify](#verify) are how you confirm it. Sections marked *unverified*
say so.

## What you get

- A **controller** (server) Deployment: one replica, state in two files on a PersistentVolume, HTTPS, token auth.
- A **node agent** DaemonSet that reads each node's `/proc` and reports to the controller. This is the
  `proc-poll` mode of [ebpf.md](ebpf.md): `GET /v1/ebpf/health` reports it as level `critical` on purpose, because
  there is no eBPF sensor in the chart or in the stock image.
- Kavach calls no AWS API, so it needs no IAM role (no IRSA). Pulling from ECR uses the node role.

## What does not work

- **Fargate** cannot run the agent: it needs `hostPID` and root with two capabilities. Run agents on EC2 node
  groups. The controller alone is an ordinary pod, but its RWO volume would have to be EFS there (*unverified*).
- **More than one controller replica**: single replica and file state by design, see [ha.md](ha.md).
- **eBPF sensors** are not wired into the chart; see [ebpf.md](ebpf.md).

## 1. Get an image your cluster can pull

Tagged releases publish a multi-arch image (amd64 and arm64, so Graviton works) to `ghcr.io/zyvorai/kavach`
through `.github/workflows/release.yml`. If no tag has been released yet, build and push your own. To keep pulls
inside AWS, copy it to ECR:

```sh
aws ecr create-repository --repository-name kavach
aws ecr get-login-password | docker login --username AWS --password-stdin <account>.dkr.ecr.<region>.amazonaws.com
docker buildx imagetools create -t <account>.dkr.ecr.<region>.amazonaws.com/kavach:0.1.1 ghcr.io/zyvorai/kavach:0.1.1
```

`imagetools create` copies the whole manifest list, so both architectures arrive. (*unverified*)

## 2. Secrets

```sh
kubectl create namespace kavach
kubectl -n kavach create secret generic kavach-auth --from-literal=token="$(openssl rand -hex 24)"
```

The chart reads it through `auth.existingSecret`. To keep the value in AWS Secrets Manager, sync it into a
Kubernetes Secret with External Secrets Operator and point `auth.existingSecret` at that Secret. The chart does
not ship an ExternalSecret. A certificate you issue yourself goes in a `kubernetes.io/tls` Secret named by
`tls.existingSecret`. ACM certificates cannot be used inside the pod, because ACM does not export private keys.

## 3. Install

```yaml
# values-eks.yaml
image:      {repository: <account>.dkr.ecr.<region>.amazonaws.com/kavach, tag: "0.1.1"}
agentImage: {repository: <account>.dkr.ecr.<region>.amazonaws.com/kavach, tag: "0.1.1"}
auth:       {existingSecret: kavach-auth}
persistence: {storageClass: gp3}          # EBS CSI driver; needs a gp3 StorageClass in the cluster
service:
  type: ClusterIP
agent:
  nodeSelector: {kubernetes.io/os: linux}
```

```sh
helm upgrade --install kavach helm/kavach -n kavach -f values-eks.yaml
```

The volume is ReadWriteOnce and the Deployment strategy is `Recreate`. An EBS volume lives in one Availability
Zone, so after a reschedule the pod must come back in the same zone. Pin the node group or use a topology-aware
StorageClass (*unverified*: reattach time).

## 4. Expose it

Keep it private and put a load balancer in front only if people outside the cluster need the console. With the AWS
Load Balancer Controller installed, an internal NLB passes TCP straight through, so the pod's own TLS and token
auth stay in force (*unverified*):

```yaml
service:
  type: LoadBalancer
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-type: external
    service.beta.kubernetes.io/aws-load-balancer-nlb-target-type: ip
    service.beta.kubernetes.io/aws-load-balancer-scheme: internal
```

Restrict the NLB's security group to the networks that need it. An ALB needs an HTTPS backend target group and
`ingress.annotations`; the chart ships no ALB defaults.

## Verify

```sh
kubectl -n kavach rollout status deploy/kavach
kubectl -n kavach get ds kavach-agent             # DESIRED equals the number of nodes you expect
kubectl -n kavach port-forward svc/kavach 30899:30899 &
curl -sk https://127.0.0.1:30899/livez            # unauthenticated
TOKEN=$(kubectl -n kavach get secret kavach-auth -o jsonpath='{.data.token}' | base64 -d)
curl -sk -H "Authorization: Bearer $TOKEN" https://127.0.0.1:30899/v1/ebpf/health
```

The console fleet view should list one host per node, named after the node (the chart sets `NODE_NAME`).

## Open questions (need a real cluster)

- Whether the agent, with the chart's root-plus-capabilities setting and an Unconfined AppArmor profile
  (`agent.appArmorUnconfined`, Kubernetes 1.30+), sees host processes on Amazon Linux 2023, Bottlerocket and the
  Ubuntu EKS images. The 1-of-364 result in `deploy/kubernetes/agent-daemonset.yaml` was measured on a different host.
- Whether the eBPF objects load on those kernels, including arm64. No minimum kernel is documented.
- NLB and ALB behaviour with the controller's self-signed certificate and long-lived streams.
