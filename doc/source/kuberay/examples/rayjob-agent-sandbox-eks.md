---
myst:
  html_meta:
    description: "Run sandboxed code execution with KubeRay and Agent Sandbox on Amazon EKS, where each sandbox Pod is an AWS Nitro Sandbox."
---

(kuberay-agent-sandbox-eks)=

# Sandboxed code execution with Ray and Agent Sandbox on Amazon EKS

This example runs {ref}`kuberay-agent-sandbox` on Amazon Elastic Kubernetes Service (EKS), with each sandbox Pod as an [AWS Nitro Sandbox](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing.html), a lightweight virtual machine (VM) with its own kernel that runs beside its EKS node and that the AWS Nitro System isolates from the node and from other Pods. The Ray cluster, the RayJob, and the Ray actors that claim sandboxes are the same as in that example. What changes is the cluster and the sandbox template. Read that example first for what Agent Sandbox is and how the Ray actors use its Python SDK.

---

## How does it differ from the GKE example?

This example differs from the GKE example in five ways:

- **Runtime**: Sandbox Pods set `runtimeClassName: isolated-sandbox` instead of `gvisor`. On EKS Auto Mode, the runtime class comes with the cluster, and Auto Mode launches nodes that can run sandbox Pods, so you don't create a node pool for them. See [Run a pod in isolated mode](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-isolated-setup.html).
- **Size**: Each sandbox Pod is a VM that gets its CPU and memory from the Pod's requests when it boots and keeps them while it runs, so the sandbox template sets them. On instance types with two threads per physical core, which include most Intel and SMT-enabled AMD types, EKS doesn't run two sandboxes on the two threads of one core at the same time and recommends requesting CPU in multiples of two, so the template requests 2 CPUs. On those instance types, in this example's tests, a sandbox Pod that requested 1 CPU showed two vCPUs, the two threads of one core, while its container stayed limited to 1 CPU. `DefaultThreadsPerCore` in the output of `aws ec2 describe-instance-types` gives an instance type's threads per core. Each sandbox Pod also takes 256 MiB of memory on its node beyond its requests. See [Considerations](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-limitations.html) and [Scale cluster compute](https://docs.aws.amazon.com/eks/latest/userguide/autoscaling.html).
- **Network policy**: EKS enforces Kubernetes network policies for sandbox Pods on the node, outside the VM. EKS Auto Mode enforces them only after you turn on its network policy controller, and its DNS server runs on each node rather than in `kube-dns` Pods, so the egress policy in this example allows DNS to that address. See [Use Network Policies with EKS Auto Mode](https://docs.aws.amazon.com/eks/latest/userguide/auto-net-pol.html). Where the GKE example leaves ingress open, this example admits traffic to the sandbox Pods only from the RayCluster's head and worker Pods, on TCP port 8888, where the Ray actors reach each sandbox. Because the Ray actors need that port, the sandbox Pods don't use the `sandbox.amazonaws.com/network-isolated: "true"` annotation, which removes a sandbox's network in both directions. See [Network isolation](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-network-isolation.html).
- **Limits**: By default, EKS limits each sandbox Pod to 100 Mbps and 1,500 packets per second in each direction and to 100 DNS queries per second. Annotations on the Pod template raise them. See [Resource isolation and throttling](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-resource-isolation.html).
- **Suspend and resume**: Nitro Sandboxes don't support memory snapshots, so the memory-snapshot suspend and resume in Step 9 of the GKE example doesn't apply. Pause and resume with `spec.operatingMode` works, because it deletes the sandbox Pod and keeps its Sandbox resource and volumes.

In isolated mode, the boundary protects the node and the other Pods from a sandbox, not a sandbox from the node, so `kubectl exec`, logs, and stats work as for any Pod. Some Pod features behave differently in a sandbox Pod, such as `kubectl port-forward` to a server that listens only on `127.0.0.1`. See [Considerations](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-limitations.html). To also keep a sandbox's workload from the node, use the `confidential-sandbox` runtime class with an AWS Key Management Service (AWS KMS) key policy that checks the sandbox's attestation. See [Security model](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-security-model.html).

## Step 1: Create an EKS Auto Mode cluster

You need `eksctl`, `kubectl`, `helm`, and the AWS Command Line Interface (AWS CLI), with credentials that can create an EKS cluster. Nitro Sandboxes need Kubernetes 1.36 or later, and `eksctl` uses an older version by default, so pass `--version`:

```bash
export CLUSTER_NAME=ray-agent-sandbox
export AWS_REGION=us-west-2

eksctl create cluster --name "$CLUSTER_NAME" --region "$AWS_REGION" \
    --version 1.36 --enable-auto-mode
```

`eksctl` adds the cluster to your `kubeconfig`. Turn on network policy enforcement, which EKS Auto Mode leaves off. Until you do, the cluster accepts NetworkPolicy objects and doesn't apply them:

```bash
kubectl apply -f - <<'EOF'
apiVersion: v1
kind: ConfigMap
metadata:
  name: amazon-vpc-cni
  namespace: kube-system
data:
  enable-network-policy-controller: "true"
EOF
```

The NetworkPolicy objects in this example take effect only after this ConfigMap turns the network policy controller on. If you later install the Amazon VPC CNI add-on, check that the `amazon-vpc-cni` ConfigMap in `kube-system` still sets `enable-network-policy-controller: "true"`, and apply this step's ConfigMap again if it doesn't. See [Use Network Policies with EKS Auto Mode](https://docs.aws.amazon.com/eks/latest/userguide/auto-net-pol.html).

## Step 2: Install KubeRay operator

Follow the instructions in [KubeRay operator](kuberay-operator-deploy) to install the KubeRay operator.

## Step 3: Deploy Agent Sandbox

Install the Agent Sandbox custom resource definitions (CRDs), controller, and extensions from an Agent Sandbox release. This example uses `v1.0.13`, the release it was tested with. It doesn't need the SDK's snapshot extension, which sets the GKE example's minimum of `v1.0.0`. The manifests install a controller with cluster-wide permissions, so the commands check each file against its SHA-256 sum and apply the files only if both match. The sums are the SHA-256 digests that the release page shows for each `v1.0.13` file. For another release, replace them with the digests from that release's page. Run the commands in a new, empty directory, because `curl -O` replaces files of the same names:

```bash
export VERSION="v1.0.13"

curl -fsSLO https://github.com/kubernetes-sigs/agent-sandbox/releases/download/${VERSION}/sandbox.yaml
curl -fsSLO https://github.com/kubernetes-sigs/agent-sandbox/releases/download/${VERSION}/extensions.yaml
cat > agent-sandbox.sha256 <<'EOF'
b4c76466c0e16899cde929fb4bb244012789fa7883c6715aa9fc37f1c189bdb1  sandbox.yaml
2ca92531443c262d4ef53fc263f11f5f871c321d222e10eab266cefe1c645502  extensions.yaml
EOF
sha256sum -c agent-sandbox.sha256 \
  && kubectl apply -f sandbox.yaml \
  && kubectl apply -f extensions.yaml
```

## Step 4: Apply RBAC permissions for the Ray workers

Create and apply `rbac.yaml` from [Step 4 of the GKE example](rayjob-agent-sandbox.md#step-4-apply-rbac-permissions-for-the-ray-workers). It gives the Ray workers' default service account permission to claim and delete sandboxes. This example doesn't use the suspend and resume permissions.

## Step 5: Deploy sandbox infrastructure

The egress policy allows DNS only to the cluster's DNS server, which EKS Auto Mode runs on each node at the `.10` address of the cluster's Service IP address range. Find that address:

```bash
export DNS_IP=$(aws eks describe-cluster --name "$CLUSTER_NAME" --region "$AWS_REGION" \
    --query 'cluster.kubernetesNetworkConfig.serviceIpv4Cidr' --output text | sed 's|0/[0-9]*$|10|')
echo "$DNS_IP"   # For example, 10.100.0.10.
```

Create the sandbox template, a warm pool of six sandboxes, and the network policies:

```bash
kubectl apply -f - <<EOF
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxTemplate
metadata:
  name: python-runtime-sandbox
spec:
  envVarsInjectionPolicy: Disallowed
  # Unmanaged because the NetworkPolicies below replace the controller's.
  networkPolicyManagement: Unmanaged
  podTemplate:
    metadata:
      labels:
        app: python-runtime-pool
    spec:
      automountServiceAccountToken: false
      runtimeClassName: isolated-sandbox
      containers:
      - name: runtime
        image: registry.k8s.io/agent-sandbox/python-runtime-sandbox:v0.4.6@sha256:3cfac375952df468a2d9473640634d60d2b30c303a0323da4c98579ee64f00e8
        imagePullPolicy: Always
        resources:
          requests:
            cpu: "2"
            memory: 1Gi
          limits:
            cpu: "2"
            memory: 1Gi
---
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxWarmPool
metadata:
  name: python-runtime-pool
spec:
  replicas: 6
  sandboxTemplateRef:
    name: python-runtime-sandbox
---
# Default-deny egress for the sandbox Pods except DNS.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: python-runtime-pool-restrict-egress
spec:
  podSelector:
    matchLabels:
      app: python-runtime-pool
  policyTypes:
  - Egress
  egress:
  - to:
    - ipBlock:
        cidr: ${DNS_IP}/32
    ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
---
# Default-deny ingress for the sandbox Pods except TCP 8888 from the RayCluster's Pods,
# where the Ray actors reach each sandbox.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: python-runtime-pool-restrict-ingress
spec:
  podSelector:
    matchLabels:
      app: python-runtime-pool
  policyTypes:
  - Ingress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          ray.io/is-ray-node: "yes"
    ports:
    - protocol: TCP
      port: 8888
EOF
```

These are the GKE example's SandboxTemplate, SandboxWarmPool, and egress NetworkPolicy, with four changes: the runtime class, the CPU and memory requests that size each VM, the image pinned by its digest, and the DNS rule. The ingress NetworkPolicy is new. It admits TCP port 8888, where the Ray actors reach each sandbox, only from Pods in the namespace with the label `ray.io/is-ray-node: "yes"`, which KubeRay gives the head and worker Pods of every RayCluster in the namespace. Any other Pod with that label gets in too. As there, the template keeps a Kubernetes service account token out of the sandbox, and `networkPolicyManagement: Unmanaged` stops the Agent Sandbox controller from creating a policy of its own, which would permit egress to the internet.

Wait for the warm pool's Pods. The first ones take longer while Auto Mode launches one or more nodes for them:

```bash
until kubectl get pods -l app=python-runtime-pool -o name | grep -q .; do sleep 5; done
kubectl wait pod -l app=python-runtime-pool --for=condition=Ready --timeout=600s
kubectl get pods -l app=python-runtime-pool -o wide
```

Check that a sandbox Pod runs in a VM of its own, sized from its requests rather than from the node, and can't reach the internet:

```bash
POD=$(kubectl get pod -l app=python-runtime-pool -o jsonpath='{.items[0].metadata.name}')
NODE=$(kubectl get pod "$POD" -o jsonpath='{.spec.nodeName}')
kubectl get pod "$POD" -o jsonpath='{.spec.runtimeClassName}{"\n"}'   # isolated-sandbox
kubectl exec "$POD" -- nproc                                           # 2, the Pod's CPU request
kubectl exec "$POD" -- grep MemTotal /proc/meminfo                     # about 1.1 GiB, near its 1 GiB memory request
kubectl get node "$NODE" -o jsonpath='{.status.capacity.cpu}{"\n"}'    # the node's vCPUs
kubectl exec "$POD" -- python -c "import socket; print(socket.gethostbyname('github.com'))"
kubectl exec "$POD" -- python -c "import socket; socket.create_connection(('github.com', 443), timeout=5)"
# Raises TimeoutError
```

The sandbox sees two vCPUs and about 1.1 GiB of memory, whatever the node has. `uname -r` can report the same kernel version in the sandbox as on the node, so it doesn't show the boundary. The name resolves through the DNS rule, and the connection times out, because the egress policy drops it on the node. DNS queries to the cluster's DNS server are the one way out that the policy leaves, and [Use Network Policies with EKS Auto Mode](https://docs.aws.amazon.com/eks/latest/userguide/auto-net-pol.html) notes that DNS itself can carry data, such as in query names. For sandboxes that need no name resolution, remove the `egress` rules from the egress policy and keep `policyTypes: [Egress]`, which denies all egress, as [Default deny all egress traffic](https://kubernetes.io/docs/concepts/services-networking/network-policies/#default-deny-all-egress-traffic) in the Kubernetes documentation describes.

## Step 6: Create the RayJob

Create the same RayJob as in the GKE example, from KubeRay release `v1.8.0`:

```bash
kubectl apply -f https://raw.githubusercontent.com/kuberay-project/kuberay/v1.8.0/ray-operator/config/samples/agent-sandbox/ray-cluster.yaml
```

The release tag pins the manifest, not all of the code that the RayCluster's head and worker Pods run. The sample's runtime environment downloads the job's script from the `master` branch of KubeRay's repository and installs the latest `k8s-agent-sandbox` package.

The RayJob creates a RayCluster and runs `sandboxed_code_execution.py`, whose Ray actors each claim a sandbox from `python-runtime-pool` with the Agent Sandbox Python SDK and run code in it. The Ray head and worker Pods run as ordinary Pods.

## Step 7: Verify the output

The RayJob starts the Pod that submits the job once the Ray cluster is ready, which can take a few minutes while Auto Mode launches nodes for the Ray head and worker Pods. Wait for it, then stream its logs:

```bash
until kubectl get pods -l job-name=agent-sandbox-code-execution-demo -o name | grep -q .; do sleep 5; done
kubectl get pods -l job-name=agent-sandbox-code-execution-demo
kubectl logs -f -l job-name=agent-sandbox-code-execution-demo
```

The output has the same form as in the GKE example. Each `SandboxExecutor` reports how long its claim took, then the results of the two snippets, which run in the sandbox Pods. Expected output, abridged:

```text
Starting 2 SandboxExecutors...
Dispatching 2 code executors...
(SandboxExecutor pid=974) [executor-1] claimed sandbox 'sandbox-claim-ecc4b52e' in 0.041s
(SandboxExecutor pid=252, ip=192.168.116.34) [executor-0] claimed sandbox 'sandbox-claim-ec0ef853' in 0.042s

--- Execution Results ---

[compute_fib.py] (Exit Code: 0)
  Stdout: fib(20) = 6765

[json_aggregation.py] (Exit Code: 0)
  Stdout: {"mean": 11.0, "max": 25}

Cleaning up sandboxes...
Done.
```

## Step 8 (optional): Pause and resume sandboxes with `spec.operatingMode`

Pause and resume work as in [Step 8 of the GKE example](rayjob-agent-sandbox.md#step-8-optional-pause-and-resume-sandboxes-with-specoperatingmode), on a sandbox that a SandboxClaim holds. Don't patch a sandbox in the warm pool, because the SandboxWarmPool deletes a pool sandbox that stops running and boots another. The RayJob's actors delete their claims when they finish, so claim a sandbox to try it:

```bash
kubectl apply -f - <<'EOF'
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxClaim
metadata:
  name: pause-demo
spec:
  warmPoolRef:
    name: python-runtime-pool
EOF
until SANDBOX=$(kubectl get sandboxclaim pause-demo -o jsonpath='{.status.sandbox.name}') && [ -n "$SANDBOX" ]; do sleep 1; done

kubectl patch sandbox "$SANDBOX" --type=merge -p '{"spec":{"operatingMode":"Suspended"}}'
kubectl wait sandbox/"$SANDBOX" --for=condition=Suspended --timeout=180s
kubectl patch sandbox "$SANDBOX" --type=merge -p '{"spec":{"operatingMode":"Running"}}'
kubectl wait sandbox/"$SANDBOX" --for=condition=Ready --timeout=180s

kubectl delete sandboxclaim pause-demo
```

Suspending deletes the sandbox Pod, which stops its VM and returns its CPU and memory to the node, and keeps the Sandbox resource and its volumes. Resuming boots a new VM in a new Pod, so process state, memory, and files outside the sandbox's volumes don't survive, and the Pod's IP address changes. After a resume, read the new Pod's address from the Sandbox's `status.podIPs`, and don't cache connections across a suspend, as the GKE example advises. In this example's tests, the new Pod kept the old Pod's name, with a new UID and IP address. On `c6a` nodes, `kubectl wait` returned about 2 seconds after the suspend patch and about 5 seconds after the resume patch.

## Clean up

Delete the RayJob, the sandbox infrastructure, and the cluster. With `--wait`, `eksctl` returns only after it deletes all of the cluster's resources, including the VPC that Step 1 created:

```bash
kubectl delete rayjob agent-sandbox-code-execution-demo
kubectl delete sandboxwarmpool python-runtime-pool
kubectl delete sandboxtemplate python-runtime-sandbox
kubectl delete networkpolicy python-runtime-pool-restrict-egress python-runtime-pool-restrict-ingress
eksctl delete cluster --name "$CLUSTER_NAME" --region "$AWS_REGION" --wait
```

If `kubectl delete networkpolicy` doesn't return, apply Step 1's ConfigMap again. In this example's tests, a delete waited on the NetworkPolicy's finalizer while the ConfigMap set `enable-network-policy-controller` to `"false"`, and finished within a minute of applying Step 1's ConfigMap again.

## Next steps

If you keep the cluster beyond this example, turn on its audit logs. EKS doesn't send control plane logs to Amazon CloudWatch Logs by default, and CloudWatch Logs charges for the logs it ingests and stores, as [CloudWatch logging](https://docs.aws.amazon.com/eks/latest/eksctl/cloudwatch-cluster-logging.html) in the `eksctl` documentation and [Send control plane logs to CloudWatch Logs](https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html) describe. To turn on the `audit` log type:

```bash
eksctl utils update-cluster-logging --cluster "$CLUSTER_NAME" --region "$AWS_REGION" \
  --enable-types audit --approve
```

To turn it off again, use `--disable-types audit` in place of `--enable-types audit`. To also log each network policy decision, create a NodeClass that sets `networkPolicyEventLogs: Enabled` and a NodePool that uses it, and run the sandbox Pods on that NodePool's nodes, because the built-in node pools use the `default` NodeClass, as [Create a Node Class for Amazon EKS](https://docs.aws.amazon.com/eks/latest/userguide/create-node-class.html) describes. Each node then writes the decisions to a local file, which EKS Auto Mode doesn't export.

- See [Sandboxing on Amazon EKS](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing.html) for confidential mode, the per-Pod limits, and what sandbox Pods don't support.
- See {ref}`kuberay-agent-sandbox` for memory-snapshot suspend and resume on GKE.
