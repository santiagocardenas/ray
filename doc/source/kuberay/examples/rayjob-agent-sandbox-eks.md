---
myst:
  html_meta:
    description: "Run sandboxed code execution with KubeRay and Agent Sandbox on Amazon EKS, where each sandbox Pod is an AWS Nitro Sandbox."
---

(kuberay-agent-sandbox-eks)=

# Sandboxed code execution with Ray and Agent Sandbox on Amazon EKS

This example runs {ref}`kuberay-agent-sandbox` on Amazon Elastic Kubernetes Service (EKS), with each sandbox Pod as an [AWS Nitro Sandbox](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing.html), a lightweight virtual machine (VM) with its own kernel that runs beside its EKS node and that the AWS Nitro System isolates from the node and from other Pods. The Ray cluster, the RayJob, and the Ray actors that claim sandboxes are the same as in that example. What changes is the cluster and the sandbox template. Read that example first for what Agent Sandbox is and how the Ray actors use its Python SDK.

---

## What does this example change?

This example changes six parts of {ref}`kuberay-agent-sandbox`:

- **Runtime**: Sandbox Pods set `runtimeClassName: isolated-sandbox`. On EKS Auto Mode, the runtime class comes with the cluster, and Auto Mode launches nodes that can run sandbox Pods, so you don't create a node pool for them. See [Run a pod in isolated mode](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-isolated-setup.html).
- **Size**: Each sandbox Pod is a VM that gets its CPU and memory from the Pod's requests when it boots and keeps them while it runs, so the sandbox template sets them. On instance types with two threads per physical core, which include most Intel and SMT-enabled AMD types, EKS doesn't run two sandboxes on the two threads of one core at the same time, and it rounds each sandbox's vCPU count up to whole cores, so a sandbox Pod that requests 1 CPU or less runs with 2 vCPUs, the two threads of one core, while its containers' limits still apply inside the sandbox. The template requests 2 CPUs, the vCPUs that such a sandbox gets anyway. `DefaultThreadsPerCore` in the output of `aws ec2 describe-instance-types` gives an instance type's threads per core. Each sandbox Pod also takes 256 MiB of memory on its node beyond its requests. See [Considerations](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-limitations.html) and [Scale cluster compute](https://docs.aws.amazon.com/eks/latest/userguide/autoscaling.html).
- **Network policy**: EKS enforces Kubernetes network policies for sandbox Pods on the node, outside the VM. EKS Auto Mode enforces them only after you turn on its network policy controller, and its DNS server runs on each node rather than in `kube-dns` Pods, so the egress policy in this example allows DNS to that address. See [Use Network Policies with EKS Auto Mode](https://docs.aws.amazon.com/eks/latest/userguide/auto-net-pol.html). An ingress policy admits traffic to the sandbox Pods only from the RayCluster's head and worker Pods, on TCP port 8888, where the Ray actors reach each sandbox. Because the Ray actors need that port, the sandbox Pods don't use the `sandbox.amazonaws.com/network-isolated: "true"` annotation, which removes a sandbox's network in both directions. See [Network isolation](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-network-isolation.html).
- **Limits**: By default, EKS limits each sandbox Pod to 100 Mbps and 1,500 packets per second in each direction and to 100 DNS queries per second. Annotations on the Pod template raise them. See [Resource isolation and throttling](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-resource-isolation.html).
- **Authentication**: The RayJob turns on Ray's token authentication for its Ray cluster, so a request to Ray's APIs needs the token that KubeRay generates. See {ref}`kuberay-auth` and {ref}`token-auth`.
- **Suspend and resume**: Nitro Sandboxes don't support memory snapshots, so the memory-snapshot suspend and resume in Step 9 of that example doesn't apply. Pause and resume with `spec.operatingMode` works, because it deletes the sandbox Pod and keeps its Sandbox resource and volumes.

In isolated mode, the boundary protects the node and the other Pods from a sandbox, not a sandbox from the node, so `kubectl exec`, logs, and stats work as for any Pod. Some Pod features behave differently in a sandbox Pod, such as `kubectl port-forward` to a server that listens only on `127.0.0.1`. See [Considerations](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-limitations.html). To also keep a sandbox's workload from the node, use the `confidential-sandbox` runtime class with an AWS Key Management Service (AWS KMS) key policy that checks the sandbox's attestation. See [Security model](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-security-model.html).

This example pins these versions: Kubernetes 1.36, Agent Sandbox `v1.0.13` with the SHA-256 sums of its two manifests, the runtime image by digest, the KubeRay sample at `v1.8.0`, and Ray 2.61.0 by digest. Before you run it, check each for a newer release, which can carry security fixes, and if you move to one, replace its version, sums, and digest together.

## Step 1: Create an EKS Auto Mode cluster

You need `eksctl`, `kubectl`, `helm`, and the AWS Command Line Interface (AWS CLI), with credentials that can create an EKS cluster. Set environment variables for the cluster's name and AWS Region, and for the Classless Inter-Domain Routing (CIDR) blocks of the addresses where you run `eksctl`, `kubectl`, and `helm`. Replace `<your-cidr>` with the CIDR blocks, separated by commas without spaces, such as `203.0.113.25/32`:

```bash
export CLUSTER_NAME=ray-agent-sandbox
export AWS_REGION=us-west-2
export API_CIDRS=<your-cidr>
```

Create the cluster with EKS Auto Mode. Nitro Sandboxes need Kubernetes 1.36 or later, and `eksctl` uses an older version by default, so the configuration sets `version`. `eksctl` creates a virtual private cloud (VPC) for the cluster and adds the cluster to your `kubeconfig`:

```bash
cat > cluster.yaml <<EOF
apiVersion: eksctl.io/v1alpha5
kind: ClusterConfig
metadata:
  name: ${CLUSTER_NAME}
  region: ${AWS_REGION}
  version: "1.36"
vpc:
  clusterEndpoints:
    publicAccess: true
    privateAccess: true
  publicAccessCIDRs: [$(echo "${API_CIDRS}" | sed 's/[^,]*/"&"/g')]
autoModeConfig:
  enabled: true
EOF
eksctl create cluster -f cluster.yaml
```

`autoModeConfig` turns on Auto Mode, as `--enable-auto-mode` does on the command line, and `eksctl` creates Auto Mode's built-in node pools, as [EKS Auto Mode](https://docs.aws.amazon.com/eks/latest/eksctl/auto-mode.html) in the `eksctl` documentation describes. The cluster's Kubernetes API server accepts requests on its public endpoint only from `API_CIDRS`, and the nodes that Auto Mode launches reach it through its private endpoint, as [Cluster Access](https://docs.aws.amazon.com/eks/latest/eksctl/vpc-cluster-access.html) in the `eksctl` documentation describes. The configuration quotes each CIDR block, so that `eksctl` refuses an empty `API_CIDRS` rather than create the endpoint without CIDR blocks, for which the EKS default is `0.0.0.0/0`, every address, as [VpcConfigRequest](https://docs.aws.amazon.com/eks/latest/APIReference/API_VpcConfigRequest.html) in the Amazon EKS API Reference describes. From outside the cluster's VPC, every `kubectl` and `helm` command in this example goes through the public endpoint, so run them from an address in `API_CIDRS`. The endpoint doesn't refuse a request from another address, so `kubectl` from such an address times out.

Check that the cluster has the Nitro Sandbox runtime classes:

```bash
kubectl get runtimeclass
```

```text
NAME                   HANDLER                AGE
confidential-sandbox   confidential-sandbox   <age>
isolated-sandbox       isolated-sandbox       <age>
```

This example uses `isolated-sandbox`. [Sandboxing on Amazon EKS](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing.html) describes `confidential-sandbox`.

To change the CIDR blocks later, run the following command with every CIDR block that needs access, separated by commas. Without `--approve`, `eksctl` only shows the change:

```bash
eksctl utils update-cluster-vpc-config --cluster "$CLUSTER_NAME" --region "$AWS_REGION" \
    --public-access-cidrs=<cidrs> --approve
```

EKS Auto Mode enforces network policies only after you turn on its network policy controller, and until then a NetworkPolicy has no effect. Turn it on:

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

The NetworkPolicy objects in this example take effect only after this ConfigMap turns the network policy controller on. If you later install the Amazon VPC CNI add-on, check that the `amazon-vpc-cni` ConfigMap in `kube-system` still sets `enable-network-policy-controller: "true"`, and apply this step's ConfigMap again if it doesn't. See [Use Network Policies with EKS Auto Mode](https://docs.aws.amazon.com/eks/latest/userguide/auto-net-pol.html). If you install the Amazon VPC CNI as an EKS add-on, also set the add-on's own value with `aws eks update-addon` and `--configuration-values '{"enableNetworkPolicy": "true"}'`, as [Restrict Pod network traffic with Kubernetes network policies](https://docs.aws.amazon.com/eks/latest/userguide/cni-network-policy-configure.html) shows.

Auto Mode runs this example's Pods on nodes from its built-in `general-purpose` node pool, which launches only AMD64 instances. To run them on AWS Graviton instead, create a node pool for ARM64 instances now, before Step 2 deploys anything to the cluster. The following node pool uses Auto Mode's `default` node class and the other requirements of the built-in node pools: On-Demand capacity, and C, M, and R instances of generation 5 or newer. Its weight makes Auto Mode launch a node from it rather than from `general-purpose` for a Pod that can run on either, and every image that this example deploys has an arm64 variant. Like the sample node pool in Create a Node Pool for EKS Auto Mode, it sets `consolidateAfter` to 30 seconds, so Auto Mode considers a node for consolidation only after no Pod has been added to it or removed from it for 30 seconds. Without that setting, the wait is `0s`. See [Create a Node Pool for EKS Auto Mode](https://docs.aws.amazon.com/eks/latest/userguide/create-node-pool.html) and [Enable or Disable Built-in NodePools](https://docs.aws.amazon.com/eks/latest/userguide/set-builtin-node-pools.html), and [NodePools](https://karpenter.sh/docs/concepts/nodepools/) and [Disruption](https://karpenter.sh/docs/concepts/disruption/) in Karpenter's documentation.

```bash
kubectl apply -f - <<'EOF'
apiVersion: karpenter.sh/v1
kind: NodePool
metadata:
  name: graviton
spec:
  weight: 10
  disruption:
    consolidateAfter: 30s
  template:
    spec:
      nodeClassRef:
        group: eks.amazonaws.com
        kind: NodeClass
        name: default
      requirements:
        - key: kubernetes.io/arch
          operator: In
          values: ["arm64"]
        - key: karpenter.sh/capacity-type
          operator: In
          values: ["on-demand"]
        - key: eks.amazonaws.com/instance-category
          operator: In
          values: ["c", "m", "r"]
        - key: eks.amazonaws.com/instance-generation
          operator: Gt
          values: ["4"]
EOF
```

Auto Mode can still launch a node from `general-purpose` when it can't use this node pool. To keep the sandbox Pods on Graviton in that case, in Step 5, add a `nodeSelector` with `kubernetes.io/arch: arm64` to the template's Pod spec, beside `runtimeClassName`.

## Step 2: Install KubeRay operator

Follow the instructions in [KubeRay operator](kuberay-operator-deploy) to install the KubeRay operator.

## Step 3: Deploy Agent Sandbox

Install the Agent Sandbox custom resource definitions (CRDs), controller, and extensions from an Agent Sandbox release. This example uses `v1.0.13`. It doesn't need the SDK's snapshot extension. The manifests install a controller with cluster-wide permissions, so the commands check each file against its SHA-256 sum and apply the files only if both match. The sums are the SHA-256 digests that the release page shows for each `v1.0.13` file. For another release, replace them with the digests from that release's page. Run the commands in a new, empty directory, because `curl -O` replaces files of the same names:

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

Wait for the controller to be ready:

```bash
kubectl -n agent-sandbox-system rollout status deploy/agent-sandbox-controller
```

## Step 4: Apply RBAC permissions for the Ray workers

Create and apply `rbac.yaml` from [Step 4](rayjob-agent-sandbox.md#step-4-apply-rbac-permissions-for-the-ray-workers) of {ref}`kuberay-agent-sandbox`. It gives the Ray workers' default service account permission to claim and delete sandboxes. This example doesn't use the suspend and resume permissions.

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
        securityContext:
          runAsNonRoot: true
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

These are the SandboxTemplate, SandboxWarmPool, and egress NetworkPolicy of {ref}`kuberay-agent-sandbox`, with five changes: the runtime class, the CPU and memory requests that size each VM, the image pinned by its digest, `runAsNonRoot`, and the DNS rule. With `runAsNonRoot`, the kubelet refuses to start the container if its image runs as root. This image runs as user 1000. The ingress NetworkPolicy is new. It admits TCP port 8888, where the Ray actors reach each sandbox, only from Pods in the namespace with the label `ray.io/is-ray-node: "yes"`, which KubeRay gives the head and worker Pods of every RayCluster in the namespace. Any other Pod with that label gets in too. As there, the template keeps a Kubernetes service account token out of the sandbox, and `networkPolicyManagement: Unmanaged` stops the Agent Sandbox controller from creating a policy of its own, which would permit egress to the internet.

Admit connections to the RayCluster's Pods only from Pods of a RayCluster in the namespace, and to the head's Ray Jobs API, TCP port 8265, also from the RayJob's submitter Pod and from the KubeRay operator's Pod in `ray-system`, the namespace where Step 2 installs the operator:

```bash
kubectl apply -f - <<'EOF'
# Pods of a RayCluster accept connections only from Pods of a RayCluster.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: raycluster-restrict-ingress
spec:
  podSelector:
    matchLabels:
      ray.io/is-ray-node: "yes"
  policyTypes:
  - Ingress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          ray.io/is-ray-node: "yes"
---
# The head also accepts the Ray Jobs API from the RayJob's submitter and the KubeRay operator.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: ray-head-jobs-api
spec:
  podSelector:
    matchLabels:
      ray.io/is-ray-node: "yes"
      ray.io/node-type: head
  policyTypes:
  - Ingress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          ray.io/originated-from-crd: RayJob
          ray.io/originated-from-cr-name: agent-sandbox-code-execution-demo
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: ray-system
      podSelector:
        matchLabels:
          app.kubernetes.io/component: kuberay-operator
    ports:
    - protocol: TCP
      port: 8265
EOF
```

Both policies rest on labels: any Pod in the namespace with `ray.io/is-ray-node: "yes"` gets in, and so does a process on a Pod's own node, from which a Pod always accepts connections, as the [Amazon EKS Best Practices Guide](https://docs.aws.amazon.com/eks/latest/best-practices/network-security.html) describes. Ray's token authentication, which Step 6 turns on, adds a check that these policies don't make: Ray authenticates its external APIs, such as the Jobs API, its metrics endpoints, and the communication between its Pods with the token, so such a Pod or process also needs the token to use the Ray cluster. The token doesn't stop a principal who can create Pods in the namespace, because such a principal can read any Secret in the namespace, as [Secrets](https://kubernetes.io/docs/concepts/configuration/secret/) in the Kubernetes documentation describes, and it doesn't stop root on a node. `ray-head-jobs-api` finds the operator's Pod by the label `app.kubernetes.io/component: kuberay-operator`, which both of Step 2's installation methods give it. `ray-head-jobs-api` admits the submitter to the head Pod of every RayCluster in the namespace, so run other RayClusters in namespaces of their own.

EKS Auto Mode moves Pods to consolidate its nodes, and a sandbox Pod that moves is replaced by a new Pod and loses its state. The new Pod can also get a new IP address. To keep Auto Mode from moving the sandboxes that a SandboxClaim holds, apply Agent Sandbox's [PodDisruptionBudget for claimed sandboxes](https://github.com/kubernetes-sigs/agent-sandbox/tree/v1.0.13/examples/manual-pdb):

```bash
kubectl apply -f - <<'EOF'
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: claimed-sandboxes
spec:
  # Larger than any pod count, so that the budget allows no disruption.
  minAvailable: 1000000
  # Drains can still evict a sandbox Pod that isn't Ready.
  unhealthyPodEvictionPolicy: AlwaysAllow
  selector:
    matchExpressions:
    # Set on every Pod that belongs to a SandboxClaim.
    - key: agents.x-k8s.io/claim-uid
      operator: Exists
EOF
```

The budget refuses to evict a claimed sandbox's Pod while the Pod is Ready, and with `unhealthyPodEvictionPolicy: AlwaysAllow`, drains still evict one that isn't Ready. When Auto Mode starts to remove a node, it then waits until the claims on it end, up to its node pool's termination grace period. The warm pool's idle Pods can still be evicted, and each one's Sandbox creates a new Pod in its place, as [the budget's example](https://github.com/kubernetes-sigs/agent-sandbox/tree/v1.0.13/examples/manual-pdb) describes. Auto Mode can also move the Ray head and worker Pods.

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
kubectl exec "$POD" -- cat /sys/class/dmi/id/product_name              # <instance family>.enclave, such as c6a.enclave
kubectl get pod "$POD" -o jsonpath='{.status.startTime}{"\n"}'         # when the Pod started
kubectl exec "$POD" -- cat /proc/uptime                                # seconds since the sandbox booted, less than the Pod's age
kubectl exec "$POD" -- nproc                                           # 2, the Pod's CPU request
kubectl exec "$POD" -- grep MemTotal /proc/meminfo                     # about 1.1 GiB, near its 1 GiB memory request
kubectl get node "$NODE" -o jsonpath='{.status.capacity.cpu}{"\n"}'    # the node's vCPUs
kubectl exec "$POD" -- python -c "import socket; print(socket.gethostbyname('github.com'))"
kubectl exec "$POD" -- python -c "import socket; socket.create_connection(('github.com', 443), timeout=5)"
# Raises TimeoutError
```

The sandbox's product name ends in `.enclave`, and its uptime is less than the Pod's age, because the Pod's VM boots its own kernel when the Pod starts. The sandbox sees two vCPUs and about 1.1 GiB of memory, whatever the node has. `uname -r` can report the same kernel version in the sandbox as on the node, so it doesn't show the boundary. The name resolves through the DNS rule, and the connection times out, because the egress policy drops it on the node. DNS queries to the cluster's DNS server are the one way out that the policy leaves, and [Use Network Policies with EKS Auto Mode](https://docs.aws.amazon.com/eks/latest/userguide/auto-net-pol.html) notes that DNS itself can carry data, such as in query names. For sandboxes that need no name resolution, remove the `egress` rules from the egress policy and keep `policyTypes: [Egress]`, which denies all egress, as [Default deny all egress traffic](https://kubernetes.io/docs/concepts/services-networking/network-policies/#default-deny-all-egress-traffic) in the Kubernetes documentation describes.

## Step 6: Create the RayJob

Create the RayJob of {ref}`kuberay-agent-sandbox`, from KubeRay release `v1.8.0`, with Ray 2.61.0 and Ray's token authentication turned on for its Ray cluster. `kubectl patch --local` changes the downloaded sample without sending anything to the cluster. It replaces the `rayproject/ray:2.55.0` image of the head and worker containers with Ray 2.61.0, pinned by digest, and adds a `rayVersion` and `authOptions` with `mode: token` to the RayJob's `rayClusterSpec`. Each `test` operation stops the patch if a container's image isn't the one that it replaces. `kubectl apply` creates the RayJob from the result:

```bash
kubectl patch --local --type json -o yaml \
    -f https://raw.githubusercontent.com/kuberay-project/kuberay/v1.8.0/ray-operator/config/samples/agent-sandbox/ray-cluster.yaml \
    -p '[
      {"op": "test", "path": "/spec/rayClusterSpec/headGroupSpec/template/spec/containers/0/image",
       "value": "rayproject/ray:2.55.0"},
      {"op": "replace", "path": "/spec/rayClusterSpec/headGroupSpec/template/spec/containers/0/image",
       "value": "rayproject/ray:2.61.0@sha256:9dbb217c3c8f57dbbf023b5d466f5cd35889dde75522474958312f4c0ee121b1"},
      {"op": "test", "path": "/spec/rayClusterSpec/workerGroupSpecs/0/template/spec/containers/0/image",
       "value": "rayproject/ray:2.55.0"},
      {"op": "replace", "path": "/spec/rayClusterSpec/workerGroupSpecs/0/template/spec/containers/0/image",
       "value": "rayproject/ray:2.61.0@sha256:9dbb217c3c8f57dbbf023b5d466f5cd35889dde75522474958312f4c0ee121b1"},
      {"op": "add", "path": "/spec/rayClusterSpec/rayVersion", "value": "2.61.0"},
      {"op": "add", "path": "/spec/rayClusterSpec/authOptions", "value": {"mode": "token"}}
    ]' |
    kubectl apply -f -
```

Ray 2.61.0 is the first Ray release whose Prometheus metrics endpoints require the token when token authentication is on. With the sample's Ray 2.55.0, a worker's metrics port answers without it. See {ref}`token-auth`. KubeRay turns on token authentication only for a RayCluster whose `rayVersion` names Ray 2.52.0 or later, and the sample doesn't set one, so the patch sets the version of the image. Without it, the RayJob's status reports `ValidationFailed` and KubeRay creates no RayCluster. If you change the image, change its digest and `rayVersion` with it.

KubeRay generates a token and keeps it in a Secret in the RayJob's namespace, with the name of the RayCluster that it creates for the RayJob, which the RayJob's `status.rayClusterName` gives, in the key `auth_token`. It gives the token to the Ray containers of the head and worker Pods and to the Pod that submits the job, and uses it for its own requests to the head's dashboard port. The Secret belongs to the RayCluster, so deleting the RayJob, which deletes its RayCluster, deletes the Secret too. See {ref}`kuberay-auth`.

The release tag pins the manifest, not all of the code that the RayCluster's head and worker Pods run. The sample's runtime environment downloads the job's script from the `master` branch of KubeRay's repository and installs the latest `k8s-agent-sandbox` package.

The RayJob creates a RayCluster and runs `sandboxed_code_execution.py`, whose Ray actors each claim a sandbox from `python-runtime-pool` with the Agent Sandbox Python SDK and run code in it. The Ray head and worker Pods run as ordinary Pods.

## Step 7: Verify the output

The RayJob starts the Pod that submits the job once the Ray cluster is ready, which can take a few minutes while Auto Mode launches nodes for the Ray head and worker Pods. Wait for it, then stream its logs:

```bash
until kubectl get pods -l job-name=agent-sandbox-code-execution-demo -o name | grep -q .; do sleep 5; done
kubectl get pods -l job-name=agent-sandbox-code-execution-demo
kubectl logs -f -l job-name=agent-sandbox-code-execution-demo
```

The output has the same form as in {ref}`kuberay-agent-sandbox`. Each `SandboxExecutor` reports how long its claim took, and the driver prints the results of the two snippets, which run in the sandbox Pods. The two claim lines differ only in words that contain numbers, so Ray's {ref}`log deduplication <log-deduplication>` prints the first one when it arrives and holds the second for a few seconds, which can put it after the results. Either executor's line can come first. A claim line has the `ip=` field only when its actor runs on a worker Pod, because the driver runs on the head Pod and Ray leaves the address out for actors on the driver's node, so both lines, one, or neither can have it. Expected output, abridged:

```text
Starting 2 SandboxExecutors...
Dispatching 2 code executors...
(SandboxExecutor pid=<pid>) [executor-<n>] claimed sandbox 'sandbox-claim-<id>' in <seconds>s

--- Execution Results ---

[compute_fib.py] (Exit Code: 0)
  Stdout: fib(20) = 6765

[json_aggregation.py] (Exit Code: 0)
  Stdout: {"mean": 11.0, "max": 25}

Cleaning up sandboxes...
(SandboxExecutor pid=<pid>, ip=<worker-ip>) [executor-<n>] claimed sandbox 'sandbox-claim-<id>' in <seconds>s
Done.
```

## Step 8 (optional): Pause and resume sandboxes with `spec.operatingMode`

Pause and resume work as in [Step 8](rayjob-agent-sandbox.md#step-8-optional-pause-and-resume-sandboxes-with-specoperatingmode) of {ref}`kuberay-agent-sandbox`, on a sandbox that a SandboxClaim holds. Don't patch a sandbox in the warm pool, because the SandboxWarmPool deletes a pool sandbox that stops running and boots another. The RayJob's actors delete their claims when they finish, so claim a sandbox to try it:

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

Suspending deletes the sandbox Pod, which stops its VM and returns its CPU and memory to the node, and keeps the Sandbox resource and its volumes. Resuming boots a new VM in a new Pod, so process state, memory, and files outside the sandbox's volumes don't survive, and the Pod's IP address changes. After a resume, read the new Pod's address from the Sandbox's `status.podIPs`, and don't cache connections across a suspend, as {ref}`kuberay-agent-sandbox` advises. A resume takes longer when the new Pod goes to a node that has to pull the sandbox image first.

## Clean up

Delete the RayJob, which also deletes its RayCluster and the token's Secret, the sandbox infrastructure, and the cluster. With `--wait`, `eksctl` returns only after CloudFormation deletes the cluster's stack, which holds the VPC that Step 1 created:

```bash
kubectl delete rayjob agent-sandbox-code-execution-demo
kubectl delete sandboxwarmpool python-runtime-pool
kubectl delete sandboxtemplate python-runtime-sandbox
kubectl delete networkpolicy python-runtime-pool-restrict-egress python-runtime-pool-restrict-ingress \
    raycluster-restrict-ingress ray-head-jobs-api
kubectl delete pdb claimed-sandboxes
eksctl delete cluster --name "$CLUSTER_NAME" --region "$AWS_REGION" --wait
```

If `kubectl delete networkpolicy` doesn't return, apply Step 1's ConfigMap again. The delete waits on the NetworkPolicy's finalizer while the ConfigMap sets `enable-network-policy-controller` to `"false"`, and finishes after Step 1's ConfigMap is applied again.

## Next steps

If you keep the cluster beyond this example, turn on its audit logs. EKS doesn't send control plane logs to Amazon CloudWatch Logs by default, and CloudWatch Logs charges for the logs it ingests and stores, as [CloudWatch logging](https://docs.aws.amazon.com/eks/latest/eksctl/cloudwatch-cluster-logging.html) in the `eksctl` documentation and [Send control plane logs to CloudWatch Logs](https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html) describe. To turn on the `audit` log type:

```bash
eksctl utils update-cluster-logging --cluster "$CLUSTER_NAME" --region "$AWS_REGION" \
  --enable-types audit --approve
```

To turn it off again, use `--disable-types audit` in place of `--enable-types audit`. The audit log goes to the CloudWatch Logs log group `/aws/eks/<cluster name>/cluster`, which EKS creates on its first write and which outlives the cluster and never expires. Create the log group yourself, with a retention period, before you turn the log on, as [Set up an Amazon EKS cluster for agent workloads](https://docs.aws.amazon.com/eks/latest/userguide/agents-cluster-setup.html) advises, or delete it after you delete the cluster. To also log each network policy decision, create a NodeClass that sets `networkPolicyEventLogs: Enabled` and a NodePool that uses it, and run the sandbox Pods on that NodePool's nodes, because the built-in node pools use the `default` NodeClass, as [Create a Node Class for Amazon EKS](https://docs.aws.amazon.com/eks/latest/userguide/create-node-class.html) describes. Each node then writes the decisions to a local file, which EKS Auto Mode doesn't export.

- See [Sandboxing on Amazon EKS](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing.html) for confidential mode, the per-Pod limits, and what sandbox Pods don't support.
- See {ref}`kuberay-agent-sandbox` for memory-snapshot suspend and resume.
- See [AWS Nitro Sandbox on Amazon EKS](https://agent-sandbox.sigs.k8s.io/docs/use-cases/examples/nitro-eks-sandbox/) in the Agent Sandbox documentation for a single `Sandbox` in an `isolated-sandbox` Pod, without Ray.
- See [AWS Nitro Sandbox on Amazon EKS Blueprints](https://aws-samples.github.io/sample-eks-nitro-sandbox) for more runnable examples of isolated and confidential Pods on Amazon EKS, including Agent Sandbox ones.
