---
myst:
  html_meta:
    description: "Deploy the Modal-compatible Ray Sandbox gRPC facade on Amazon EKS with KubeRay and Ray Serve, run each sandbox as an AWS Nitro Sandbox, and manage sandboxes with the Modal Python SDK."
---

(kuberay-modal-sandbox-eks-nitro-sandboxes)=

# Deploy Modal-compatible Ray Sandbox service on Amazon EKS with AWS Nitro Sandboxes

This guide deploys the Modal-compatible Ray Sandbox gRPC API on Amazon Elastic Kubernetes Service (EKS) with KubeRay and Ray Serve, and runs each sandbox with the {ref}`nitro-sandboxes backend <ray-core-sandboxes-nitro-sandboxes>`. Each sandbox is an [AWS Nitro Sandbox](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nitro-sandboxes.html), a lightweight virtual machine (VM) with its own Linux kernel, which runs beside the EC2 instance of its EKS node and which the AWS Nitro System isolates. The facade, its Serve configuration, and the Modal client are the same as in {ref}`kuberay-modal-sandbox`, which deploys them on Google Kubernetes Engine (GKE) with the `gvisor` backend. Read that guide first for how the facade works.

:::{warning}
Ray Sandboxes is an {ref}`alpha <api-stability-alpha>` library in the `ray.experimental.sandbox` package. The API can change or disappear in any release before it graduates to stable.
:::

## How does it differ from the GKE guide?

This guide differs from the GKE guide in the following ways:

- **Backend**: Worker Pods set `RAY_SANDBOX_BACKEND=nitro-sandboxes`. The backend in each worker Pod launches each sandbox with [Firecracker](https://github.com/firecracker-microvm/firecracker) through the node's Nitro Enclaves driver, so the image carries Firecracker and the tools that build the sandbox's guest image instead of gVisor.
- **Nodes**: The sandboxes run on a managed node group whose instance type supports Nitro Sandboxes, launched with Nitro Enclaves turned on and with a memory pool for sandboxes reserved at boot. The [Nitro Enclaves Kubernetes device plugin](https://docs.aws.amazon.com/enclaves/latest/user/kubernetes.html) gives each worker Pod the node's `/dev/nitro_enclaves` device.
- **Privileges**: The backend runs as root, because it gives each sandbox's Firecracker a user of its own, and gives each sandbox with `network="public"` a TAP device (a virtual network interface) and nftables rules in the worker Pod's network namespace. Firecracker doesn't run as root: it runs as that user and opens `/dev/nitro_enclaves` through the device's group, which the node's user data gives the device. So the worker container runs as user 0 with the `NET_ADMIN` capability, and the worker Pod turns on IPv4 forwarding in its network namespace. On GKE, worker containers run gVisor without root.
- **Guest kernel**: The backend boots the node's kernel in each sandbox, with an initial RAM disk that it builds from the node's kernel modules, so worker Pods mount the node's `/boot` and `/lib/modules` read-only.
- **Authentication**: This guide's RayCluster sets `authOptions` to turn on Ray's {ref}`token authentication <token-auth>`, which the GKE guide's manifest doesn't. KubeRay then generates a cluster token and gives it to every Ray container. Ray 2.61 and later, and the nightly image that this guide uses, turn token authentication on by default, but KubeRay 1.8.0 turns it off for a RayCluster that sets neither `authOptions.mode` nor `RAY_AUTH_MODE`. See {ref}`kuberay-auth`.
- **Resources**: A sandbox's memory comes from the node's Nitro Sandboxes pool, and its vCPUs share the node's vCPUs, both outside the worker Pod's cgroup, so Kubernetes doesn't count or limit them. In this guide's cluster, while a sandbox kept its 2 vCPUs busy for 30 seconds, the worker container's cgroup recorded about 1.6 seconds of CPU time. The facade still reserves Modal's `cpu` and `memory` requests in Ray for the actor that hosts each sandbox. See {ref}`ray-core-sandboxes-nitro-sandboxes-size`.

Ray runs the sandboxes itself here. A sandbox is a VM that a Ray worker Pod launches, not a Kubernetes Pod, so this guide doesn't use the `isolated-sandbox` runtime class that [Amazon EKS provides for sandbox Pods](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing.html).

The boundary protects the node, the worker Pod, and the other sandboxes from the code in a sandbox, not a sandbox from its worker Pod. The worker Pod runs every command and file call in its sandboxes, so anyone who can run commands in a worker Pod can reach its sandboxes' workloads. In {ref}`ray-core-sandboxes-nitro-sandboxes`, a Ray node is a worker Pod. See its {ref}`Security and isolation model <ray-core-sandboxes-nitro-sandboxes-isolation>`.

## Prerequisites

Make sure you have the following tools and packages before you start:

* `eksctl`, `kubectl`, and [Helm](https://helm.sh/) v3 or later installed.
* The AWS Command Line Interface (AWS CLI), with credentials that can create and delete an EKS cluster with a managed node group, a launch template, and an Amazon Elastic Container Registry (ECR) repository, and push images to the repository.
* Docker installed locally, to build the container image.
* Python 3.11 or later and the `modal` client package, installed with `pip install modal==1.7.0`, the version that this guide was tested with, on your local machine.

## Step 1: Create an EKS cluster

Set environment variables for the cluster's name and AWS Region:

```bash
export CLUSTER_NAME=ray-modal-nitro-sandboxes
export AWS_REGION=us-west-2
```

Create an EKS cluster without nodes. `eksctl` creates a virtual private cloud (VPC) for it, installs the default add-ons, and adds the cluster to your `kubeconfig`:

```bash
eksctl create cluster --name "$CLUSTER_NAME" --region "$AWS_REGION" \
    --version 1.36 --without-nodegroup
```

By default, the cluster's Kubernetes API server endpoint is public and isn't reachable directly from the VPC, as [Cluster Access](https://docs.aws.amazon.com/eks/latest/eksctl/vpc-cluster-access.html) in the `eksctl` documentation describes. Every `kubectl` command in this guide goes through it, including the Secret reads, the `kubectl exec` in Step 8, and the port forward to the facade. To accept requests only from the addresses where you run `kubectl`, restrict the public endpoint to their Classless Inter-Domain Routing (CIDR) blocks, and turn on the private endpoint, through which the nodes then reach the API server. Replace `<your-cidr>` with the CIDR blocks, separated by commas, such as `203.0.113.25/32`:

```bash
eksctl utils update-cluster-vpc-config --cluster "$CLUSTER_NAME" --region "$AWS_REGION" \
    --public-access=true --private-access=true --public-access-cidrs=<your-cidr> --approve
```

Without `--approve`, `eksctl` only shows the change. With it, `eksctl` makes two cluster updates, one for the endpoints and one for the CIDR blocks, and waits for each. In this guide's tests, the two took 8 to 10 minutes. If you restrict the public endpoint, keep the private endpoint on, because the nodes that Step 3 creates must reach the API server to join the cluster.

## Step 2: Create a launch template for the sandbox nodes

A node that runs Nitro Sandboxes needs an instance type that supports them, launched with Nitro Enclaves turned on, and a host kernel with Nitro Sandbox support, which Amazon Linux 2023 (AL2023) has from kernel 6.18.51. See [Considerations and limitations](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nitro-sandboxes.html) in the Amazon EC2 User Guide and [Host kernel](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-ami-create-update.html) in the Amazon EKS User Guide. This guide uses `m7i.4xlarge` nodes, which have 16 vCPUs and 64 GiB of memory, with the EKS-optimized AL2023 Amazon Machine Image (AMI) that the managed node group picks.

The node's user data has two parts, in the multi-part Multipurpose Internet Mail Extensions (MIME) format that EKS needs to merge it with its own. See [Amazon EC2 user data](https://docs.aws.amazon.com/eks/latest/userguide/launch-templates.html). The NodeConfig part configures `kubelet` to accept Pods that set `net.ipv4.ip_forward`, which Kubernetes counts as an [unsafe sysctl](https://kubernetes.io/docs/tasks/administer-cluster/sysctl-cluster/). At the node's first boot, the script part reserves a 16 GiB memory pool for sandboxes on non-uniform memory access (NUMA) node 0, gives the node's `/dev/nitro_enclaves` a group of its own, sets the node's sandbox slots to 20 at every boot before `kubelet` starts, and reboots once so that the kernel reserves the pool and the group applies. For how to size the pool and the slots, see {ref}`Prepare a node <ray-core-sandboxes-nitro-sandboxes-prepare>`.

```bash
cat > node-userdata.mime <<'EOF'
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="==RAYNITRO=="

--==RAYNITRO==
Content-Type: application/node.eks.aws

---
apiVersion: node.eks.aws/v1alpha1
kind: NodeConfig
spec:
  kubelet:
    config:
      allowedUnsafeSysctls:
        - net.ipv4.ip_forward

--==RAYNITRO==
Content-Type: text/x-shellscript; charset="us-ascii"

#!/bin/bash
# Prepare a Nitro Sandboxes node for Ray worker Pods, once: a 16 GiB memory
# pool, a group of its own for /dev/nitro_enclaves, and 20 slots at every boot.
set -euo pipefail
exec >> /var/log/ray-nitro-prepare.log 2>&1
[ -e /var/lib/ray-nitro-prepared ] && exit 0
grubby --update-kernel=ALL --args="nitro_enclaves.mempool=16G@0"
groupadd --system --gid 1879049216 ray-nitro-sandboxes
echo 'KERNEL=="nitro_enclaves", GROUP="ray-nitro-sandboxes", MODE="0660"' \
    > /etc/udev/rules.d/90-ray-nitro-sandboxes.rules
cat > /etc/systemd/system/nitro-sandbox-slots.service <<'UNIT'
[Unit]
Description=Raise the Nitro Sandbox slots to 20
Before=kubelet.service

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'echo 20 > /sys/class/misc/nitro_enclaves/pcie_slots'
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
systemctl enable nitro-sandbox-slots.service
touch /var/lib/ray-nitro-prepared
reboot

--==RAYNITRO==--
EOF
```

The backend runs each sandbox's Firecracker as a user of its own, not as root, and Firecracker opens `/dev/nitro_enclaves` through the device's group, as {ref}`How does Firecracker run? <ray-core-sandboxes-nitro-sandboxes-firecracker>` describes. The backend refuses to start Firecracker while that group is `root`, which it is on the node, so the script creates the `ray-nitro-sandboxes` group and adds a udev rule that gives the device to it, as {ref}`Prepare a node <ray-core-sandboxes-nitro-sandboxes-prepare>` does. When the device plugin adds the device to a worker container, the container runtime creates the container's device node. EKS nodes run containerd, whose `device_ownership_from_security_context` setting is `false` by default, as in [containerd's CRI configuration](https://github.com/containerd/containerd/blob/v2.3.7/docs/cri/config.md). With that setting, the device node in the container gets the group of the node's device, as [Non-root containers and devices](https://kubernetes.io/blog/2021/11/09/non-root-containers-and-devices/) in the Kubernetes blog describes. In this guide's cluster, it also got the node device's mode, 660. The container sees the group by its ID, so the container image needs no entry for it. The script fixes that ID at 1879049216, right after the user IDs that the backend gives Firecracker by default, in a range that [systemd's UID and GID allocation](https://systemd.io/UIDS-GIDS/) leaves unused, so that no group of the node or of the Ray image has it. Every process in the group can launch Nitro Sandboxes, so add no user to it.

Create the launch template with the instance type, Nitro Enclaves turned on, the instance metadata options, the user data, and an encrypted 80 GiB root volume. The root volume holds the container images and each worker container's file system, where the backend keeps its image cache, the guest image, and the sandboxes' scratch disks, which hold what the code in the sandboxes writes. With `"Encrypted": true`, EC2 encrypts the volume with your account's default AWS Key Management Service (AWS KMS) key for Amazon EBS even if your account doesn't encrypt new volumes by default, as [Use encryption with EBS-backed AMIs](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/AMIEncryption.html) in the Amazon EC2 User Guide describes:

```bash
export LT_ID=$(aws ec2 create-launch-template --region "$AWS_REGION" \
    --launch-template-name "${CLUSTER_NAME}-nitro-sandboxes" \
    --launch-template-data "{\"InstanceType\":\"m7i.4xlarge\",\"EnclaveOptions\":{\"Enabled\":true},\"MetadataOptions\":{\"HttpTokens\":\"required\",\"HttpPutResponseHopLimit\":1},\"BlockDeviceMappings\":[{\"DeviceName\":\"/dev/xvda\",\"Ebs\":{\"VolumeSize\":80,\"VolumeType\":\"gp3\",\"Encrypted\":true}}],\"UserData\":\"$(base64 < node-userdata.mime | tr -d '\n')\"}" \
    --query LaunchTemplate.LaunchTemplateId --output text)
echo "$LT_ID"
```

`MetadataOptions` makes the node's instance metadata service accept only Instance Metadata Service Version 2 (IMDSv2) requests, with a hop limit of 1, so that only Pods on the node's own network reach the service and the node's IAM role credentials. The RayCluster's Pods and the KubeRay operator's Pod have network namespaces of their own, one hop further away, so they can't reach it, as [Restrict access to the instance profile assigned to the worker node](https://docs.aws.amazon.com/eks/latest/best-practices/identity-and-access-management.html) in the Amazon EKS Best Practices Guide describes. That matters here, because code in a worker container runs as root with `NET_ADMIN`. The EKS page on launch templates that the user data paragraph links recommends a hop limit of 2 for node groups whose containers use IMDSv2. The Pods that this guide deploys don't need the instance metadata service, so the template sets 1.

## Step 3: Create the sandbox node group

Create a managed node group from the launch template. The `aws-nitro-enclaves-k8s-dp: enabled` label tells the device plugin in Step 4 to run on the group's nodes:

```bash
cat > nodegroup.yaml <<EOF
apiVersion: eksctl.io/v1alpha5
kind: ClusterConfig
metadata:
  name: ${CLUSTER_NAME}
  region: ${AWS_REGION}
managedNodeGroups:
  - name: nitro-sandboxes
    amiFamily: AmazonLinux2023
    desiredCapacity: 1
    minSize: 1
    maxSize: 1
    privateNetworking: true
    labels:
      ray.io/nitro-sandboxes: "true"
      aws-nitro-enclaves-k8s-dp: enabled
    launchTemplate:
      id: ${LT_ID}
      version: "1"
EOF
eksctl create nodegroup -f nodegroup.yaml
```

`eksctl` waits until the node joins the cluster. Check that its kernel is 6.18.51 or later:

```bash
kubectl get nodes -l ray.io/nitro-sandboxes=true -o wide
```

The `KERNEL-VERSION` column shows the node's kernel, `6.18.65-130.183.amzn2023.x86_64` when this guide was tested. If it's earlier than 6.18.51, the node can't run Nitro Sandboxes. Delete the node group, and see [Host kernel](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-ami-create-update.html) in the Amazon EKS User Guide for the kernels that support them.

## Step 4: Install the Nitro Enclaves device plugin

Deploy the device plugin, as in [Using Nitro Enclaves with Amazon EKS](https://docs.aws.amazon.com/enclaves/latest/user/kubernetes.html), and wait for it to run:

```bash
kubectl apply -f https://raw.githubusercontent.com/aws/aws-nitro-enclaves-k8s-device-plugin/v0.4.2/aws-nitro-enclaves-k8s-ds.yaml
kubectl -n kube-system rollout status daemonset/aws-nitro-enclaves-k8s-daemonset
```

This guide was tested with the plugin image `public.ecr.aws/aws-nitro-enclaves/aws-nitro-enclaves-k8s-device-plugin:0.4.2`, which the manifest names. The plugin advertises the device as the `aws.ec2.nitro/nitro_enclaves` resource. Its manifest sets `MAX_ENCLAVES_PER_NODE` to 4, the most it supports, so up to four worker Pods that each request one device run on a node. The kubelet adds the devices to the node's allocatable resources after the plugin registers, so wait until the node advertises all four:

```bash
kubectl wait node -l ray.io/nitro-sandboxes=true \
    --for=jsonpath='{.status.allocatable.aws\.ec2\.nitro/nitro_enclaves}'=4 --timeout=2m
```

The output names the node and ends with `condition met`. A worker Pod needs one device however many sandboxes it runs.

## Step 5: Install the KubeRay operator

Install KubeRay 1.6 or later, which has the `authOptions` field that Step 7 uses to turn on Ray's token authentication:

```bash
helm repo add kuberay https://ray-project.github.io/kuberay-helm/
helm repo update
helm install kuberay-operator kuberay/kuberay-operator --version 1.8.0
```

## Step 6: Build and push a Ray image with the backend's tools

Every worker Pod that runs sandboxes needs the tools that the {ref}`backend's requirements <ray-core-sandboxes-nitro-sandboxes-requirements>` list. The backend looks for them in the system directories, such as `/usr/local/bin` and `/usr/bin`, not on the worker's `$PATH`, and refuses a tool that a user other than root could change:

* `firecracker`: Version 1.18 or later, which drives the node's Nitro Enclaves driver.
* `mkfs.erofs`: Version 1.7 or later from `erofs-utils`, which Ray uses to cache container images as Enhanced Read-Only File System (EROFS) root filesystems.
* `dracut` and `modinfo`: From `dracut-core` and `kmod`, which build the guest's initial RAM disk from the node's kernel.
* `mkfs.ext4`: From `e2fsprogs`, which formats each sandbox's scratch disk.
* `ip` and `nft`: From `iproute2` and `nftables`. The guest image includes `ip`, and the backend runs both to connect `network="public"` sandboxes and filter their traffic.

Create a `Dockerfile` that adds these tools to the Ray image. Ray's Ubuntu 22.04 base images ship an older `erofs-utils` package, so the first stage compiles `erofs-utils` from source, and it checks the Firecracker release against its published checksum:

```dockerfile
ARG EROFS_UTILS_VERSION=1.9.4
ARG FIRECRACKER_VERSION=1.18.0

FROM rayproject/ray:nightly-py312 AS build
ARG EROFS_UTILS_VERSION
ARG FIRECRACKER_VERSION
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends autoconf automake ca-certificates \
        curl gcc libtool liblz4-dev make pkg-config uuid-dev

# Build erofs-utils 1.7 or later from source.
RUN curl -fsSL "https://github.com/erofs/erofs-utils/archive/refs/tags/v${EROFS_UTILS_VERSION}.tar.gz" \
        | tar -xz -C /tmp \
    && cd "/tmp/erofs-utils-${EROFS_UTILS_VERSION}" \
    && ./autogen.sh \
    && ./configure --disable-fuse --prefix=/out \
    && make -j"$(nproc)" \
    && make install

# Download Firecracker and check it against its published checksum. The image
# doesn't need the jailer from the same archive.
RUN cd /tmp \
    && ARCH=$(uname -m) \
    && RELEASE="https://github.com/firecracker-microvm/firecracker/releases/download/v${FIRECRACKER_VERSION}" \
    && curl -fsSLO "${RELEASE}/firecracker-v${FIRECRACKER_VERSION}-${ARCH}.tgz" \
    && curl -fsSLO "${RELEASE}/firecracker-v${FIRECRACKER_VERSION}-${ARCH}.tgz.sha256.txt" \
    && sha256sum -c "firecracker-v${FIRECRACKER_VERSION}-${ARCH}.tgz.sha256.txt" \
    && tar -xzf "firecracker-v${FIRECRACKER_VERSION}-${ARCH}.tgz" \
    && install -m 755 "release-v${FIRECRACKER_VERSION}-${ARCH}/firecracker-v${FIRECRACKER_VERSION}-${ARCH}" /out/bin/firecracker

FROM rayproject/ray:nightly-py312
COPY --from=build /out/bin/ /usr/local/bin/

# Install the other tools that the nitro-sandboxes backend runs.
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends dracut-core kmod e2fsprogs iproute2 nftables \
    && rm -rf /var/lib/apt/lists/*
USER ray
```

The image doesn't include Firecracker's jailer, because the jailer needs a capability that this guide doesn't give the worker container. The jailer starts Firecracker in a chroot in a mount namespace of its own, as its [documentation](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/jailer.md) describes, and creating a mount namespace takes the `CAP_SYS_ADMIN` capability, as the [unshare(2)](https://man7.org/linux/man-pages/man2/unshare.2.html) manual page says. With `CAP_SYS_ADMIN`, code in the worker container could also mount file systems. Without the jailer, the backend starts each sandbox's Firecracker itself, as a user and group of its own, without capabilities, with the no-new-privileges flag, under Firecracker's own seccomp filters, and with limits on its open files, threads, and file sizes. In a Pod, the backend can't give Firecracker a cgroup of its own, so Firecracker's process counts against the worker container's CPU and memory limits, and `RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER_MEMORY` doesn't apply. See {ref}`How does Firecracker run? <ray-core-sandboxes-nitro-sandboxes-firecracker>`.

Create an ECR repository and push the image to it. The `m7i.4xlarge` nodes are x86_64, so build for `linux/amd64`:

```bash
export ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
export REPO_URI="${ACCOUNT_ID}.dkr.ecr.${AWS_REGION}.amazonaws.com/ray-sandbox"
export IMAGE_URI="${REPO_URI}:nightly-py312-nitro-sandboxes"

aws ecr create-repository --region "$AWS_REGION" --repository-name ray-sandbox
aws ecr get-login-password --region "$AWS_REGION" \
    | docker login --username AWS --password-stdin "${REPO_URI%%/*}"
docker build --platform linux/amd64 -t "$IMAGE_URI" .
docker push "$IMAGE_URI"
```

The nodes that `eksctl` creates can pull from ECR repositories in the account.

## Step 7: Create the API token Secret and deploy the RayService

Generate a random token for the gRPC facade and store it in a Kubernetes Secret, as in the GKE guide:

```bash
export RAY_SANDBOX_API_TOKEN=$(openssl rand -hex 32)
kubectl create secret generic ray-sandbox-token \
    --from-literal=api-token="$RAY_SANDBOX_API_TOKEN"
```

Create a `ray-service.modal-sandbox.yaml` file with the following manifest. The apply command at the end of this step replaces the `<your-image-uri>` placeholder with the `$IMAGE_URI` you built in Step 6, and `<your-vpc-cidr>` with the cluster's VPC address ranges:

```yaml
apiVersion: ray.io/v1
kind: RayService
metadata:
  name: rayservice-modal-sandbox
spec:
  serveConfigV2: |
    grpc_options:
      port: 9000
      grpc_servicer_functions:
        - ray.experimental.sandbox.http.grpc_facade.add_servicers_to_server
    applications:
      - name: sandbox-facade
        route_prefix: /
        import_path: ray.experimental.sandbox.http.grpc_app:build_app
        args:
          advertise_url: http://127.0.0.1:9000
          max_ttl_seconds: 86400
  rayClusterConfig:
    rayVersion: '2.58.0'
    authOptions:
      mode: token
    headGroupSpec:
      rayStartParams:
        num-cpus: "0"
      template:
        spec:
          automountServiceAccountToken: false
          nodeSelector:
            ray.io/nitro-sandboxes: "true"
          containers:
            - name: ray-head
              image: <your-image-uri>
              imagePullPolicy: IfNotPresent
              env:
                - name: RAY_SANDBOX_API_TOKEN
                  valueFrom:
                    secretKeyRef:
                      name: ray-sandbox-token
                      key: api-token
              ports:
                - containerPort: 6379
                  name: gcs-server
                - containerPort: 8265
                  name: dashboard
                - containerPort: 10001
                  name: client
                - containerPort: 8000
                  name: serve
                - containerPort: 9000
                  name: serve-grpc
              resources:
                limits:
                  cpu: "4"
                  memory: "8Gi"
                requests:
                  cpu: "2"
                  memory: "4Gi"
    workerGroupSpecs:
      - groupName: sandbox-workers
        replicas: 1
        minReplicas: 1
        maxReplicas: 3
        rayStartParams: {}
        template:
          spec:
            automountServiceAccountToken: false
            nodeSelector:
              ray.io/nitro-sandboxes: "true"
            securityContext:
              sysctls:
                - name: net.ipv4.ip_forward
                  value: "1"
            containers:
              - name: ray-worker
                image: <your-image-uri>
                imagePullPolicy: IfNotPresent
                env:
                  - name: RAY_SANDBOX_BACKEND
                    value: nitro-sandboxes
                  - name: RAY_SANDBOX_EGRESS_DENY
                    value: <your-vpc-cidr>
                  - name: RAY_SANDBOX_API_TOKEN
                    valueFrom:
                      secretKeyRef:
                        name: ray-sandbox-token
                        key: api-token
                ports:
                  - containerPort: 8000
                    name: serve
                  - containerPort: 9000
                    name: serve-grpc
                securityContext:
                  runAsUser: 0
                  runAsGroup: 0
                  capabilities:
                    add: ["NET_ADMIN"]
                  seccompProfile:
                    type: RuntimeDefault
                resources:
                  limits:
                    cpu: "8"
                    memory: "16Gi"
                    aws.ec2.nitro/nitro_enclaves: "1"
                  requests:
                    cpu: "4"
                    memory: "8Gi"
                    aws.ec2.nitro/nitro_enclaves: "1"
                volumeMounts:
                  - name: dev-net-tun
                    mountPath: /dev/net/tun
                  - name: host-boot
                    mountPath: /boot
                    readOnly: true
                  - name: host-modules
                    mountPath: /lib/modules
                    readOnly: true
            volumes:
              - name: dev-net-tun
                hostPath:
                  path: /dev/net/tun
                  type: CharDevice
              - name: host-boot
                hostPath:
                  path: /boot
                  type: Directory
              - name: host-modules
                hostPath:
                  path: /lib/modules
                  type: Directory
```

The `serveConfigV2`, the ports, and `num-cpus: "0"` on the head Pod work as in the GKE guide. The other key parts of this configuration include the following:

* `authOptions`: Turns on Ray's {ref}`token authentication <kuberay-auth>`. KubeRay generates a cluster token and gives it to every Ray container. The facade's API token is separate.
* `nodeSelector`: Places the head and worker Pods on the sandbox node group, which is the only node group in this guide's cluster. The worker Pods also request the device, which only nodes that run the device plugin have.
* `RAY_SANDBOX_BACKEND`: Selects the `nitro-sandboxes` backend in the worker Pods, where `SandboxRuntime` creates the sandboxes.
* `RAY_SANDBOX_EGRESS_DENY`: Blocks the cluster's VPC address ranges for every sandbox, even one whose allowlist names an address in them. See {ref}`Restrict egress to an allowlist <ray-sandbox-egress-allowlist>`.
* `runAsUser: 0` and `NET_ADMIN`: Run the worker container as root, which the backend needs to give each sandbox's Firecracker a user and limits of its own, and give it the capability to add TAP devices and nftables rules in the Pod's network namespace. The container gets no other added capability, and it can't load kernel modules or mount file systems. Worker Pods on one node don't see each other's sandboxes, so two of them can give the same user to two sandboxes at once, as {ref}`How does Firecracker run? <ray-core-sandboxes-nitro-sandboxes-firecracker>` describes.
* `seccompProfile`: Filters the worker container's system calls with the container runtime's default seccomp profile, as [Seccomp and Kubernetes](https://kubernetes.io/docs/reference/node/seccomp/) describes. Without it, the worker container in this guide's cluster ran without a seccomp filter. Firecracker adds its own filters to the container's.
* `aws.ec2.nitro/nitro_enclaves: "1"`: Requests one device from the device plugin, which adds the node's `/dev/nitro_enclaves` to the container, with the group that the node's user data gave it.
* `sysctls` and `/dev/net/tun`: Turn on IPv4 forwarding in the worker Pod's network namespace, which the backend checks before it connects a `network="public"` sandbox, and mount the node's `/dev/net/tun` so that the backend can create TAP devices.
* `/boot` and `/lib/modules`: Mount the node's kernel and its modules read-only, from which the backend builds the guest image on first use.

Apply the manifest:

```bash
VPC_ID=$(aws eks describe-cluster --name "$CLUSTER_NAME" --region "$AWS_REGION" \
    --query cluster.resourcesVpcConfig.vpcId --output text)
export VPC_CIDR=$(aws ec2 describe-vpcs --vpc-ids "$VPC_ID" --region "$AWS_REGION" \
    --query "join(',', Vpcs[0].CidrBlockAssociationSet[?CidrBlockState.State=='associated'].CidrBlock)" \
    --output text)
sed -e "s|<your-image-uri>|${IMAGE_URI}|g" -e "s|<your-vpc-cidr>|${VPC_CIDR}|g" \
    ray-service.modal-sandbox.yaml | kubectl apply -f -
```

## Step 8: Verify the RayService deployment

Wait until the RayCluster's Pods are running and the RayService reports `Ready`:

```bash
kubectl get pods -l ray.io/is-ray-node=yes
kubectl get rayservice rayservice-modal-sandbox
```

Check what a worker container sees: user 0, the device with its group ID and mode, IPv4 forwarding, the node's sandbox slots, and the node's kernel:

```bash
WORKER=$(kubectl get pods -l ray.io/node-type=worker -o name | head -1)
kubectl exec "$WORKER" -c ray-worker -- sh -c 'id -u; stat -c "%n %g %a" /dev/nitro_enclaves;
    cat /proc/sys/net/ipv4/ip_forward /sys/class/misc/nitro_enclaves/pcie_slots; uname -r'
```

The output is similar to the following:

```text
0
/dev/nitro_enclaves 1879049216 660
1
20
6.18.65-130.183.amzn2023.x86_64
```

If the device's group ID is 0, or its mode doesn't give the group read and write access, the backend refuses to create sandboxes. Either the node's udev rule didn't apply, or containerd sets device ownership from the container's `runAsUser` and `runAsGroup`.

Forward local port 9000 to the `serve-grpc` port on `rayservice-modal-sandbox-serve-svc`:

```bash
kubectl port-forward svc/rayservice-modal-sandbox-serve-svc 9000:9000
```

## Step 9: Run sandboxes with the Modal Python SDK

Open a second terminal and configure the Modal SDK environment variables:

```bash
export MODAL_SERVER_URL=http://127.0.0.1:9000
export MODAL_SANDBOX_V2=0
export RAY_SANDBOX_API_TOKEN=$(kubectl get secret ray-sandbox-token -o jsonpath='{.data.api-token}' | base64 -d)
```

Save the `run_modal_sandbox.py` script from Step 6 of {ref}`kuberay-modal-sandbox`, and run it with `MODAL_SERVER_URL` set on the same command line. The script doesn't check the variable, and without it, the Modal SDK connects to the server that your `.modal.toml` profile names, or by default to Modal's hosted service, and sends it the API token:

```bash
MODAL_SERVER_URL=http://127.0.0.1:9000 python3 run_modal_sandbox.py
```

The output is similar to the following. The `Platform` line shows the node's kernel, which the backend boots in the sandbox's VM:

```text
Exit code: 0
Stdout:
Python: 3.12.16
Platform: Linux-6.18.65-130.183.amzn2023.x86_64-x86_64-with-glibc2.41
Read from /workspace/result.txt:
Python: 3.12.16
Platform: Linux-6.18.65-130.183.amzn2023.x86_64-x86_64-with-glibc2.41
```

The first sandbox on a worker Pod takes longer, because the backend builds the guest image and caches the container image first. It keeps both in the worker container's file system, so a new worker container builds and caches them again.

(kuberay-modal-sandbox-eks-nitro-sandboxes-client-access)=
## Give other people access to the service

Steps 8 and 9 use your own access to the cluster, which can read every Secret in the namespace and run commands in the Pods. KubeRay keeps the cluster token in a Secret named after the RayCluster and gives it to every Ray container, so that access holds both tokens. A Modal client needs only the port forward to the facade and the `ray-sandbox-token` Secret. Create a Role and a RoleBinding that grant a Kubernetes group only those:

```bash
kubectl apply -f - <<'EOF'
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: modal-sandbox-client
  namespace: default
rules:
  # Resolve the Service to one of its Pods, as kubectl port-forward does.
  - apiGroups: [""]
    resources: ["services"]
    resourceNames: ["rayservice-modal-sandbox-serve-svc"]
    verbs: ["get"]
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get", "list"]
  - apiGroups: [""]
    resources: ["pods/portforward"]
    verbs: ["create"]
  # Read the facade's API token Secret, and no other Secret.
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["ray-sandbox-token"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: modal-sandbox-client
  namespace: default
subjects:
  - kind: Group
    name: modal-sandbox-clients
    apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: Role
  name: modal-sandbox-client
  apiGroup: rbac.authorization.k8s.io
EOF
```

The Role grants nothing on `pods/exec`, `pods/attach`, or any other Secret, so a client can't read the cluster token from KubeRay's Secret or from a Ray container. To resolve the Service, `kubectl port-forward` reads it, lists the Pods that it selects, and reads the Pod it picks, so the Role needs `get` on the Service and `get` and `list` on Pods. A client that can read the Pods sees which Secrets their environment variables name, but not the values.

`resourceNames` can also narrow `pods/portforward` to named Pods, as [Referring to resources](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources) in the Kubernetes documentation describes, but the head and worker Pods' names change whenever KubeRay re-creates them, so the namespace bounds the port forward instead. A client can forward to any port of any Pod in the namespace, not only to the facade's port. In this guide's cluster, the namespace also holds the KubeRay operator's Pod, which Step 5 installs in `default`. To keep clients to the RayCluster's Pods, deploy the RayService in a namespace of its own.

Map each client's IAM principal to the `modal-sandbox-clients` group with an EKS access entry, as in [Create access entries](https://docs.aws.amazon.com/eks/latest/userguide/creating-access-entries.html) in the Amazon EKS User Guide. The cluster that `eksctl` creates accepts access entries, because its authentication mode is `API_AND_CONFIG_MAP`, as [EKS Access Entries](https://docs.aws.amazon.com/eks/latest/eksctl/access-entries.html) in the `eksctl` documentation describes. Replace `<client-role-arn>` with the Amazon Resource Name (ARN) of the client's IAM role:

```bash
aws eks create-access-entry --cluster-name "$CLUSTER_NAME" --region "$AWS_REGION" \
    --principal-arn <client-role-arn> --type STANDARD --kubernetes-groups modal-sandbox-clients
```

The client's IAM principal also needs permission for `eks:DescribeCluster` on the cluster, which `aws eks update-kubeconfig` calls to add the cluster to its `kubeconfig`. If you restricted the public endpoint in Step 1, run Step 1's endpoint command again with your CIDR blocks and the clients', separated by commas. The client then runs the port forward of Step 8 and Step 9 as written.

## Configure sandbox networking

The Modal SDK's network settings map onto Ray Sandbox network modes and egress allowlists as in the GKE guide's [networking section](modal-sandbox.md#configure-sandbox-networking). With the `nitro-sandboxes` backend, the worker Pod's network namespace filters a sandbox's traffic, outside the VM. In this guide's cluster, sandboxes reached the following destinations with each setting:

| Modal SDK setting | Public internet, port 443 | Instance metadata service | Kubernetes API Service | Ray head Pod | Node's `kubelet` |
| --- | --- | --- | --- | --- | --- |
| No network setting | Reached | Rejected | Dropped | Dropped | Dropped |
| `block_network=True` | No network | No network | No network | No network | No network |
| `outbound_cidr_allowlist=["internet:443"]` | Reached | Rejected | Dropped | Dropped | Dropped |
| `_experimental_set_outbound_network_policy(outbound_cidr_allowlist=[])` on that sandbox | Dropped | Rejected | Dropped | Dropped | Dropped |

`modal` 1.7 warns that `outbound_cidr_allowlist` and `_experimental_set_outbound_network_policy` are deprecated in favor of `outbound_policy` and `set_outbound_policy`. Use them anyway, and don't pass `outbound_policy`. The facade implements the deprecated settings, not their replacements, so it doesn't apply `outbound_policy`, and it doesn't implement `set_outbound_policy`.

:::{warning}
A sandbox created with only `outbound_policy` gets the default allowlist, the public internet, as though you passed no network setting, because `modal` 1.7.0 then sends open network access and puts the policy in a field that the facade doesn't read.
:::

## Limitations

The limitations of the {ref}`GKE guide <kuberay-modal-sandbox>` apply. The `nitro-sandboxes` backend adds the following:

* **No GPUs, mounts, checkpoints, or pause and resume**: A Nitro Sandbox doesn't support GPU passthrough, snapshot and restore, or pause and resume, and the backend refuses mounts. See {ref}`What doesn't the backend support? <ray-core-sandboxes-nitro-sandboxes-unsupported>`.
* **Four worker Pods per node**: The device plugin advertises at most four devices per node, so at most four worker Pods run on a node. The Pods' CPU requests can lower that number. On this guide's `m7i.4xlarge` node, the head Pod, three worker Pods, the KubeRay operator, and the system Pods request 14.66 of the node's 15.89 allocatable CPUs, so a fourth worker Pod doesn't fit. Each worker Pod can run many sandboxes.
* **Pool memory in the node's allocatable memory**: Kubernetes counts the memory pool in the node's allocatable memory, so it can schedule Pods whose requests use the memory that sandboxes need. Size the requests of the Pods on the sandbox nodes to leave the pool free.
* **Other Pods on the sandbox nodes**: The sandbox node group is the only node group in this guide's cluster, so CoreDNS, the KubeRay operator, and the system Pods run on its nodes, beside worker containers that run as root with `NET_ADMIN`. To keep other Pods off the sandbox nodes, add a second node group without Nitro Enclaves for CoreDNS, the operator, and your other workloads, then taint the sandbox node group, and add a toleration for the taint to the head and worker Pods and to the device plugin's DaemonSet. A taint on the only node group leaves CoreDNS and the operator with no node to run on.

## Clean up

Delete the RayService, Secret, KubeRay operator, cluster, launch template, and ECR repository when you finish. Stop the port forward with Ctrl+C, and run the following commands in the first terminal, where Steps 1 and 2 set `CLUSTER_NAME`, `AWS_REGION`, and `LT_ID`. With `--wait`, `eksctl` returns only after it deletes all of the cluster's resources, including the VPC that Step 1 created:

```bash
kubectl delete rayservice rayservice-modal-sandbox
kubectl delete secret ray-sandbox-token
helm uninstall kuberay-operator
eksctl delete cluster --name "$CLUSTER_NAME" --region "$AWS_REGION" --wait
aws ec2 delete-launch-template --region "$AWS_REGION" --launch-template-id "$LT_ID"
aws ecr delete-repository --region "$AWS_REGION" --repository-name ray-sandbox --force
```

## Next steps

* See {ref}`ray-core-sandboxes-nitro-sandboxes` for the backend's settings, sizing, and troubleshooting.
* See {ref}`ray-core-sandboxes` for the full Ray Sandboxes architecture and to compare the backends.
* See {ref}`kuberay-rayservice` for more information on managing RayService deployments.
