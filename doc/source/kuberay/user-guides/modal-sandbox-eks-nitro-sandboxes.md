---
myst:
  html_meta:
    description: "Deploy the Modal-compatible Ray Sandbox gRPC facade on Amazon EKS with KubeRay and Ray Serve, run each sandbox as an AWS Nitro Sandbox, and manage sandboxes with the Modal Python SDK."
---

(kuberay-modal-sandbox-eks-nitro-sandboxes)=

# Deploy Modal-compatible Ray Sandbox service on Amazon EKS with AWS Nitro Sandboxes

This guide deploys the Modal-compatible Ray Sandbox gRPC API on Amazon Elastic Kubernetes Service (EKS) with KubeRay and Ray Serve, and runs each sandbox with the {ref}`nitro-sandboxes backend <ray-core-sandboxes-nitro-sandboxes>`. Each sandbox is an [AWS Nitro Sandbox](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nitro-sandboxes.html), a lightweight virtual machine (VM) with its own Linux kernel, which runs beside the EC2 instance of its EKS node and which the AWS Nitro System isolates. The facade, its Serve configuration, and the Modal client are the same as in {ref}`kuberay-modal-sandbox`. Read that guide first for how the facade works.

:::{warning}
Ray Sandboxes is an {ref}`alpha <api-stability-alpha>` library in the `ray.experimental.sandbox` package. The API can change or disappear in any release before it graduates to stable.
:::

## How does this deployment work?

The cluster that this guide creates runs the facade with the `nitro-sandboxes` backend as follows:

- **Backend**: Worker Pods set `RAY_SANDBOX_BACKEND=nitro-sandboxes`. The backend in each worker Pod launches each sandbox with [Firecracker](https://github.com/firecracker-microvm/firecracker) through the node's Nitro Enclaves driver, so the image carries Firecracker and the tools that build the sandbox's guest image.
- **Nodes**: The sandboxes run on a managed node group whose instance type supports Nitro Sandboxes, launched with Nitro Enclaves turned on and with a memory pool for sandboxes reserved at boot. The [Nitro Enclaves Kubernetes device plugin](https://docs.aws.amazon.com/enclaves/latest/user/kubernetes.html) gives each worker Pod the node's `/dev/nitro_enclaves` device.
- **Privileges**: The backend runs as root, because it gives each sandbox's Firecracker a user of its own, and gives each sandbox with `network="public"` a TAP device (a virtual network interface) and nftables rules in the worker Pod's network namespace. Firecracker doesn't run as root: it runs as that user and opens `/dev/nitro_enclaves` through the device's group, which the node's user data gives the device. So the worker container runs as user 0 with the `NET_ADMIN` capability, and the worker Pod turns on IPv4 forwarding in its network namespace.
- **Guest kernel**: The backend boots the node's kernel in each sandbox, with an initial RAM disk that it builds from the node's kernel modules, so worker Pods mount the node's `/boot` and `/lib/modules` read-only.
- **Authentication**: This guide's RayCluster sets `authOptions` to turn on Ray's {ref}`token authentication <token-auth>`. KubeRay then generates a cluster token and gives it to every Ray container. Ray 2.61 and later, and the nightly image that this guide uses, turn token authentication on by default, but KubeRay 1.8.0 turns it off for a RayCluster that sets neither `authOptions.mode` nor `RAY_AUTH_MODE`. See {ref}`kuberay-auth`.
- **Resources**: A sandbox's memory comes from the node's Nitro Sandboxes pool, and its vCPUs share the node's vCPUs, both outside the worker Pod's cgroup, so Kubernetes doesn't count or limit them. The worker container's cgroup records little of the CPU time that a sandbox's vCPUs use. The facade still reserves Modal's `cpu` and `memory` requests in Ray for the actor that hosts each sandbox. See {ref}`ray-core-sandboxes-nitro-sandboxes-size`.

Ray runs the sandboxes itself here. A sandbox is a VM that a Ray worker Pod launches, not a Kubernetes Pod, so this guide doesn't use the `isolated-sandbox` runtime class that [Amazon EKS provides for sandbox Pods](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing.html).

The boundary protects the node, the worker Pod, and the other sandboxes from the code in a sandbox, not a sandbox from its worker Pod. The worker Pod runs every command and file call in its sandboxes, so anyone who can run commands in a worker Pod can reach its sandboxes' workloads. In {ref}`ray-core-sandboxes-nitro-sandboxes`, a Ray node is a worker Pod. See its {ref}`Security and isolation model <ray-core-sandboxes-nitro-sandboxes-isolation>`.

## Prerequisites

Make sure you have the following tools and packages before you start:

* `eksctl`, `kubectl`, and [Helm](https://helm.sh/) v3 or later installed.
* The AWS Command Line Interface (AWS CLI), with credentials that can create and delete an EKS cluster with a managed node group, a launch template, and an Amazon Elastic Container Registry (ECR) repository, and push images to the repository.
* Docker installed locally, to build the container image.
* Python 3.11 or later and the `modal` client package, installed with `pip install modal==1.7.0` on your local machine.

This guide pins Kubernetes 1.36 on Amazon EKS, Firecracker 1.19.0, the Nitro Enclaves device plugin v0.4.2, the KubeRay operator chart 1.8.0, and `modal` 1.7.0. Before you deploy, check for newer releases of each, and read their security advisories, because a pinned version doesn't pick up a later fix.

## Step 1: Create an EKS cluster

Set environment variables for the cluster's name and AWS Region, and for the Classless Inter-Domain Routing (CIDR) blocks of the addresses where you run `eksctl` and `kubectl`. Replace `<your-cidr>` with the CIDR blocks, separated by commas without spaces, such as `203.0.113.25/32`:

```bash
export CLUSTER_NAME=ray-modal-nitro-sandboxes
export AWS_REGION=us-west-2
export API_CIDRS=<your-cidr>
```

Create an EKS cluster without nodes. `eksctl` creates a virtual private cloud (VPC) for it, installs the add-ons that the configuration names, and adds the cluster to your `kubeconfig`:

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
addons:
  - name: vpc-cni
    configurationValues: |-
      enableNetworkPolicy: "true"
  - name: coredns
  - name: kube-proxy
EOF
eksctl create cluster -f cluster.yaml
```

The cluster's Kubernetes API server accepts requests on its public endpoint only from `API_CIDRS`, and the nodes that Step 3 creates reach it through its private endpoint, as [Cluster Access](https://docs.aws.amazon.com/eks/latest/eksctl/vpc-cluster-access.html) in the `eksctl` documentation describes. The configuration quotes each CIDR block, so that `eksctl` refuses an empty `API_CIDRS` rather than create the endpoint without CIDR blocks, for which the EKS default is `0.0.0.0/0`, every address, as [VpcConfigRequest](https://docs.aws.amazon.com/eks/latest/APIReference/API_VpcConfigRequest.html) in the Amazon EKS API Reference describes. From outside the cluster's VPC, every `kubectl` command in this guide goes through the public endpoint, including the Secret reads, the `kubectl exec` in Step 8, and the port forward to the facade, so run them from an address in `API_CIDRS`. The `vpc-cni` add-on's configuration turns on its network policy agent, which enforces the network policies that Step 7 applies, as [Restrict Pod network traffic with Kubernetes network policies](https://docs.aws.amazon.com/eks/latest/userguide/cni-network-policy-configure.html) in the Amazon EKS User Guide describes. Without the agent, the cluster accepts network policies but doesn't enforce them.

To change the CIDR blocks later, such as for the clients in [Give other people access to the service](#kuberay-modal-sandbox-eks-nitro-sandboxes-client-access), run the following command with every CIDR block that needs access, separated by commas. Without `--approve`, `eksctl` only shows the change:

```bash
eksctl utils update-cluster-vpc-config --cluster "$CLUSTER_NAME" --region "$AWS_REGION" \
    --public-access-cidrs=<cidrs> --approve
```

## Step 2: Create a launch template for the sandbox nodes

A node that runs Nitro Sandboxes needs an instance type that supports them, launched with Nitro Enclaves turned on, and a host kernel with Nitro Sandbox support, which Amazon Linux 2023 (AL2023) has from kernel 6.18.51. See [Considerations and limitations](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nitro-sandboxes.html) in the Amazon EC2 User Guide and [Host kernel](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-ami-create-update.html) in the Amazon EKS User Guide. This guide uses `m7i.4xlarge` nodes, which have 16 vCPUs and 64 GiB of memory, with the EKS-optimized AL2023 Amazon Machine Image (AMI) that the managed node group picks.

The commands in this guide create x86_64 nodes. To run the sandbox nodes on AWS Graviton instead, set `InstanceType` in the launch template to a Graviton instance type that supports Nitro Sandboxes, such as `m7g.4xlarge`, which has 16 vCPUs, one thread per core, and 64 GiB of memory. `eksctl` picks the node group's AMI for the architecture of the launch template's instance type, so the node group gets the EKS-optimized AL2023 AMI for arm64. In Step 6, build both images with `--platform linux/arm64`, on an arm64 machine such as a Graviton instance. On another machine, Docker builds them under emulation, which [Multi-platform builds](https://docs.docker.com/build/building/multi-platform/) in Docker's documentation says can be much slower than a native build, especially for compilation, such as the build stage's. The sandbox node group is the only node group that this guide creates, so every Pod runs on Graviton, and every image that this guide deploys has an arm64 variant. On Graviton, the kernel versions and the platform in this guide's sample output end in `aarch64` rather than `x86_64`.

The node's user data has two parts, in the multi-part Multipurpose Internet Mail Extensions (MIME) format that EKS needs to merge it with its own. See [Amazon EC2 user data](https://docs.aws.amazon.com/eks/latest/userguide/launch-templates.html). The NodeConfig part configures `kubelet` to accept Pods that set `net.ipv4.ip_forward`, which Kubernetes counts as an [unsafe sysctl](https://kubernetes.io/docs/tasks/administer-cluster/sysctl-cluster/). At the node's first boot, the script part reserves a 16 GiB memory pool for sandboxes on non-uniform memory access (NUMA) node 0, gives the node's `/dev/nitro_enclaves` a group of its own, turns io_uring off, sets the node's sandbox slots to 20 at every boot before `kubelet` starts, and reboots once so that the kernel reserves the pool and the group and the io_uring setting apply. For how to size the pool and the slots, see {ref}`Prepare a node <ray-core-sandboxes-nitro-sandboxes-prepare>`.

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
# pool, a group of its own for /dev/nitro_enclaves, io_uring off, and 20 slots
# at every boot.
set -euo pipefail
exec >> /var/log/ray-nitro-prepare.log 2>&1
[ -e /var/lib/ray-nitro-prepared ] && exit 0
grubby --update-kernel=ALL --args="nitro_enclaves.mempool=16G@0"
groupadd --system --gid 1879049216 ray-nitro-sandboxes
echo 'KERNEL=="nitro_enclaves", GROUP="ray-nitro-sandboxes", MODE="0660"' \
    > /etc/udev/rules.d/90-ray-nitro-sandboxes.rules
echo kernel.io_uring_disabled=2 > /etc/sysctl.d/90-ray-nitro-sandboxes-io-uring.conf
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

The backend runs each sandbox's Firecracker as a user of its own, not as root, and Firecracker opens `/dev/nitro_enclaves` through the device's group, as {ref}`How does Firecracker run? <ray-core-sandboxes-nitro-sandboxes-firecracker>` describes. The backend refuses to start Firecracker while that group is `root`, which it is on the node, so the script creates the `ray-nitro-sandboxes` group and adds a udev rule that gives the device to it, as {ref}`Prepare a node <ray-core-sandboxes-nitro-sandboxes-prepare>` does. When the device plugin adds the device to a worker container, the container runtime creates the container's device node. EKS nodes run containerd, whose `device_ownership_from_security_context` setting is `false` by default, as in [containerd's CRI configuration](https://github.com/containerd/containerd/blob/v2.3.7/docs/cri/config.md). With that setting, the device node in the container gets the group of the node's device, as [Non-root containers and devices](https://kubernetes.io/blog/2021/11/09/non-root-containers-and-devices/) in the Kubernetes blog describes. The container sees the group by its ID, so the container image needs no entry for it. The script fixes that ID at 1879049216, right after the user IDs that the backend gives Firecracker by default, in a range that [systemd's UID and GID allocation](https://systemd.io/UIDS-GIDS/) leaves unused, so that no group of the node or of the Ray image has it. Every process in the group can launch Nitro Sandboxes, so add no user to it.

The script also turns io_uring off, as {ref}`Prepare a node <ray-core-sandboxes-nitro-sandboxes-prepare>` does. Firecracker's seccomp filters allow io_uring, through which a process can open sockets that the filters otherwise refuse, and Firecracker uses it only for drives with its `Async` engine, which Ray doesn't configure. The backend refuses io_uring to Firecracker with a filter of its own, so for Firecracker the setting is a second layer. For the worker container's other processes it's the only one, because the default seccomp profile that the worker container gets can allow io_uring, as the profile of Amazon Linux 2023's containerd 2.3.7 package does. The setting applies to every process on the node, so leave that line out only if another Pod on these nodes needs io_uring.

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

The `KERNEL-VERSION` column shows the node's kernel. If it's earlier than 6.18.51, the node can't run Nitro Sandboxes. Delete the node group, and see [Host kernel](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-ami-create-update.html) in the Amazon EKS User Guide for the kernels that support them.

## Step 4: Install the Nitro Enclaves device plugin

Deploy the device plugin, as in [Using Nitro Enclaves with Amazon EKS](https://docs.aws.amazon.com/enclaves/latest/user/kubernetes.html), and wait for it to run:

```bash
kubectl apply -f https://raw.githubusercontent.com/aws/aws-nitro-enclaves-k8s-device-plugin/v0.4.2/aws-nitro-enclaves-k8s-ds.yaml
kubectl -n kube-system rollout status daemonset/aws-nitro-enclaves-k8s-daemonset
```

The manifest names the plugin image `public.ecr.aws/aws-nitro-enclaves/aws-nitro-enclaves-k8s-device-plugin:0.4.2`. The plugin advertises the device as the `aws.ec2.nitro/nitro_enclaves` resource. Its manifest sets `MAX_ENCLAVES_PER_NODE` to 4, the most it supports, so up to four worker Pods that each request one device run on a node. The kubelet adds the devices to the node's allocatable resources after the plugin registers, so wait until the node advertises all four:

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
helm install kuberay-operator kuberay/kuberay-operator --version 1.8.0 \
    --namespace ray-system --create-namespace
```

The operator runs in the `ray-system` namespace, and Step 7 deploys the RayService in a namespace of its own, `ray-sandbox`, so that a Kubernetes Role in one namespace grants nothing in the other, and Step 7's network policies can tell the operator's Pod from the RayCluster's Pods.

## Step 6: Build and push Ray images with the backend's tools

Every worker Pod that runs sandboxes needs the tools that the {ref}`backend's requirements <ray-core-sandboxes-nitro-sandboxes-requirements>` list. The backend looks for them in the system directories, such as `/usr/local/bin` and `/usr/bin`, not on the worker's `$PATH`, and refuses a tool that a user other than root could change:

* `firecracker`: Version 1.18 or later, which drives the node's Nitro Enclaves driver.
* `mkfs.erofs`: Version 1.7 or later from `erofs-utils`, which Ray uses to cache container images as Enhanced Read-Only File System (EROFS) root filesystems.
* `dracut` and `modinfo`: From `dracut-core` and `kmod`, which build the guest's initial RAM disk from the node's kernel.
* `mkfs.ext4`: From `e2fsprogs`, which formats each sandbox's scratch disk.
* `ip` and `nft`: From `iproute2` and `nftables`. The guest image includes `ip`, and the backend runs both to connect `network="public"` sandboxes and filter their traffic.

Create a `Dockerfile` that adds these tools to the Ray image. Ray's Ubuntu 22.04 base images ship an older `erofs-utils` package, so the first stage compiles `erofs-utils` from source, and it checks the Firecracker release against its published checksum:

```dockerfile
ARG EROFS_UTILS_VERSION=1.9.4
ARG FIRECRACKER_VERSION=1.19.0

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

FROM rayproject/ray:nightly-py312 AS head
COPY --from=build /out/bin/ /usr/local/bin/

# Install the other tools that the nitro-sandboxes backend runs.
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends dracut-core kmod e2fsprogs iproute2 nftables \
    && rm -rf /var/lib/apt/lists/*
USER ray

# The worker image: the backend runs Python and Ray's package as root, so only
# root may change them or the directories above them.
FROM head AS worker
USER root
RUN chown -R root:root /home/ray/anaconda3 \
    && chown root:root /home/ray \
    && chmod -R go-w /home/ray/anaconda3 \
    && chmod 755 /home/ray
USER ray
```

The image doesn't include Firecracker's jailer, because the jailer needs a capability that this guide doesn't give the worker container. The jailer starts Firecracker in a chroot in a mount namespace of its own, as its [documentation](https://github.com/firecracker-microvm/firecracker/blob/v1.19.0/docs/jailer.md) describes, and creating a mount namespace takes the `CAP_SYS_ADMIN` capability, as the [unshare(2)](https://man7.org/linux/man-pages/man2/unshare.2.html) manual page says. With `CAP_SYS_ADMIN`, code in the worker container could also mount file systems. Without the jailer, the backend starts each sandbox's Firecracker itself, as a user and group of its own, without capabilities, with the no-new-privileges flag, under Firecracker's own seccomp filters, and with limits on its open files, threads, and file sizes. In a Pod, the backend can't give Firecracker a cgroup of its own, so Firecracker's process counts against the worker container's CPU and memory limits, and `RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER_MEMORY` doesn't apply. See {ref}`How does Firecracker run? <ray-core-sandboxes-nitro-sandboxes-firecracker>`.

The `head` stage builds the head Pod's image, and the `worker` stage builds the worker Pods' image from it. In the worker image, Python, Ray's package, and the directories above them, `/home/ray/anaconda3` and `/home/ray`, belong to root, because the backend runs them as root in the worker container, and a user who could change them would run code as root, as {ref}`ray-core-sandboxes-nitro-sandboxes-isolation` describes. The head container runs as the image's `ray` user, which keeps write access to its Python and home directory, so that commands and jobs on the head can install packages and write files there. Changing the files' owner stores a second copy of them in the worker image's last layer, so the worker image is larger than the head image. Add your own packages in the `head` stage, so that both images have them and the worker image's change covers them.

Create an ECR repository and push the two images to it. The `m7i.4xlarge` nodes are x86_64, so build for `linux/amd64`:

```bash
export ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
export REPO_URI="${ACCOUNT_ID}.dkr.ecr.${AWS_REGION}.amazonaws.com/ray-sandbox"
export IMAGE_URI="${REPO_URI}:nightly-py312-nitro-sandboxes"
export WORKER_IMAGE_URI="${REPO_URI}:nightly-py312-nitro-sandboxes-worker"

aws ecr create-repository --region "$AWS_REGION" --repository-name ray-sandbox
aws ecr get-login-password --region "$AWS_REGION" \
    | docker login --username AWS --password-stdin "${REPO_URI%%/*}"
docker build --platform linux/amd64 --target head -t "$IMAGE_URI" .
docker build --platform linux/amd64 --target worker -t "$WORKER_IMAGE_URI" .
docker push "$IMAGE_URI"
docker push "$WORKER_IMAGE_URI"
docker logout "${REPO_URI%%/*}"
```

`docker login` saves the registry's authorization token in Docker's configuration, such as `~/.docker/config.json`, and `docker logout` removes it. The nodes that `eksctl` creates can pull from ECR repositories in the account.

## Step 7: Create the API token Secret and deploy the RayService

Create the `ray-sandbox` namespace. Then generate a random token for the gRPC facade and store it in a Kubernetes Secret. The token goes to `kubectl` through a pipe, not in its arguments, where other users of your machine could read it in the process list:

```bash
kubectl create namespace ray-sandbox
openssl rand -hex 32 | tr -d '\n' | kubectl create secret generic ray-sandbox-token \
    -n ray-sandbox --from-file=api-token=/dev/stdin
```

Create a `ray-service.modal-sandbox.yaml` file with the following manifest. The apply command at the end of this step replaces the `<your-image-uri>` and `<your-worker-image-uri>` placeholders with the `$IMAGE_URI` and `$WORKER_IMAGE_URI` you built in Step 6, and `<your-cluster-cidrs>` with the cluster's VPC address ranges and its Kubernetes Service address range:

```yaml
apiVersion: ray.io/v1
kind: RayService
metadata:
  name: rayservice-modal-sandbox
  namespace: ray-sandbox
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
              securityContext:
                allowPrivilegeEscalation: false
                seccompProfile:
                  type: RuntimeDefault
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
                image: <your-worker-image-uri>
                imagePullPolicy: IfNotPresent
                env:
                  - name: RAY_SANDBOX_BACKEND
                    value: nitro-sandboxes
                  - name: RAY_SANDBOX_EGRESS_DENY
                    value: <your-cluster-cidrs>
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
                  allowPrivilegeEscalation: false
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

The `serveConfigV2`, the ports, and `num-cpus: "0"` on the head Pod work as in {ref}`kuberay-modal-sandbox`. The other key parts of this configuration include the following:

* `authOptions`: Turns on Ray's {ref}`token authentication <kuberay-auth>`. KubeRay generates a cluster token and gives it to every Ray container. The facade's API token is separate.
* `nodeSelector`: Places the head and worker Pods on the sandbox node group, which is the only node group that this guide creates. The worker Pods also request the device, which only nodes that run the device plugin have.
* `RAY_SANDBOX_BACKEND`: Selects the `nitro-sandboxes` backend in the worker Pods, where `SandboxRuntime` creates the sandboxes.
* `RAY_SANDBOX_EGRESS_DENY`: Blocks the cluster's VPC address ranges and its Kubernetes Service address range for every sandbox, even one whose allowlist names an address in them. See {ref}`Restrict egress to an allowlist <ray-sandbox-egress-allowlist>`.
* `runAsUser: 0` and `NET_ADMIN`: Run the worker container as root, which the backend needs to give each sandbox's Firecracker a user and limits of its own, and give it the capability to add TAP devices and nftables rules in the Pod's network namespace. The container gets no other added capability, and it can't load kernel modules or mount file systems. Worker Pods on one node don't see each other's sandboxes, so two of them can give the same user to two sandboxes at once, as {ref}`How does Firecracker run? <ray-core-sandboxes-nitro-sandboxes-firecracker>` describes.
* `allowPrivilegeEscalation: false`: Sets the `no_new_privs` flag on the head and worker containers' processes, so that none of them gains privileges by running a set-user-ID program, as [Configure a Security Context for a Pod or Container](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/) describes. The backend sets the flag on Firecracker too.
* `seccompProfile`: Filters the head and worker containers' system calls with the container runtime's default seccomp profile, as [Seccomp and Kubernetes](https://kubernetes.io/docs/reference/node/seccomp/) describes. Without it, the containers on these nodes run without a seccomp filter. On these nodes, that profile allows io_uring, which the user data turns off. Firecracker adds its own filters to the container's.
* `aws.ec2.nitro/nitro_enclaves: "1"`: Requests one device from the device plugin, which adds the node's `/dev/nitro_enclaves` to the container, with the group that the node's user data gave it.
* `sysctls` and `/dev/net/tun`: Turn on IPv4 forwarding in the worker Pod's network namespace, which the backend checks before it connects a `network="public"` sandbox, and mount the node's `/dev/net/tun` so that the backend can create TAP devices.
* `/boot` and `/lib/modules`: Mount the node's kernel and its modules read-only, from which the backend builds the guest image on first use.

Admit connections to the RayCluster's Pods only from Pods of a RayCluster in the namespace, and to the head Pod's dashboard and Serve ports, TCP ports 8265 and 8000, also from the KubeRay operator's Pod. The operator reads and updates the Serve application through the dashboard, and checks the head Pod's Serve proxy. Apply the policies before the RayService, so that they exist when its Pods start:

```bash
kubectl apply -f - <<'EOF'
# Pods of a RayCluster accept connections only from Pods of a RayCluster.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: raycluster-restrict-ingress
  namespace: ray-sandbox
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
# The head also accepts the dashboard and Serve ports from the KubeRay operator.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: ray-head-from-operator
  namespace: ray-sandbox
spec:
  podSelector:
    matchLabels:
      ray.io/is-ray-node: "yes"
      ray.io/node-type: head
  policyTypes:
    - Ingress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: ray-system
          podSelector:
            matchLabels:
              app.kubernetes.io/component: kuberay-operator
      ports:
        - protocol: TCP
          port: 8265
        - protocol: TCP
          port: 8000
EOF
```

Both policies rest on labels: any Pod in the namespace with `ray.io/is-ray-node: "yes"` gets in, and so does a process on a Pod's own node, from which a Pod always accepts connections, as the [Amazon EKS Best Practices Guide](https://docs.aws.amazon.com/eks/latest/best-practices/network-security.html) describes. The second policy admits only Pods in `ray-system` with the label `app.kubernetes.io/component: kuberay-operator`, which the KubeRay operator chart gives the operator's Pod unless you set the chart's `componentOverride` value. A port forward's connections start in the Pod's own network namespace, so the policies don't apply to them. The policies don't limit the Pods' outbound connections, through which the sandboxes' traffic leaves. The backend's rules filter that traffic. The network policy agent applies the policies to a new Pod after the Pod starts, and until then, in the agent's default standard mode, the Pod accepts and sends all traffic, as [Restrict Pod network traffic with Kubernetes network policies](https://docs.aws.amazon.com/eks/latest/userguide/cni-network-policy-configure.html) describes. That also holds for the Pods that a scale-up or a token replacement creates.

Apply the manifest. The commands apply it only when they find both the VPC's and the Services' CIDR blocks, because the backend skips an empty entry of `RAY_SANDBOX_EGRESS_DENY`, so a failed lookup would drop that range from the ranges that every sandbox is denied:

```bash
VPC_ID=$(aws eks describe-cluster --name "$CLUSTER_NAME" --region "$AWS_REGION" \
    --query cluster.resourcesVpcConfig.vpcId --output text)
VPC_CIDR=$(aws ec2 describe-vpcs --vpc-ids "$VPC_ID" --region "$AWS_REGION" \
    --query "join(',', Vpcs[0].CidrBlockAssociationSet[?CidrBlockState.State=='associated'].CidrBlock)" \
    --output text)
SERVICE_CIDR=$(aws eks describe-cluster --name "$CLUSTER_NAME" --region "$AWS_REGION" \
    --query cluster.kubernetesNetworkConfig.serviceIpv4Cidr --output text)
if [ -n "${VPC_CIDR}" ] && [ -n "${SERVICE_CIDR}" ]; then
    sed -e "s|<your-image-uri>|${IMAGE_URI}|g" -e "s|<your-worker-image-uri>|${WORKER_IMAGE_URI}|g" \
        -e "s|<your-cluster-cidrs>|${VPC_CIDR},${SERVICE_CIDR}|g" \
        ray-service.modal-sandbox.yaml | kubectl apply -f -
else
    echo "The VPC's or the Services' CIDR block is missing, so the manifest wasn't applied. Run this block again." >&2
fi
```

## Step 8: Verify the RayService deployment

Wait until the RayCluster's Pods are running and the RayService reports `Ready`:

```bash
kubectl get pods -n ray-sandbox -l ray.io/is-ray-node=yes
kubectl get rayservice -n ray-sandbox rayservice-modal-sandbox
```

Check what a worker container sees: user 0, the device with its group ID and mode, IPv4 forwarding, io_uring turned off, the node's sandbox slots, and the node's kernel:

```bash
WORKER=$(kubectl get pods -n ray-sandbox -l ray.io/node-type=worker -o name | head -1)
kubectl exec -n ray-sandbox "$WORKER" -c ray-worker -- sh -c 'id -u; stat -c "%n %g %a" /dev/nitro_enclaves;
    cat /proc/sys/net/ipv4/ip_forward /proc/sys/kernel/io_uring_disabled
    cat /sys/class/misc/nitro_enclaves/pcie_slots; uname -r'
```

The output is similar to the following:

```text
0
/dev/nitro_enclaves 1879049216 660
1
2
20
6.18.65-133.194.amzn2023.x86_64
```

If the device's group ID is 0, or its mode doesn't give the group read and write access, the backend refuses to create sandboxes. Either the node's udev rule didn't apply, or containerd sets device ownership from the container's `runAsUser` and `runAsGroup`.

Forward local port 9000 to the `serve-grpc` port on `rayservice-modal-sandbox-serve-svc`:

```bash
kubectl port-forward -n ray-sandbox svc/rayservice-modal-sandbox-serve-svc 9000:9000
```

## Step 9: Run sandboxes with the Modal Python SDK

Open a second terminal and configure the Modal SDK environment variables:

```bash
export MODAL_SERVER_URL=http://127.0.0.1:9000
export MODAL_SANDBOX_V2=0
export RAY_SANDBOX_API_TOKEN=$(kubectl get secret -n ray-sandbox ray-sandbox-token -o jsonpath='{.data.api-token}' | base64 -d)
```

Save the following script as `run_modal_sandbox.py`. It's the script from Step 6 of {ref}`kuberay-modal-sandbox` with a check at the top: it stops unless `MODAL_SERVER_URL` names the port forward, because without that variable, the Modal SDK connects to the server that your `.modal.toml` profile names, or by default to Modal's hosted service, and sends it the API token.

```python
import os
import sys

import modal

# Stop unless the SDK connects through the port forward, so that the token goes
# only to the facade.
if os.environ.get("MODAL_SERVER_URL") != "http://127.0.0.1:9000":
    sys.exit("Set MODAL_SERVER_URL=http://127.0.0.1:9000, the port forward to the facade.")

# Authenticate with any non-empty token ID and the RAY_SANDBOX_API_TOKEN secret.
client = modal.Client.from_credentials(
    "ak-ray",
    os.environ["RAY_SANDBOX_API_TOKEN"],
)

app = modal.App.lookup("ray-sandbox-demo", create_if_missing=True, client=client)

# Create a sandbox with 1 CPU core and 1024 MiB of memory.
sb = modal.Sandbox.create(
    app=app,
    image=modal.Image.from_registry("python:3.12-slim"),
    cpu=1.0,
    memory=1024,
    workdir="/workspace",
    timeout=600,
    client=client,
)

# Write a file into the sandbox using the Modal filesystem API.
script = b"""\
import platform
import sys

summary = (
    f"Python: {sys.version.split()[0]}\\n"
    f"Platform: {platform.platform()}\\n"
)
print(summary, end="")
with open("/workspace/result.txt", "w") as f:
    f.write(summary)
"""
sb.filesystem.write_bytes(script, "/workspace/main.py")

# Execute the script inside the sandbox.
process = sb.exec("python3", "/workspace/main.py")
exit_code = process.wait()
print(f"Exit code: {exit_code}")
print("Stdout:")
print(process.stdout.read(), end="")

# Read the generated file back from the sandbox.
result_bytes = sb.filesystem.read_bytes("/workspace/result.txt")
print("Read from /workspace/result.txt:")
print(result_bytes.decode("utf-8"), end="")

# Terminate the sandbox and release its Ray actor reservation.
sb.terminate()
```

Run the script:

```bash
python3 run_modal_sandbox.py
```

The output is similar to the following. The `Platform` line shows the node's kernel, which the backend boots in the sandbox's VM:

```text
Exit code: 0
Stdout:
Python: 3.12.16
Platform: Linux-6.18.65-133.194.amzn2023.x86_64-x86_64-with-glibc2.41
Read from /workspace/result.txt:
Python: 3.12.16
Platform: Linux-6.18.65-133.194.amzn2023.x86_64-x86_64-with-glibc2.41
```

The first sandbox on a worker Pod takes longer, because the backend builds the guest image and caches the container image first. It keeps both in the worker container's file system, so a new worker container builds and caches them again.

(kuberay-modal-sandbox-eks-nitro-sandboxes-client-access)=
## Give other people access to the service

Steps 8 and 9 use your own access to the cluster, which can read every Secret in the namespace and run commands in the Pods. KubeRay keeps the cluster token in a Secret named after the RayCluster and gives it to every Ray container, so that access holds both tokens. Anyone who can read the `ray-sandbox-token` Secret, or run commands in a Ray container, holds the facade's API token, and anyone who can read KubeRay's Secret, or run commands in a Ray container, holds the cluster token. A Modal client needs only the port forward to the facade and the `ray-sandbox-token` Secret.

The facade checks only the API token, not who created a sandbox. A holder who has a sandbox's ID can run commands in it, read and write its files, change its network access, and terminate it, and a holder who knows a named sandbox's app name and name gets that sandbox from a create. The facade has no call that lists sandboxes. Give the token only to people and applications that you trust with every sandbox that the facade serves. For groups that must not reach each other's sandboxes, run a cluster and a facade for each group.

Create a Role and a RoleBinding that grant a Kubernetes group only the port forward and the Secret:

```bash
kubectl apply -f - <<'EOF'
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: modal-sandbox-client
  namespace: ray-sandbox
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
  namespace: ray-sandbox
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

`resourceNames` can also narrow `pods/portforward` to named Pods, as [Referring to resources](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources) in the Kubernetes documentation describes, but the head and worker Pods' names change whenever KubeRay re-creates them, so the namespace bounds the port forward instead. A client can forward to any port of any Pod in the `ray-sandbox` namespace, not only to the facade's port, and the namespace holds only the RayCluster's Pods.

Map each client's IAM principal to the `modal-sandbox-clients` group with an EKS access entry, as in [Create access entries](https://docs.aws.amazon.com/eks/latest/userguide/creating-access-entries.html) in the Amazon EKS User Guide. The cluster that `eksctl` creates accepts access entries, because its authentication mode is `API_AND_CONFIG_MAP`, as [EKS Access Entries](https://docs.aws.amazon.com/eks/latest/eksctl/access-entries.html) in the `eksctl` documentation describes. Replace `<client-role-arn>` with the Amazon Resource Name (ARN) of the client's IAM role:

```bash
aws eks create-access-entry --cluster-name "$CLUSTER_NAME" --region "$AWS_REGION" \
    --principal-arn <client-role-arn> --type STANDARD --kubernetes-groups modal-sandbox-clients
```

The client's IAM principal also needs permission for `eks:DescribeCluster` on the cluster, which `aws eks update-kubeconfig` calls to add the cluster to its `kubeconfig`. So that the public endpoint accepts the clients' requests, run the command at the end of Step 1 with your CIDR blocks and the clients', separated by commas. The client then runs the port forward of Step 8 and Step 9 as written.

To take a client's access away, delete its access entry:

```bash
aws eks delete-access-entry --cluster-name "$CLUSTER_NAME" --region "$AWS_REGION" \
    --principal-arn <client-role-arn>
```

Also run the command at the end of Step 1 again without the client's CIDR blocks. Neither change closes a port forward that the client already has open. Such a port forward keeps carrying new connections that use the token the client read. Nor does either change end the API token that the client read from the `ray-sandbox-token` Secret, which the facade reads from its environment when it starts. When a client that must lose access leaves, replace the token, and restart the RayService's Pods so that they read the new one:

```bash
openssl rand -hex 32 | tr -d '\n' | kubectl create secret generic ray-sandbox-token \
    -n ray-sandbox --from-file=api-token=/dev/stdin --dry-run=client -o yaml \
    | kubectl replace -f -
kubectl patch rayservice -n ray-sandbox rayservice-modal-sandbox --type merge \
    --patch-file /dev/stdin <<EOF
spec:
  rayClusterConfig:
    headGroupSpec:
      template:
        metadata:
          annotations:
            ray-sandbox-token-replaced: "$(date -u +%Y%m%dT%H%M%SZ)"
EOF
```

The patch changes the head Pod's template, so KubeRay creates a new RayCluster, moves the Serve Service to it once its Serve application is ready, and deletes the old RayCluster, as in a {ref}`zero downtime upgrade <step-8-zero-downtime-upgrade-for-ray-clusters>`. The new Pods read the new token. Deleting the old RayCluster ends the sandboxes on its worker Pods, with their scratch disks, so copy out what they hold before you replace the token. Until KubeRay deletes the old RayCluster, a port forward that a client opened before the patch still reaches one of its Pods, which accept the old token, and the port forward ends when that Pod goes. The old token stops working once the old RayCluster's Pods are gone. Clients that keep access read the token again as in Step 9 and open a new port forward.

Nothing records which client made a call to the facade, because every client presents the same token. EKS sends no control plane logs, the audit log included, until you turn each log type on, as [Send control plane logs to CloudWatch Logs](https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html) in the Amazon EKS User Guide describes.

## Configure sandbox networking

The Modal SDK's network settings map onto Ray Sandbox network modes and egress allowlists as [Configure sandbox networking](modal-sandbox.md#configure-sandbox-networking) describes. With the `nitro-sandboxes` backend, the worker Pod's network namespace filters a sandbox's traffic, outside the VM. The worker container doesn't have the `CAP_SYS_ADMIN` capability, so the backend can't give each sandbox a network namespace of its own, as it does on an EC2 instance. It puts every sandbox's rules in one nftables table in the worker Pod's network namespace, `inet ray_nitro_sandboxes`, and checks that table while sandboxes run, as {ref}`Networking <ray-core-sandboxes-nitro-sandboxes-networking>` describes. A sandbox's connections leave from its worker Pod's address, and leave the VPC through Step 1's NAT gateway, so anything that trusts the Pods' addresses or the NAT gateway's address, such as a security group rule or an allowlist of a service outside AWS, also trusts the sandboxes. With each setting, a sandbox reaches the following destinations:

| Modal SDK setting | Public internet, port 443 | Instance metadata service | Kubernetes API Service | Ray head Pod | Node's `kubelet` |
| --- | --- | --- | --- | --- | --- |
| No network setting | Reached | Rejected | Dropped | Dropped | Dropped |
| `block_network=True` | No network | No network | No network | No network | No network |
| `outbound_cidr_allowlist=["internet:443"]` | Reached | Rejected | Dropped | Dropped | Dropped |
| `_experimental_set_outbound_network_policy(outbound_cidr_allowlist=[])` on that sandbox | Dropped | Rejected | Dropped | Dropped | Dropped |

Set a sandbox's network with the settings in the table. The facade implements `outbound_cidr_allowlist` and `_experimental_set_outbound_network_policy`, which `modal` 1.7.0 marks as deprecated, and not `outbound_policy` or `set_outbound_policy`.

## Limitations

The limitations in {ref}`kuberay-modal-sandbox` apply. Also, when a create that the facade accepts names a sandbox that's already running, the facade returns that sandbox with its original settings, such as its image, network mode and allowlist, secrets, and timeout, whatever the new create asks for. Modal's service raises `AlreadyExistsError` instead. If a sandbox's settings must hold, create it without a name. The `nitro-sandboxes` backend adds the following:

* **No GPUs, mounts, checkpoints, or pause and resume**: A Nitro Sandbox doesn't support GPU passthrough, snapshot and restore, or pause and resume, and the backend refuses mounts. See {ref}`What doesn't the backend support? <ray-core-sandboxes-nitro-sandboxes-unsupported>`.
* **Docker's default capabilities**: The facade gives each sandbox Docker's default capabilities, which include `CAP_SYS_CHROOT`, so root in a sandbox can leave its root filesystem in the VM and change Ray's agent there. The VM and the worker Pod's rules still contain the sandbox. To keep root inside, add `default_capabilities` with a shorter list to the application's `args` in Step 7, such as `[CAP_AUDIT_WRITE, CAP_KILL, CAP_NET_BIND_SERVICE]`, with which tools that change file owners or users, such as `apt-get`, fail. See {ref}`ray-core-sandboxes-nitro-sandboxes`.
* **Four worker Pods per node**: The device plugin advertises at most four devices per node, so at most four worker Pods run on a node. The Pods' CPU requests can lower that number. On the `m7i.4xlarge` node that this guide creates, the head Pod, three worker Pods, the KubeRay operator, and the system Pods request 14.66 of the node's 15.89 allocatable CPUs, so a fourth worker Pod doesn't fit. Each worker Pod can run many sandboxes.
* **Pool memory in the node's allocatable memory**: Kubernetes counts the memory pool in the node's allocatable memory, so it can schedule Pods whose requests use the memory that sandboxes need. Size the requests of the Pods on the sandbox nodes to leave the pool free.
* **Other Pods on the sandbox nodes**: The sandbox node group is the only node group that this guide creates, so CoreDNS, the KubeRay operator, and the system Pods run on its nodes, beside worker containers that run as root with `NET_ADMIN`. To keep other Pods off the sandbox nodes, add a second node group without Nitro Enclaves for CoreDNS, the operator, and your other workloads, then taint the sandbox node group, and add a toleration for the taint to the head and worker Pods and to the device plugin's DaemonSet. A taint on the only node group leaves CoreDNS and the operator with no node to run on.

## Clean up

Delete the RayService, its namespace, the KubeRay operator, the cluster, the launch template, and the ECR repository when you finish. Stop the port forward with Ctrl+C, and run the following commands in the first terminal, where Steps 1 and 2 set `CLUSTER_NAME`, `AWS_REGION`, and `LT_ID`. With `--wait`, `eksctl` returns only after it deletes all of the cluster's resources, including the VPC that Step 1 created:

```bash
kubectl delete rayservice -n ray-sandbox rayservice-modal-sandbox
kubectl delete namespace ray-sandbox
helm uninstall kuberay-operator -n ray-system
kubectl delete namespace ray-system
eksctl delete cluster --name "$CLUSTER_NAME" --region "$AWS_REGION" --wait
aws ec2 delete-launch-template --region "$AWS_REGION" --launch-template-id "$LT_ID"
aws ecr delete-repository --region "$AWS_REGION" --repository-name ray-sandbox --force
```

## Next steps

* See {ref}`ray-core-sandboxes-nitro-sandboxes` for the backend's settings, sizing, and troubleshooting.
* See {ref}`ray-core-sandboxes` for the full Ray Sandboxes architecture and to compare the backends.
* See {ref}`kuberay-rayservice` for more information on managing RayService deployments.
