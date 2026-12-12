---
myst:
  html_meta:
    description: "Launch a Ray cluster on Amazon EC2 with the Ray cluster launcher whose worker nodes run Ray Sandboxes as AWS Nitro Sandboxes, lightweight VMs that the AWS Nitro System isolates."
---

(vm-cluster-nitro-sandboxes)=

# Launch a Ray cluster that runs AWS Nitro Sandboxes

This guide launches a Ray cluster on Amazon EC2 with the Ray {ref}`cluster launcher <vm-cluster-quick-start>`, and its worker nodes run Ray Sandboxes on the `nitro-sandboxes` backend. Each sandbox is an [AWS Nitro Sandbox](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nitro-sandboxes.html), a lightweight virtual machine (VM) beside a worker node's EC2 instance. It has a Linux kernel of its own, and the AWS Nitro System enforces the boundary around it. Ray jobs on the cluster create sandboxes from tasks and actors, and the autoscaler adds worker nodes when the sandboxes need them. For what the backend does on each node, see {ref}`ray-core-sandboxes-nitro-sandboxes`.

:::{warning}
Ray Sandboxes is an {ref}`alpha <api-stability-alpha>` library in the `ray.experimental.sandbox` package, and the `nitro-sandboxes` backend is part of it. The API and the backend's settings can change in any release.
:::

## How does the cluster work?

The cluster has two node types:

* The head node runs the Global Control Service (GCS), the dashboard, the Ray Jobs API, the autoscaler, and the drivers of the Ray jobs that you submit. It has no CPUs for Ray, so no task, actor, or sandbox runs on it.
* Each worker node is a Nitro Sandboxes parent, an `m7i.4xlarge` instance with Nitro Enclaves enabled and a memory pool that the kernel reserves at boot. Ray runs on it as root, as the backend needs, and starts each sandbox's Firecracker through Firecracker's jailer, as a user of its own.

`ray up` reaches the head node from your machine over SSH, which runs inside an AWS Systems Manager Session Manager session, so the head node admits no inbound traffic from outside the cluster. It installs Ray on the head node and starts Ray. The autoscaler on the head node then launches the worker nodes with the head node's AWS Identity and Access Management (IAM) role, reaches them over SSH inside the virtual private cloud (VPC), and starts Ray on them.

A worker node reserves its memory pool only at boot, so a new instance reboots once before it can run sandboxes. This guide prepares the worker nodes in one of two ways, and each step that differs between them has a tab for each:

* With a prepared Amazon Machine Image (AMI), the default. A builder instance installs everything once and reserves the pool, and becomes the AMI. Every worker node boots from it with the same software and the same guest image, the kernel and initial RAM disk that each sandbox boots, so a new worker node joins without a reboot and the Nitro System measures the same guest image on every worker node.
* With setup at first boot. Every worker node boots from the Amazon Linux 2023 (AL2023) AMI. Cloud-init reserves the pool and reboots the instance once, early in its first boot, and then the cluster launcher runs the same setup script on the node. You keep no AMI up to date, but a new worker node takes longer to join the cluster.

## Before you begin

You need the following:

* An AWS account, and credentials on your machine that can create and delete EC2 instances, security groups, key pairs, AMIs and their snapshots, and IAM roles and instance profiles, pass a role to EC2 with `iam:PassRole`, and read the public parameter that holds the AMI's ID with `ssm:GetParameter`.
* The AWS Command Line Interface (AWS CLI) version 2.
* The Session Manager plugin for the AWS CLI, version 1.2.764.0 or later, the minimum that [Install the Session Manager plugin for the AWS CLI](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html) gives, and permission to start sessions on the head node with the `AWS-StartSSHSession` document and to open your own sessions' data channels with `ssmmessages:OpenDataChannel`, as in [Controlling user permissions for SSH connections through Session Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-getting-started-enable-ssh-connections.html#ssh-connections-permissions). To allow sessions only on the cluster's head node, allow `ssm:StartSession` only on instances whose `ray-cluster-name` tag is the cluster's name and whose `ray-node-type` tag is `head`, as in [Restrict access based on tags](https://docs.aws.amazon.com/systems-manager/latest/userguide/getting-started-restrict-access-examples.html#restrict-access-example-instance-tags), and only with the `AWS-StartSSHSession` document. Without permission on the default session document, `SSM-SessionManagerRunShell`, the permission opens no shell session on the head node. If you can't use Session Manager, see [Reach the head node over SSH](#reach-the-head-node-over-ssh).
* The Ray cluster launcher and the AWS SDK for Python (Boto3) on your machine, as in [Launching Ray Clusters on AWS](launching-clusters/aws.md), with Python 3.12 and the same Ray package that the cluster runs. Step 1 sets that package, and the head node installs your machine's Boto3 version.
* A subnet whose instances have outbound internet access: a subnet whose instances get a public IPv4 address, such as a subnet of your default VPC, or a private subnet with a route to a NAT gateway. The head node needs it to reach Session Manager and to download Ray, and the worker nodes to pull container images and to give sandboxes with `network="public"` internet access. `ray up` reaches the head node by its instance ID, through Session Manager, so the nodes need no public IPv4 address. Where VPC Block Public Access is on in ingress-only mode, only traffic through NAT gateways and egress-only internet gateways reaches the internet, as [Block public access to VPCs and subnets](https://docs.aws.amazon.com/vpc/latest/userguide/security-vpc-bpa.html) describes, so use a private subnet with a NAT gateway there.
* An AWS Region that offers `m7i.4xlarge`, an instance type that supports Nitro Sandboxes. For the other instance types, see {ref}`ray-core-sandboxes-nitro-sandboxes-requirements` on the backend's page.

The instances, their volumes, and the AMI's snapshot incur charges until you delete them. See [Clean up](#clean-up).

## Step 1: Set variables

Set your AWS Region, the subnet for the cluster, a name for the resources this guide creates, and the Ray package to install on every node:

```bash
export AWS_REGION=us-west-2
export SUBNET_ID=<your-subnet-id>
export NAME=ray-nitro-sandboxes
export RAY_PACKAGE="ray[default]==<version>"
export VPC_ID=$(aws ec2 describe-subnets --subnet-ids "$SUBNET_ID" \
    --query 'Subnets[0].VpcId' --output text)
export USE_INTERNAL_IPS=$(aws ec2 describe-subnets --subnet-ids "$SUBNET_ID" \
    --query 'Subnets[0].MapPublicIpOnLaunch == `false`' --output text)
export VPC_CIDRS=$(aws ec2 describe-vpcs --vpc-ids "$VPC_ID" \
    --query "Vpcs[0].CidrBlockAssociationSet[?CidrBlockState.State=='associated'].CidrBlock" \
    --output text | tr '\t' ',')
export ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
export BASE_AMI=$(aws ssm get-parameter \
    --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.18-x86_64 \
    --query Parameter.Value --output text)
export AWS_PAGER=""
: "${VPC_CIDRS:?describe-vpcs returned no CIDR block}"
case "$RAY_PACKAGE" in *"<"*) echo "Set RAY_PACKAGE to a Ray version" >&2 ;; esac
RAY_WHEEL_DIR=$(mktemp -d)
python3 -m pip download --no-deps --only-binary=:all: --platform manylinux2014_x86_64 \
    --python-version 3.12 --implementation cp --abi cp312 -d "$RAY_WHEEL_DIR" "$RAY_PACKAGE"
export RAY_WHEEL_SHA256=$(python3 -m pip hash "$RAY_WHEEL_DIR"/ray-*.whl | sed -n 's/^--hash=sha256://p')
export BOTO3_VERSION=$(python3 -c 'import boto3; print(boto3.__version__)')
[ "${#RAY_WHEEL_SHA256}" = 64 ] || echo "RAY_WHEEL_SHA256 isn't the hash of one wheel" >&2
```

`USE_INTERNAL_IPS` is `True` when the subnet doesn't give its instances a public IPv4 address, and `False` when it does. `VPC_CIDRS` lists the VPC's IPv4 address ranges, which the worker nodes close to sandboxes. `BASE_AMI` is the latest AL2023 AMI with the `kernel6.18` kernel, which Nitro Sandboxes need. `AWS_PAGER=""` keeps the AWS CLI from holding the terminal in a pager, and the next two lines report an error if `VPC_CIDRS` is empty, which would leave the VPC open to sandboxes, or if `RAY_PACKAGE` still holds the placeholder.

`pip download` fetches the Ray wheel that `RAY_PACKAGE` names for the nodes, which run Python 3.12 on x86_64 Linux, whatever your machine runs, and `RAY_WHEEL_SHA256` records its SHA-256 hash. Every node installs Ray only from a wheel with that hash, so a node that the autoscaler launches later installs the same bytes, and a wheel that changed or was damaged after this step stops the node's setup. The hash doesn't catch a release that was already bad when you recorded it, and the nodes still resolve Ray's dependencies when they install it. `BOTO3_VERSION` is your machine's Boto3 version, which the head node installs for the autoscaler, so that the head node runs the AWS SDK that `ray up` ran with. The last line reports an error if `RAY_WHEEL_SHA256` isn't one hash, such as when the download failed.

Here and in the later steps, a variable that a command sets is empty when the command fails. If a command in this step fails, fix the error and run the whole block again. In the later steps, fix the error and run only the command that failed, because a command that already created a resource creates another one or fails when it runs again.

Every node of a Ray cluster must run the same Ray version, and so must your machine. Set `RAY_PACKAGE` to a Ray release that includes the `nitro-sandboxes` backend, or to a nightly wheel of one commit, as in [Installing from a specific commit](../../../ray-overview/installation.md#installing-from-a-specific-commit), such as `ray[default] @ https://s3-us-west-2.amazonaws.com/ray-wheels/master/<commit>/ray-3.0.0.dev0-cp312-cp312-manylinux2014_x86_64.whl`. Don't use the wheel under `latest`, which changes every day, so a worker node that the autoscaler launches later could install a different version. The nodes run Python 3.12.

The commands in this guide launch x86_64 instances. To run the cluster on AWS Graviton instead, use the `al2023-ami-kernel-6.18-arm64` AMI in Step 1, set `RAY_PACKAGE` to the `manylinux2014_aarch64` wheel of the same Ray version if it names a wheel, pass `--platform manylinux2014_aarch64` to `pip download`, so that `RAY_WHEEL_SHA256` is the hash of the wheel that the nodes install, and use a Graviton instance type for every instance that boots from that AMI: the builder in Step 3, such as `m7g.large`, the head node, such as `m7g.large`, and the worker nodes, such as `m7g.4xlarge`, which Step 4's head policy also names. An x86_64 instance type with the arm64 AMI fails at launch with an error that their architectures don't match. On your machine, install the same Ray version from the wheel for its own architecture.

## Step 2: Create a security group and a key pair

Create a security group for every node of the cluster, whose only inbound rule admits traffic from the group itself, so that Ray's nodes reach each other and no other address reaches them:

```bash
export SG_ID=$(aws ec2 create-security-group \
    --group-name "$NAME" \
    --description "Ray cluster that runs Nitro Sandboxes" \
    --vpc-id "$VPC_ID" \
    --query GroupId --output text)
aws ec2 authorize-security-group-ingress --group-id "$SG_ID" \
    --protocol all --source-group "$SG_ID"
```

Create the key pair that the cluster launcher logs in with, and save its private key in a file that only you can read:

```bash
(umask 077 && aws ec2 create-key-pair --key-name "$NAME" --key-type ed25519 \
    --query KeyMaterial --output text > "${NAME}.pem")
```

The private key logs in as `ec2-user` on every node of the cluster, and `ec2-user` runs any command as root with `sudo`. Session Manager only carries the SSH connection, so `ray up` still logs in with this key. It also copies the key to the head node, so that the autoscaler there reaches the worker nodes. See [Security on the cluster](#security-on-the-cluster).

## Step 3: Prepare the worker nodes

Save the following script as `worker-prepare.sh`. It prepares an AL2023 instance as in {ref}`ray-core-sandboxes-nitro-sandboxes-prepare`. It installs Python 3.12, the tools that the backend runs, Firecracker and its jailer if the release archive matches the checksum that the same release publishes, and Ray, builds the guest image once, and turns on IPv4 forwarding and turns io_uring off at every boot. The checksum comes from the same release as the archive, so it catches a damaged download, not a changed release. The script installs Ray only from a wheel whose hash is `RAY_WHEEL_SHA256`, and stops otherwise. It also stops the SSM Agent and masks it, so that it doesn't start again, because nothing in this guide reaches the worker nodes through Systems Manager. Both ways of preparing the worker nodes run it, once on the builder instance or once on each worker node:

```bash
#!/bin/bash
# Prepare an AL2023 instance with the kernel6.18 kernel to run Ray with the nitro-sandboxes backend.
set -euo pipefail
RAY_PACKAGE="__RAY_PACKAGE__"
RAY_WHEEL_SHA256="__RAY_WHEEL_SHA256__"
FIRECRACKER_VERSION=1.19.0

# Stop the SSM Agent, and keep it from starting again.
systemctl disable --now amazon-ssm-agent
systemctl mask amazon-ssm-agent

# The tools that the backend runs, and Python 3.12 for Ray.
dnf install -y python3.12 python3.12-pip dracut kmod e2fsprogs erofs-utils iproute nftables

# Install Firecracker and its jailer only if the release archive matches its published checksum.
ARCH=$(uname -m)
RELEASE="https://github.com/firecracker-microvm/firecracker/releases/download/v${FIRECRACKER_VERSION}"
TARBALL="firecracker-v${FIRECRACKER_VERSION}-${ARCH}.tgz"
cd "$(mktemp -d)"
curl -sSfLO "${RELEASE}/${TARBALL}"
curl -sSfLO "${RELEASE}/${TARBALL}.sha256.txt"
sha256sum -c "${TARBALL}.sha256.txt"
tar -xzf "$TARBALL"
install -m 755 "release-v${FIRECRACKER_VERSION}-${ARCH}/firecracker-v${FIRECRACKER_VERSION}-${ARCH}" /usr/local/bin/firecracker
install -m 755 "release-v${FIRECRACKER_VERSION}-${ARCH}/jailer-v${FIRECRACKER_VERSION}-${ARCH}" /usr/local/bin/jailer
cd /

# Install Ray only from a wheel with the hash of Step 1, and put it on the PATH of login shells.
python3.12 -m venv /opt/ray
WHEELS=$(mktemp -d)
echo "${RAY_PACKAGE} --hash=sha256:${RAY_WHEEL_SHA256}" > "${WHEELS}/ray.txt"
/opt/ray/bin/pip download --no-deps --only-binary=:all: --require-hashes -r "${WHEELS}/ray.txt" -d "${WHEELS}"
/opt/ray/bin/pip install "$(ls "${WHEELS}"/ray-*.whl)[default]"
rm -rf "${WHEELS}"
echo 'export PATH=/opt/ray/bin:$PATH' > /etc/profile.d/ray.sh

# Build the sandboxes' guest image once, with the interpreter that runs Ray.
/opt/ray/bin/python -m ray.experimental.sandbox._internal.nitro_sandboxes.guest_image /opt/ray/nitro-sandboxes-guest

# Turn on IPv4 forwarding, which network="public" sandboxes need, and turn io_uring off.
echo net.ipv4.ip_forward=1 > /etc/sysctl.d/90-ray-nitro-sandboxes-forwarding.conf
echo kernel.io_uring_disabled=2 > /etc/sysctl.d/90-ray-nitro-sandboxes-io-uring.conf
sysctl -p /etc/sysctl.d/90-ray-nitro-sandboxes-forwarding.conf
sysctl -p /etc/sysctl.d/90-ray-nitro-sandboxes-io-uring.conf
```

The script builds the guest image with the interpreter that runs Ray, because the image carries that interpreter, and the worker nodes start the backend with that image, so it doesn't build one on the node. Firecracker's seccomp filters allow the io_uring system calls, which Firecracker uses only for drives with its `Async` engine. Ray doesn't configure that engine, so the script turns io_uring off with `kernel.io_uring_disabled=2`. The setting applies to every process on the node, so don't add software to the worker nodes that needs io_uring.

Define a function that fills the placeholders of this guide's files, such as `__RAY_PACKAGE__`, from the variables of Steps 1 and 2. It stops if a placeholder's variable is empty, or if the output still holds a placeholder. Fill the script into a directory of its own, `worker-files`:

```bash
fill() {
    local var
    for var in NAME AWS_REGION ACCOUNT_ID SUBNET_ID USE_INTERNAL_IPS SG_ID HEAD_SG_ID BASE_AMI WORKER_AMI VPC_CIDRS \
            RAY_PACKAGE RAY_WHEEL_SHA256 BOTO3_VERSION; do
        if grep -q "__${var}__" "$1" && [ -z "$(printenv "$var")" ]; then
            echo "fill: ${var} is empty" >&2
            return 1
        fi
    done
    sed -e "s|__NAME__|${NAME}|g" \
        -e "s|__AWS_REGION__|${AWS_REGION}|g" \
        -e "s|__ACCOUNT_ID__|${ACCOUNT_ID}|g" \
        -e "s|__SUBNET_ID__|${SUBNET_ID}|g" \
        -e "s|__USE_INTERNAL_IPS__|${USE_INTERNAL_IPS}|g" \
        -e "s|__SG_ID__|${SG_ID}|g" \
        -e "s|__HEAD_SG_ID__|${HEAD_SG_ID}|g" \
        -e "s|__BASE_AMI__|${BASE_AMI}|g" \
        -e "s|__WORKER_AMI__|${WORKER_AMI}|g" \
        -e "s|__VPC_CIDRS__|${VPC_CIDRS}|g" \
        -e "s|__RAY_PACKAGE__|${RAY_PACKAGE}|g" \
        -e "s|__RAY_WHEEL_SHA256__|${RAY_WHEEL_SHA256}|g" \
        -e "s|__BOTO3_VERSION__|${BOTO3_VERSION}|g" \
        "$1" > "$2" && ! grep -nE '__[A-Z][A-Z_]*__' "$2"
}
mkdir -p worker-files
fill worker-prepare.sh worker-files/worker-prepare.sh
```

Then prepare the worker nodes in one of the two ways. Use the same tab in Step 5.

::::{tab-set}

:::{tab-item} Prepared AMI
:sync: Prepared AMI

Launch a builder instance from the AL2023 AMI. Its user data masks the SSM Agent early in the boot, before the agent starts, then runs the script once and reserves a 16 GiB memory pool for the next boot. Whether that succeeds or fails, it writes a line that says which to the instance's console, after the last lines of the script's output if it failed, and powers the instance off. The builder needs no Nitro Enclaves, because it only prepares the image, and it gets no key pair, because nothing logs in to it:

```bash
{ cat <<'EOF'
#cloud-config
bootcmd:
  - systemctl mask --now amazon-ssm-agent
write_files:
  - path: /root/worker-prepare.sh
    permissions: "0700"
    content: |
EOF
  sed 's/^/      /' worker-files/worker-prepare.sh
  cat <<'EOF'
runcmd:
  - |
    if bash /root/worker-prepare.sh > /root/worker-prepare.log 2>&1 &&
        grubby --update-kernel=ALL --args=nitro_enclaves.mempool=16G@0; then
      echo "ray-nitro-sandboxes builder: setup succeeded" > /dev/console
    else
      tail -n 20 /root/worker-prepare.log > /dev/console
      echo "ray-nitro-sandboxes builder: setup failed" > /dev/console
    fi
    poweroff
EOF
} > builder-user-data.yaml
export BUILDER_ID=$(aws ec2 run-instances \
    --image-id "$BASE_AMI" \
    --instance-type m7i.large \
    --subnet-id "$SUBNET_ID" \
    --security-group-ids "$SG_ID" \
    --metadata-options HttpTokens=required,HttpPutResponseHopLimit=1 \
    --block-device-mappings 'DeviceName=/dev/xvda,Ebs={VolumeSize=30,VolumeType=gp3,Encrypted=true}' \
    --user-data file://builder-user-data.yaml \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=${NAME}-builder}]" \
    --query 'Instances[0].InstanceId' --output text)
aws ec2 wait instance-running --instance-ids "$BUILDER_ID"
aws ec2 wait instance-stopped --instance-ids "$BUILDER_ID"
```

The first waiter waits until the builder runs, because the second one fails at once while an instance is still pending. The second waiter gives up after 10 minutes with `Max attempts exceeded`. Run it again.

Read the builder's result from its console output. EC2 makes an instance's console output available some minutes after it launches, so this waits up to 15 minutes for the line:

```bash
for attempt in $(seq 30); do
    BUILDER_RESULT=$(aws ec2 get-console-output --instance-id "$BUILDER_ID" --latest --output text |
        grep -a -o -m 1 -E 'ray-nitro-sandboxes builder: setup (succeeded|failed)')
    [ -n "$BUILDER_RESULT" ] && break
    sleep 30
done
echo "${BUILDER_RESULT:-The console output has no result yet. Run this block again.}"
```

If the setup failed, the 20 lines before the result are the end of the setup's log, which say which command failed and why. Read them, then terminate the builder, fix the cause, and launch a new one:

```bash
aws ec2 get-console-output --instance-id "$BUILDER_ID" --latest --output text |
    grep -a -B 20 -m 1 'ray-nitro-sandboxes builder: setup failed'
```

Create the worker AMI from the stopped builder, wait until it's available, and terminate the builder. The block makes the AMI only from a builder whose setup succeeded:

```bash
if [ "$BUILDER_RESULT" = "ray-nitro-sandboxes builder: setup succeeded" ]; then
    export WORKER_AMI=$(aws ec2 create-image \
        --instance-id "$BUILDER_ID" \
        --name "${NAME}-worker-$(date -u +%Y%m%d%H%M%S)" \
        --description "Ray worker node for AWS Nitro Sandboxes" \
        --tag-specifications "ResourceType=image,Tags=[{Key=Name,Value=${NAME}-worker}]" \
            "ResourceType=snapshot,Tags=[{Key=Name,Value=${NAME}-worker}]" \
        --query ImageId --output text)
    aws ec2 wait image-available --image-ids "$WORKER_AMI"
    aws ec2 terminate-instances --instance-ids "$BUILDER_ID"
else
    echo "The builder's setup didn't succeed, so this makes no AMI from it." >&2
fi
```

The AMI holds Ray, Firecracker, the tools, the guest image, and the memory pool's kernel parameter, so every worker node that boots from it has its pool from the first boot, and joins the cluster without a reboot or any setup. The Nitro System measures the same guest image on every worker node, which is the basis for attestation, should your workloads need it. See [Security on the cluster](#security-on-the-cluster).

Build a new AMI whenever you change `RAY_PACKAGE`, because the guest image carries Ray's agent and the backend refuses an image whose agent speaks another protocol, and when you want a newer kernel or Firecracker. To move a cluster to it, delete the cluster's sandboxes and run `ray down -y cluster.filled.yaml`. Then fill `head-policy.json` and `cluster.yaml` again, run the `put-role-policy` command of Step 4 again, and run Step 6.
:::

:::{tab-item} First-boot setup
:sync: First-boot setup

Every worker node boots from the AL2023 AMI and prepares itself:

```bash
export WORKER_AMI="$BASE_AMI"
```

The cluster configuration in Step 5 gives each worker node user data that masks the SSM Agent before it starts, and reserves the memory pool and reboots the instance once, early in its first boot. Cloud-init runs `bootcmd` very early in every boot, as its [Bootcmd module](https://docs.cloud-init.io/en/latest/reference/modules.html#bootcmd) documentation describes, and the command reboots only when the kernel's command line lacks the pool. The cluster launcher then copies the `worker-files` directory to the node and runs the script in it. A new worker node takes longer to join than one from a prepared AMI, and each one downloads and builds what it needs, so two worker nodes can differ, such as when a newer Ray wheel or a newer package comes out between their launches.
:::

::::

## Step 4: Create the head node's role

The autoscaler on the head node launches and terminates the worker nodes with the head node's IAM role. Without a role in the configuration, the cluster launcher creates one with full access to EC2 and Amazon S3. This guide creates a narrower role instead.

Save the following policy as `head-policy.json`. With it, the head node can describe instances and instance types; launch only `m7i.4xlarge` worker nodes, from the worker AMI, into the cluster's subnet, security group, and key pair, with IMDSv2, encrypted volumes, and the cluster's tags; update the status tags of the cluster's instances; terminate only the cluster's worker nodes, not the head node; and, with the SSM Agent that AL2023 includes, register with Systems Manager and carry Session Manager sessions, with the permissions of [Creating an IAM role with minimal Session Manager permissions](https://docs.aws.amazon.com/systems-manager/latest/userguide/getting-started-create-iam-instance-profile.html#create-iam-instance-profile-ssn-only):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadInstances",
      "Effect": "Allow",
      "Action": ["ec2:DescribeInstances", "ec2:DescribeInstanceTypes"],
      "Resource": "*"
    },
    {
      "Sid": "LaunchWorkersOfThisCluster",
      "Effect": "Allow",
      "Action": "ec2:RunInstances",
      "Resource": "arn:aws:ec2:__AWS_REGION__:__ACCOUNT_ID__:instance/*",
      "Condition": {
        "StringEquals": {
          "aws:RequestTag/ray-cluster-name": "__NAME__",
          "aws:RequestTag/ray-node-type": "worker",
          "ec2:InstanceType": "m7i.4xlarge",
          "ec2:MetadataHttpTokens": "required"
        },
        "ForAllValues:StringEquals": {
          "aws:TagKeys": ["ray-cluster-name", "ray-node-type", "Name", "ray-node-status",
                          "ray-launch-config", "ray-user-node-type", "ray-launch-request"]
        }
      }
    },
    {
      "Sid": "LaunchEncryptedVolumes",
      "Effect": "Allow",
      "Action": "ec2:RunInstances",
      "Resource": "arn:aws:ec2:__AWS_REGION__:__ACCOUNT_ID__:volume/*",
      "Condition": {"Bool": {"ec2:Encrypted": "true"}}
    },
    {
      "Sid": "LaunchFromTheseResources",
      "Effect": "Allow",
      "Action": "ec2:RunInstances",
      "Resource": [
        "arn:aws:ec2:__AWS_REGION__::image/__WORKER_AMI__",
        "arn:aws:ec2:__AWS_REGION__:__ACCOUNT_ID__:subnet/__SUBNET_ID__",
        "arn:aws:ec2:__AWS_REGION__:__ACCOUNT_ID__:security-group/__SG_ID__",
        "arn:aws:ec2:__AWS_REGION__:__ACCOUNT_ID__:key-pair/__NAME__",
        "arn:aws:ec2:__AWS_REGION__:__ACCOUNT_ID__:network-interface/*"
      ]
    },
    {
      "Sid": "TagAtLaunch",
      "Effect": "Allow",
      "Action": "ec2:CreateTags",
      "Resource": [
        "arn:aws:ec2:__AWS_REGION__:__ACCOUNT_ID__:instance/*",
        "arn:aws:ec2:__AWS_REGION__:__ACCOUNT_ID__:volume/*"
      ],
      "Condition": {"StringEquals": {"ec2:CreateAction": "RunInstances"}}
    },
    {
      "Sid": "UpdateTheStatusTagsOfThisClustersInstances",
      "Effect": "Allow",
      "Action": "ec2:CreateTags",
      "Resource": "arn:aws:ec2:__AWS_REGION__:__ACCOUNT_ID__:instance/*",
      "Condition": {
        "StringEquals": {"ec2:ResourceTag/ray-cluster-name": "__NAME__"},
        "ForAllValues:StringEquals": {
          "aws:TagKeys": ["ray-node-status", "ray-runtime-config", "ray-file-mounts-contents"]
        }
      }
    },
    {
      "Sid": "SessionManager",
      "Effect": "Allow",
      "Action": [
        "ssm:UpdateInstanceInformation",
        "ssmmessages:CreateControlChannel",
        "ssmmessages:CreateDataChannel",
        "ssmmessages:OpenControlChannel",
        "ssmmessages:OpenDataChannel"
      ],
      "Resource": "*"
    },
    {
      "Sid": "TerminateThisClustersWorkers",
      "Effect": "Allow",
      "Action": "ec2:TerminateInstances",
      "Resource": "arn:aws:ec2:__AWS_REGION__:__ACCOUNT_ID__:instance/*",
      "Condition": {
        "StringEquals": {
          "ec2:ResourceTag/ray-cluster-name": "__NAME__",
          "ec2:ResourceTag/ray-node-type": "worker"
        }
      }
    }
  ]
}
```

The policy names the worker nodes' instance type and the tags that the autoscaler sets. If you change the worker nodes' `InstanceType` or add `TagSpecifications` to their configuration, change the policy to match.

Create the role, its policy, and an instance profile for it:

```bash
cat > head-trust.json <<'EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"Service": "ec2.amazonaws.com"},
      "Action": "sts:AssumeRole"
    }
  ]
}
EOF
fill head-policy.json head-policy.filled.json
aws iam create-role --role-name "${NAME}-head" \
    --assume-role-policy-document file://head-trust.json
aws iam put-role-policy --role-name "${NAME}-head" \
    --policy-name launch-workers --policy-document file://head-policy.filled.json
aws iam create-instance-profile --instance-profile-name "${NAME}-head"
aws iam add-role-to-instance-profile --instance-profile-name "${NAME}-head" \
    --role-name "${NAME}-head"
aws iam wait instance-profile-exists --instance-profile-name "${NAME}-head"
```

The worker nodes get no instance profile, so the instance metadata service gives a process on a worker node no credentials of a role that you attach. It still serves the instance's identity role credentials, which EC2 gives every instance and which only the AWS services and features that [Instance identity roles](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html#ec2-instance-identity-roles) lists use. A sandbox reaches neither: with `network="none"`, it has no network interface, and with `network="public"`, the backend's rules reject its traffic to the metadata service. Where Default Host Management Configuration is on in the account and Region, Systems Manager registers an instance even without an instance profile, as [Managing EC2 instances automatically with Default Host Management Configuration](https://docs.aws.amazon.com/systems-manager/latest/userguide/fleet-manager-default-host-management-configuration.html) describes. The builder and the worker nodes mask the SSM Agent before it starts, so they don't register even then. So Session Manager, Run Command, and patching through Systems Manager don't reach the worker nodes. To run a command on a worker node, find its private address with `aws ec2 describe-instances --filters "Name=tag:ray-cluster-name,Values=${NAME}" "Name=tag:ray-node-type,Values=worker" --query 'Reservations[].Instances[].PrivateIpAddress' --output text`, run `ray attach cluster.filled.yaml`, and on the head node run `ssh -i ~/ray_bootstrap_key.pem ec2-user@ADDRESS`. To update the worker nodes' packages, replace them with worker nodes prepared from a newer AL2023 AMI.

## Step 5: Configure the cluster

Save the configuration for your way of preparing the worker nodes as `cluster.yaml`:

::::{tab-set}

:::{tab-item} Prepared AMI
:sync: Prepared AMI

```yaml
# A Ray cluster whose worker nodes run Ray Sandboxes as AWS Nitro Sandboxes.
cluster_name: __NAME__
max_workers: 2
idle_timeout_minutes: 5

provider:
  type: aws
  region: __AWS_REGION__
  # Terminate idle worker nodes, rather than stop them.
  cache_stopped_nodes: False
  # True in a subnet that doesn't give its instances a public IPv4 address.
  use_internal_ips: __USE_INTERNAL_IPS__

auth:
  ssh_user: ec2-user
  ssh_private_key: ./__NAME__.pem
  # Reach the head node through a Session Manager session, by its instance ID.
  ssh_proxy_command: >-
    aws ssm start-session --region __AWS_REGION__ --target %h
    --document-name AWS-StartSSHSession --parameters portNumber=%p
  ssh_proxy_use_node_id: true

available_node_types:
  head:
    # The head node runs no tasks, actors, or sandboxes.
    resources: {"CPU": 0}
    node_config:
      InstanceType: m7i.large
      ImageId: __BASE_AMI__
      KeyName: __NAME__
      SubnetIds: [__SUBNET_ID__]
      SecurityGroupIds: [__SG_ID__]
      IamInstanceProfile:
        Name: __NAME__-head
      MetadataOptions:
        HttpTokens: required
        HttpPutResponseHopLimit: 1
      BlockDeviceMappings:
        - DeviceName: /dev/xvda
          Ebs: {VolumeSize: 30, VolumeType: gp3, Encrypted: true}
  nitro-sandboxes:
    min_workers: 1
    max_workers: 2
    # Each sandbox's task or actor asks for one, so a node runs at most 20, its slots.
    resources: {"nitro_sandbox": 20}
    node_config:
      InstanceType: m7i.4xlarge
      ImageId: __WORKER_AMI__
      KeyName: __NAME__
      SubnetIds: [__SUBNET_ID__]
      SecurityGroupIds: [__SG_ID__]
      EnclaveOptions:
        Enabled: true
      MetadataOptions:
        HttpTokens: required
        HttpPutResponseHopLimit: 1
      BlockDeviceMappings:
        - DeviceName: /dev/xvda
          Ebs: {VolumeSize: 30, VolumeType: gp3, Encrypted: true}

head_node_type: head

# Replace the launcher's default setup commands, which install Ray with the system's pip.
setup_commands: []

head_setup_commands:
  - sudo dnf install -y python3.12 python3.12-pip
  - sudo python3.12 -m venv /opt/ray
  # Install Ray only from a wheel with the hash of Step 1, in a directory that only root can change, and the Boto3
  # version of your machine.
  - >-
    sudo rm -rf /opt/ray/wheels && sudo install -d -m 0755 /opt/ray/wheels &&
    echo '__RAY_PACKAGE__ --hash=sha256:__RAY_WHEEL_SHA256__' | sudo tee /opt/ray/wheels/ray.txt > /dev/null &&
    sudo /opt/ray/bin/pip download --no-deps --only-binary=:all: --require-hashes -r /opt/ray/wheels/ray.txt -d /opt/ray/wheels &&
    sudo /opt/ray/bin/pip install "$(ls /opt/ray/wheels/ray-*.whl)[default]" boto3==__BOTO3_VERSION__
  - echo 'export PATH=/opt/ray/bin:$PATH' | sudo tee /etc/profile.d/ray.sh

head_start_ray_commands:
  - ray stop
  - ray start --head --port=6379 --autoscaling-config=~/ray_bootstrap_config.yaml

worker_start_ray_commands:
  - sudo /opt/ray/bin/ray stop
  # Raise the node's Nitro Sandbox slots from four to 20. They return to four at every boot.
  - echo 20 | sudo tee /sys/class/misc/nitro_enclaves/pcie_slots
  # Ray runs as root, with the cluster token that ray up copied to this user's home.
  - >-
    sudo env
    RAY_OVERRIDE_RESOURCES="$RAY_OVERRIDE_RESOURCES"
    RAY_CLOUD_INSTANCE_ID="$RAY_CLOUD_INSTANCE_ID"
    RAY_NODE_TYPE_NAME="$RAY_NODE_TYPE_NAME"
    RAY_CLOUD_INSTANCE_TYPE_NAME="$RAY_CLOUD_INSTANCE_TYPE_NAME"
    RAY_AUTH_TOKEN_PATH="$HOME/.ray/auth_token"
    RAY_SANDBOX_BACKEND=nitro-sandboxes
    RAY_SANDBOX_NITRO_SANDBOXES_JAILER=/usr/local/bin/jailer
    RAY_SANDBOX_NITRO_SANDBOXES_KERNEL=/opt/ray/nitro-sandboxes-guest/vmlinuz
    RAY_SANDBOX_NITRO_SANDBOXES_INITRD=/opt/ray/nitro-sandboxes-guest/initrd.img
    RAY_SANDBOX_EGRESS_DENY=__VPC_CIDRS__
    /opt/ray/bin/ray start --address=$RAY_HEAD_IP:6379
```
:::

:::{tab-item} First-boot setup
:sync: First-boot setup

```yaml
# A Ray cluster whose worker nodes run Ray Sandboxes as AWS Nitro Sandboxes.
cluster_name: __NAME__
max_workers: 2
idle_timeout_minutes: 5

provider:
  type: aws
  region: __AWS_REGION__
  # Terminate idle worker nodes, rather than stop them.
  cache_stopped_nodes: False
  # True in a subnet that doesn't give its instances a public IPv4 address.
  use_internal_ips: __USE_INTERNAL_IPS__

auth:
  ssh_user: ec2-user
  ssh_private_key: ./__NAME__.pem
  # Reach the head node through a Session Manager session, by its instance ID.
  ssh_proxy_command: >-
    aws ssm start-session --region __AWS_REGION__ --target %h
    --document-name AWS-StartSSHSession --parameters portNumber=%p
  ssh_proxy_use_node_id: true

available_node_types:
  head:
    # The head node runs no tasks, actors, or sandboxes.
    resources: {"CPU": 0}
    node_config:
      InstanceType: m7i.large
      ImageId: __BASE_AMI__
      KeyName: __NAME__
      SubnetIds: [__SUBNET_ID__]
      SecurityGroupIds: [__SG_ID__]
      IamInstanceProfile:
        Name: __NAME__-head
      MetadataOptions:
        HttpTokens: required
        HttpPutResponseHopLimit: 1
      BlockDeviceMappings:
        - DeviceName: /dev/xvda
          Ebs: {VolumeSize: 30, VolumeType: gp3, Encrypted: true}
  nitro-sandboxes:
    min_workers: 1
    max_workers: 2
    # Each sandbox's task or actor asks for one, so a node runs at most 20, its slots.
    resources: {"nitro_sandbox": 20}
    node_config:
      InstanceType: m7i.4xlarge
      ImageId: __WORKER_AMI__
      KeyName: __NAME__
      SubnetIds: [__SUBNET_ID__]
      SecurityGroupIds: [__SG_ID__]
      EnclaveOptions:
        Enabled: true
      # Early in every boot, keep the SSM Agent from starting. Early in the first boot,
      # also reserve the memory pool and reboot once to apply it.
      UserData: |
        #cloud-config
        bootcmd:
          - systemctl mask --now amazon-ssm-agent
          - 'grep -q nitro_enclaves.mempool= /proc/cmdline || { grubby --update-kernel=ALL --args=nitro_enclaves.mempool=16G@0 && reboot; }'
      MetadataOptions:
        HttpTokens: required
        HttpPutResponseHopLimit: 1
      BlockDeviceMappings:
        - DeviceName: /dev/xvda
          Ebs: {VolumeSize: 30, VolumeType: gp3, Encrypted: true}

head_node_type: head

file_mounts:
  /home/ec2-user/worker-files: ./worker-files

# Replace the launcher's default setup commands, which install Ray with the system's pip.
setup_commands: []

head_setup_commands:
  - sudo dnf install -y python3.12 python3.12-pip
  - sudo python3.12 -m venv /opt/ray
  # Install Ray only from a wheel with the hash of Step 1, in a directory that only root can change, and the Boto3
  # version of your machine.
  - >-
    sudo rm -rf /opt/ray/wheels && sudo install -d -m 0755 /opt/ray/wheels &&
    echo '__RAY_PACKAGE__ --hash=sha256:__RAY_WHEEL_SHA256__' | sudo tee /opt/ray/wheels/ray.txt > /dev/null &&
    sudo /opt/ray/bin/pip download --no-deps --only-binary=:all: --require-hashes -r /opt/ray/wheels/ray.txt -d /opt/ray/wheels &&
    sudo /opt/ray/bin/pip install "$(ls /opt/ray/wheels/ray-*.whl)[default]" boto3==__BOTO3_VERSION__
  - echo 'export PATH=/opt/ray/bin:$PATH' | sudo tee /etc/profile.d/ray.sh

worker_setup_commands:
  - sudo bash ~/worker-files/worker-prepare.sh

head_start_ray_commands:
  - ray stop
  - ray start --head --port=6379 --autoscaling-config=~/ray_bootstrap_config.yaml

worker_start_ray_commands:
  - sudo /opt/ray/bin/ray stop
  # Raise the node's Nitro Sandbox slots from four to 20. They return to four at every boot.
  - echo 20 | sudo tee /sys/class/misc/nitro_enclaves/pcie_slots
  # Ray runs as root, with the cluster token that ray up copied to this user's home.
  - >-
    sudo env
    RAY_OVERRIDE_RESOURCES="$RAY_OVERRIDE_RESOURCES"
    RAY_CLOUD_INSTANCE_ID="$RAY_CLOUD_INSTANCE_ID"
    RAY_NODE_TYPE_NAME="$RAY_NODE_TYPE_NAME"
    RAY_CLOUD_INSTANCE_TYPE_NAME="$RAY_CLOUD_INSTANCE_TYPE_NAME"
    RAY_AUTH_TOKEN_PATH="$HOME/.ray/auth_token"
    RAY_SANDBOX_BACKEND=nitro-sandboxes
    RAY_SANDBOX_NITRO_SANDBOXES_JAILER=/usr/local/bin/jailer
    RAY_SANDBOX_NITRO_SANDBOXES_KERNEL=/opt/ray/nitro-sandboxes-guest/vmlinuz
    RAY_SANDBOX_NITRO_SANDBOXES_INITRD=/opt/ray/nitro-sandboxes-guest/initrd.img
    RAY_SANDBOX_EGRESS_DENY=__VPC_CIDRS__
    /opt/ray/bin/ray start --address=$RAY_HEAD_IP:6379
```

The `file_mounts` copy the `worker-files` directory of Step 3 to each node, and `worker_setup_commands` run its script. The head node gets the directory too, and doesn't run the script.
:::

::::

Fill in the placeholders:

```bash
fill cluster.yaml cluster.filled.yaml
```

The configuration works as follows:

* The head node has `{"CPU": 0}`, so it runs only Ray's own processes and the drivers of Ray jobs. It installs Ray from `RAY_PACKAGE`, from a wheel with the hash of Step 1, with your machine's Boto3 version for the autoscaler, in a virtual environment, `/opt/ray`, and runs Ray as `ec2-user`.
* The `nitro-sandboxes` worker nodes declare a custom resource, `nitro_sandbox`, of 20, the number of sandbox slots that the start commands raise each node to. Ask for one in every task or actor that creates a sandbox, so that Ray places it on a worker node, the autoscaler adds a worker node when every slot is in use, and a node isn't asked for more sandboxes than it has slots. The cluster launcher also sets each worker node's CPUs and memory from its instance type, 16 CPUs and 70% of its 64 GiB, about 44.8 GiB, and Ray places tasks and actors by those too. That memory figure doesn't leave out the memory pool. To keep Ray from reserving more memory for tasks and actors than a worker node has outside the pool, set `memory`, in bytes, in the node type's `resources` too, for example to 70% of the 48 GiB outside this guide's 16 GiB pool, `36077725286`. The cluster runs one to two worker nodes. Raise `max_workers` for more.
* `ssh_proxy_command` runs each SSH connection to the head node through a Session Manager session with the `AWS-StartSSHSession` document, as in [Allowing SSH connections for Session Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-getting-started-enable-ssh-connections.html#ssh-connections-enable), and `ssh_proxy_use_node_id: true` makes the head node's instance ID the session's target. The cluster launcher leaves both settings out of the head node's copy of the configuration, so the autoscaler reaches the worker nodes over SSH inside the VPC.
* `use_internal_ips` is `True` when the subnet doesn't give its instances a public IPv4 address, because the cluster launcher accepts a subnet like that only with this setting. It doesn't change how `ray up` reaches the head node, by its instance ID through Session Manager.
* `setup_commands: []` replaces the cluster launcher's default setup commands, which install Ray with the system's `pip`.
* Each worker node raises its slots and starts Ray as root, with the cluster's token, the `nitro-sandboxes` backend, Firecracker's jailer, the prebuilt guest image, and `RAY_SANDBOX_EGRESS_DENY` set to the VPC's address ranges. Raised slots return to four at every boot, so the start commands raise them every time Ray starts. `sudo` drops the caller's environment, so the command passes on the variables that the cluster launcher sets for Ray with this configuration. `RAY_OVERRIDE_RESOURCES` holds the node's resources, and the three others tell the autoscaler which instance and node type the node is. Without them, the autoscaler never sees the node finish its setup, and terminates it after 30 minutes by default. If you add `labels` to the node type or set `auth_mode`, also pass `RAY_OVERRIDE_LABELS` or `RAY_AUTH_MODE`.
* Every node requires version 2 of the instance metadata service (IMDSv2), with a hop limit of 1, so a container on a node can't reach the instance metadata service, and encrypts its root volume, which holds the image cache and the sandboxes' scratch disks. Each scratch disk is a sparse file of up to 10 GiB by default, so size `VolumeSize` for what a node's sandboxes write at the same time.
* `cache_stopped_nodes: False` terminates the worker nodes that the autoscaler removes, rather than stopping them, so a node always boots with fresh slots.

To change the configuration of a running cluster, edit `cluster.yaml`, run the `fill` command again, delete the cluster's sandboxes, and run Step 6's `ray up` again.

## Step 6: Launch the cluster

Launch the head node. `ray up` installs Ray on it, starts Ray, and starts the autoscaler, which then launches the first worker node:

```bash
ray up -y cluster.filled.yaml
```

If `ray up` fails with an error that calls the IAM instance profile invalid, the instance profile of Step 4 isn't visible to EC2 yet. Wait a little and run `ray up` again.

`ray up` returns when the head node is ready. Wait until the first worker node has joined and reports its `nitro_sandbox` resources. With setup at first boot, that takes longer than with a prepared AMI, and longer still when the setup script's downloads are slow. The command gives up after 20 minutes:

```bash
ray exec cluster.filled.yaml \
    "timeout 1200 bash -c 'until ray status | grep -q nitro_sandbox; do sleep 15; done' && ray status"
```

If it gives up, read the autoscaler's log on the head node, which shows each worker node's setup and the errors of its start commands:

```bash
ray exec cluster.filled.yaml 'tail -n 100 /tmp/ray/session_latest/logs/monitor.out'
```

## Step 7: Run a sandbox from a Ray job

The dashboard and the Ray Jobs API listen only on the head node's loopback address. Forward the dashboard's port to your machine over SSH, through Session Manager. The command keeps running, so run it in a second terminal, from the same directory:

```bash
ray dashboard cluster.filled.yaml
```

In the first terminal, write a driver script that creates a sandbox, runs a script in it, and deletes it:

```bash
mkdir -p sandbox_job
cat > sandbox_job/main.py <<'EOF'
import ray
from ray.experimental import sandbox

ray.init()

sb = sandbox.create(
    image="python:3.12-slim",
    workdir="/workspace",
    cpu=1.0,
    memory="1Gi",
    # Place the sandbox on a worker node, and take one of its sandbox slots.
    resources={"nitro_sandbox": 1},
    # The first sandbox of an image on a node pulls the image.
    timeout_seconds=120,
)

script = """\
import platform
import sys

print("=== Hello from inside Ray Sandbox! ===")
print(f"Python Version : {sys.version}")
print(f"Platform       : {platform.platform()}")
"""
ray.get(sb.write_file.remote("/workspace/main.py", script))

result = ray.get(sb.exec.remote("python3 /workspace/main.py"))
print(f"Exit code: {result.exit_code}")
print("Sandbox output:")
print(result.stdout)

ray.get(sb.delete.remote())
EOF
```

Submit it through the port forward. The Ray Jobs CLI on your machine sends the token that `ray up` shipped to the cluster:

```bash
ray job submit --address http://127.0.0.1:8265 --working-dir sandbox_job -- python main.py
```

The driver runs on the head node, and the `Sandbox` actor runs on a worker node, where it boots a Nitro Sandbox. The output shows the VM's own kernel:

```text
...
(Sandbox pid=<pid>, ip=<worker-ip>) Booted Nitro Sandbox ray-sandbox-<id> (1 vCPUs, 1024 MiB) in <seconds>s
Exit code: 0
Sandbox output:
=== Hello from inside Ray Sandbox! ===
Python Version : 3.12.<patch> (main, <build-date>) [GCC <version>]
Platform       : Linux-<kernel-release>.amzn2023.x86_64-x86_64-with-glibc<version>

------------------------------------------
Job 'raysubmit_<id>' succeeded
------------------------------------------
```

## Step 8: Run sandboxes from tasks

A task or an actor of your own can create sandboxes with `SandboxRuntime`, which uses the worker node's `RAY_SANDBOX_BACKEND`. Without `cpu` or `memory`, a Nitro Sandbox gets the CPU and memory that Ray reserved for its creator, so the task's reservation sizes the VM. The following driver runs four code snippets, each in a sandbox of its own, in parallel:

```bash
mkdir -p sandbox_tasks
cat > sandbox_tasks/main.py <<'EOF'
import ray
from ray.experimental.sandbox.runtime import SandboxRuntime

ray.init()


# Each task reserves 1 CPU, 512 MiB, and one sandbox slot on a worker node.
@ray.remote(num_cpus=1, memory=512 * 1024**2, resources={"nitro_sandbox": 1})
def run_in_sandbox(code: str) -> str:
    runtime = SandboxRuntime()
    # The VM gets the task's reservation: 1 vCPU and 512 MiB.
    sandbox_id = runtime.create(image="python:3.12-slim", timeout_seconds=120)
    try:
        runtime.write_file(sandbox_id, "/tmp/main.py", code)
        result = runtime.exec(sandbox_id, ["python3", "/tmp/main.py"], timeout=60)
        return result.stdout.strip()
    finally:
        runtime.delete(sandbox_id)


snippets = [f"print(sum(range({n})))" for n in (10, 100, 1000, 10000)]
print(ray.get([run_in_sandbox.remote(code) for code in snippets]))
EOF
ray job submit --address http://127.0.0.1:8265 --working-dir sandbox_tasks -- python main.py
```

The job prints each snippet's output:

```text
['45', '4950', '499500', '49995000']
```

Ray places tasks by every resource they ask for. Each worker node has 16 CPUs and 20 `nitro_sandbox`, so it runs at most 16 of these tasks at a time, and the autoscaler adds a worker node, up to `max_workers`, while more of them wait. To run 20 sandboxes on a node, reserve less CPU for each task, such as `num_cpus=0.5`. The VM still gets 1 vCPU, because it gets whole vCPUs, and its vCPUs share the node's CPUs. A task's memory reservation also sizes its VM, so keep it within what the node's memory pool fits for 20 sandboxes, 756 MiB without a network. See [Size and pack sandboxes](#size-and-pack-sandboxes).

## Reach the head node over SSH

If you can't use Session Manager, `ray up` can reach the head node over SSH from your address instead. The head node then needs a public IPv4 address, so use a subnet whose instances get one, unless you run `ray up` from inside the VPC, as the end of this section describes. Change the steps as follows:

1. In Step 1, also set the address from which you reach the head node:

   ```bash
   export MY_CIDR="$(curl -sSf https://checkip.amazonaws.com)/32"
   ```

   `MY_CIDR` is your machine's public IPv4 address, as [checkip.amazonaws.com](https://checkip.amazonaws.com) sees it. If you reach AWS through a proxy or a network address translation (NAT) gateway, set it to that gateway's address instead.

2. In Step 2, also create a security group for the head node only, which admits SSH from your address:

   ```bash
   export HEAD_SG_ID=$(aws ec2 create-security-group \
       --group-name "${NAME}-head-ssh" \
       --description "SSH to the head node of the Ray cluster" \
       --vpc-id "$VPC_ID" \
       --query GroupId --output text)
   aws ec2 authorize-security-group-ingress --group-id "$HEAD_SG_ID" \
       --protocol tcp --port 22 --cidr "$MY_CIDR"
   ```

3. In Step 5, before you fill in the placeholders, delete the `ssh_proxy_command` and `ssh_proxy_use_node_id` settings and their comment from `auth` in `cluster.yaml`, and give the head node both security groups:

   ```yaml
         SecurityGroupIds: [__SG_ID__, __HEAD_SG_ID__]
   ```

   The head node's role doesn't need the `SessionManager` statement of Step 4's policy.

4. In [Clean up](#clean-up), also delete the head node's security group:

   ```bash
   aws ec2 delete-security-group --group-id "$HEAD_SG_ID"
   ```

Ray's `ssh` doesn't check host keys: the cluster launcher passes `StrictHostKeyChecking=no` and `UserKnownHostsFile=/dev/null`, and the cluster configuration can't change them. Over SSH from your address, nothing checks that the host that answers at the head node's address is the head node, and `ray up` sends it your token and a copy of the private key. Use this way only from a network whose path to the head node you trust.

:::{tip}
If you run `ray up` from a machine inside the VPC, such as an EC2 instance or a machine on a virtual private network (VPN) to the VPC, run `export USE_INTERNAL_IPS=True` after Step 1, so that `ray up` reaches the head node at its private address, and admit SSH from that machine's private address instead of `MY_CIDR`. The nodes then need no public IPv4 address, but every node still needs a route to the internet, such as through a NAT gateway, to install packages. The worker nodes also need it to pull container images.
:::

## Configure sandbox networking

A sandbox has no network by default. With `network="public"`, it gets IPv4 egress through its worker node, which masquerades its traffic, so the traffic leaves with the worker node's address. Each worker node filters that traffic outside the VM, with nftables rules in a network namespace that the backend gives each sandbox, and with the node's own table, `inet ray_nitro_sandboxes`. Whatever a sandbox's allowlist says, those rules drop its traffic to the instance metadata service, to the services on the node, to the other sandboxes, and to the networks in `RAY_SANDBOX_EGRESS_DENY`, which the start commands set to the VPC's address ranges, so sandboxes can't reach the cluster's nodes or anything else in the VPC. It accepts Domain Name System (DNS) queries to the sandbox's resolvers before it applies `RAY_SANDBOX_EGRESS_DENY`. By default those resolvers are public, `8.8.8.8` and `1.1.1.1`. See {ref}`ray-core-sandboxes-nitro-sandboxes-networking`.

The following driver gives a sandbox HTTPS to the internet, reads the address that its traffic leaves with, and then takes everything but DNS away. Save it as `sandbox_job/main.py`, in place of Step 7's driver, and submit it as in Step 7:

```python
import ray
from ray.experimental import sandbox

ray.init()

sb = sandbox.create(
    image="python:3.12-slim",
    network="public",
    cidr_allowlist=["internet:443"],
    resources={"nitro_sandbox": 1},
    timeout_seconds=120,
)
fetch = [
    "python3",
    "-c",
    "import urllib.request; "
    "print(urllib.request.urlopen('https://checkip.amazonaws.com', timeout=10).read().decode().strip())",
]
print(ray.get(sb.exec.remote(fetch)).stdout)  # The worker node's public IPv4 address, or its NAT gateway's.

# Allow nothing but DNS from here on.
ray.get(sb.set_egress_allowlist.remote([]))
# The request now times out after 10 seconds for each address of the name, so
# this call can take a while.
print(ray.get(sb.exec.remote(fetch)).exit_code)  # 1

ray.get(sb.delete.remote())
```

A sandbox's traffic leaves with its node's address and through the VPC's routes, so whatever trusts the cluster's network also trusts its sandboxes, such as a bucket policy that grants access to a VPC endpoint, or a service that trusts the addresses that the worker nodes' traffic leaves with, their public addresses or their NAT gateway's. Add the Classless Inter-Domain Routing (CIDR) blocks of the networks that the VPC connects to, such as peered VPCs and on-premises networks, to `RAY_SANDBOX_EGRESS_DENY` in the worker nodes' start commands, separated by commas, and apply the change as the end of Step 5 says. No allowlist entry opens them, apart from DNS to the sandbox's resolvers. See {ref}`ray-sandbox-egress-allowlist`.

## Size and pack sandboxes

A Nitro Sandbox keeps the size that it boots with. It gets `ceil(cpu)` vCPUs and its `memory`, rounded up to 2 MiB, and needs at least 256 MiB. Its memory comes from the worker node's 16 GiB memory pool, not from Ray's memory resource, so a node can run out of pool memory before Ray's memory resource runs out. On each worker node, the 20 slots take 256 MiB of the pool, which leaves 16,128 MiB. In the default confidential mode, each sandbox also takes 50 MiB of the pool, or 66 MiB with `network="public"`. So a worker node fits the following sandboxes at the same time:

| Each sandbox | Sandboxes per worker node |
| --- | --- |
| Up to 740 MiB, with `network="public"` | 20, one per slot |
| Up to 756 MiB, without a network | 20, one per slot |
| 1 GiB, with `network="public"` | 14 |
| 1 GiB, without a network | 15 |
| 2 GiB, with `network="public"` | 7 |

When your sandboxes are larger, set the worker node type's `nitro_sandbox` resource to the number in this table, so that Ray doesn't place more sandboxes on a node than its pool fits. The backend refuses a sandbox that a node can't fit, and names the setting to change. For a larger pool, raise `16G` in `grubby`'s parameter, leaving memory outside the pool for Ray, the node's own processes, and each sandbox's Firecracker process, which the backend limits to 256 MiB by default, and build a new AMI, or launch new worker nodes with setup at first boot. For more slots, raise `20` in the start commands and in the `nitro_sandbox` resource, by steps of eight, each of which takes another 128 MiB of the pool. Apply a change to a running cluster as the end of Step 5 says.

By default, the sandboxes' vCPUs share the node's CPUs, which the EC2 User Guide calls CPU overcommit. An `m7i.4xlarge` has two threads per core, and a core runs only one sandbox, or only the instance itself, at a time, so the physical cores bound the compute available to the sandboxes, about half the vCPUs. AWS Graviton instances have one thread per core. Each sandbox's scratch disk takes up to 10 GiB of the worker node's root volume by default, as the sandbox writes. See {ref}`ray-core-sandboxes-nitro-sandboxes-size` for every limit per node.

## Security on the cluster

Each Nitro Sandbox protects the worker node and its other sandboxes from the code that runs in it. The cluster around the sandboxes has six trust boundaries:

* The key pair's private key logs in as `ec2-user` on every node, and `ec2-user` runs any command as root with `sudo`. `ray up` copies the key to the head node, as `~/ray_bootstrap_key.pem`, so that the autoscaler there reaches the worker nodes. `ec2-user` on the head node runs Ray and the driver of every Ray job, so a job's code can read the key and log in to every worker node as root, and from there run commands in its sandboxes. Give only people whom you trust with root on every node permission to submit jobs, and keep `${NAME}.pem` on your machine as safe as the cluster. In your AWS account, anyone who can create a snapshot of a node's volume and read it, with use of the volume's encryption key, can read the token from it, and from the head node's volume, the key too. Anyone who can call `ec2-instance-connect:SendSSHPublicKey` on a node can log in to it as `ec2-user` with a key of their own, through Session Manager to the head node, or from an address that reaches the node's port 22, because the AL2023 AMI comes with the EC2 Instance Connect agent installed. Anyone who can launch an instance with the head node's role, with `iam:PassRole` on it, gets the role's permissions.
* With the head node's role, the head node can describe the instances and instance types in the Region, launch worker nodes from the worker AMI, update the status tags of the cluster's instances, terminate the cluster's worker nodes, and register with Systems Manager. Every process on the head node, a job's driver included, can use the role. The worker nodes have no instance profile, and don't run the SSM Agent.
* Ray's {ref}`token authentication <token-auth>` is on, and `ray up` ships your machine's token to each node as a file, not in user data: the value of `RAY_AUTH_TOKEN` or the file that `RAY_AUTH_TOKEN_PATH` names, if you set either, and otherwise `~/.ray/auth_token`, which `ray up` creates if it's missing. Every cluster that you launch with the same token accepts it. See {ref}`What token does Ray use? <what-token-does-ray-use>` and {ref}`vm-cluster-token-auth`. The dashboard and the Ray Jobs API listen on the head node's loopback address, so you reach them through `ray dashboard`'s SSH port forward. Ray's other ports are open only to the cluster's own security group.
* No inbound connection from outside the cluster's security group reaches a node. The AWS CLI on your machine and the SSM Agent on the head node each connect out to Session Manager's endpoints over TLS, and `ssh` runs inside that connection. Anyone whom IAM allows to call `ssm:StartSession` on the head node with the `AWS-StartSSHSession` document can open a session to its SSH server, and logs in only with the private key. The document takes the port as a parameter, so the same permission also connects to any other TCP port on the head node without the key, such as the dashboard's, where Ray's token authentication still applies. Grant it only to people whom you trust with the services on the head node. To give someone sessions that reach only the head node's SSH server, allow them a session document of your own instead, of the `Port` session type, with `portNumber` set to `22` and no parameters, as [Session document schema](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-schema.html) describes, and name it in `ssh_proxy_command` without `--parameters`. Because the head node registers with Systems Manager, anyone whom IAM allows to start a shell session on it with the default session document runs commands there, by default as `ssm-user`, which the SSM Agent adds to `sudoers`, and anyone allowed `ssm:SendCommand` on it with a document that runs commands, such as `AWS-RunShellScript`, runs commands there as root, neither with the private key. [Turn on or turn off ssm-user account administrative permissions](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-getting-started-ssm-user-permissions.html) describes how to take `ssm-user` out of `sudoers`. Grant those permissions on the head node only to people whom you trust with root on every node. Ray's `ssh` doesn't check host keys, but a session reaches the instance whose ID Ray gives it, not whatever answers at an address. Session Manager doesn't log what an SSH session carries, as [Allow and control permissions for SSH connections through Session Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-getting-started-enable-ssh-connections.html) notes. To reach the head node over SSH instead, see [Reach the head node over SSH](#reach-the-head-node-over-ssh).
* Ray runs as root on each worker node, because the backend gives each sandbox's Firecracker a user, a directory, and limits of its own, and, for `network="public"`, creates network namespaces, network devices, and nftables rules. Firecracker runs through its jailer as that user, never as root, and with io_uring refused. The boundary protects the node from a sandbox, not a sandbox from the node. In confidential mode, the default, the node can't read a sandbox's memory, but it chooses the image, and Ray's agent in the guest runs the commands that the node sends, so anyone with root on a worker node can run commands in its sandboxes. See {ref}`ray-core-sandboxes-nitro-sandboxes-isolation`.
* A worker node pulls every container image that a sandbox names, from the registry that the name gives, over the node's own network and outside the sandbox's egress rules, and unpacks it as root. Pull only from registries that you trust.

Ray doesn't relay attestation. With a prepared AMI, every worker node boots the same guest image files, the kernel and initial RAM disk that the Nitro System measures, along with the command line, the launch settings, the devices at boot, and the parent's identity. So a verifier that you build can check that a sandbox runs the guest image of your AMI. Don't write an AWS Key Management Service (KMS) key policy that releases secrets on the measurements of an image that runs Ray's agent, because the agent runs every command that the node sends it, so the node could read what the key decrypts. See [Confidential and direct modes](../../../core/sandboxes-nitro-sandboxes.md#confidential-and-direct-modes).

## Limitations

* Delete the cluster's sandboxes before you run `ray up` again, which restarts Ray on every node, or `ray down`. A sandbox that a Ray worker created stops with that worker, and the backend that starts next on the node deletes what it left.
* The nodes in this guide are x86_64, and the worker nodes have one Non-Uniform Memory Access (NUMA) node, which the memory pool's `@0` names. On an instance type with more than one, reserve a pool on each, as in {ref}`ray-core-sandboxes-nitro-sandboxes-prepare`.
* The backend doesn't support GPUs, host mounts, checkpoints, pausing a sandbox, or committing a sandbox to an image. See {ref}`ray-core-sandboxes-nitro-sandboxes-unsupported`.
* The worker nodes run sandboxes on the `nitro-sandboxes` backend only.
* `worker-prepare.sh` installs Firecracker 1.19.0. Check [Firecracker's releases](https://github.com/firecracker-microvm/firecracker/releases) for a newer one, and set `FIRECRACKER_VERSION` to it. Don't set it to 1.18.0. That release's jailer doesn't create the `nitro_enclaves` device in its chroot when the device's minor number, which `grep nitro_enclaves /proc/misc` shows, is below 100 ([Firecracker issue 6490](https://github.com/firecracker-microvm/firecracker/issues/6490)), so on such a node the backend refuses to start sandboxes through it.

## Clean up

The instances, their volumes, and the worker AMI's snapshot incur charges until you delete them. Stop the port forward with Ctrl+C in its terminal, and delete the cluster's sandboxes. Then take the cluster down, and wait until every instance with the cluster's tag terminates:

```bash
ray down -y cluster.filled.yaml
aws ec2 wait instance-terminated --filters "Name=tag:ray-cluster-name,Values=${NAME}"
```

If you prepared a worker AMI, deregister it and delete its snapshot:

```bash
aws ec2 deregister-image --image-id "$WORKER_AMI" --delete-associated-snapshots
```

If Step 3 stopped before the builder instance powered off, terminate the instance named `${NAME}-builder` too, before you delete the security group. Delete the other resources:

```bash
aws ec2 delete-security-group --group-id "$SG_ID"
aws ec2 delete-key-pair --key-name "$NAME"
aws iam remove-role-from-instance-profile --instance-profile-name "${NAME}-head" \
    --role-name "${NAME}-head"
aws iam delete-instance-profile --instance-profile-name "${NAME}-head"
aws iam delete-role-policy --role-name "${NAME}-head" --policy-name launch-workers
aws iam delete-role --role-name "${NAME}-head"
rm -f "${NAME}.pem" worker-prepare.sh builder-user-data.yaml \
    head-trust.json head-policy.json head-policy.filled.json cluster.yaml cluster.filled.yaml
rm -rf worker-files sandbox_job sandbox_tasks
```

If `delete-security-group` reports a `DependencyViolation`, the instances' network interfaces aren't released yet. Wait a little and run it again.

If no other cluster uses your machine's token and you didn't set `RAY_AUTH_TOKEN` or `RAY_AUTH_TOKEN_PATH`, also delete `~/.ray/auth_token`.

## Next steps

* See {ref}`ray-core-sandboxes-nitro-sandboxes` for how the `nitro-sandboxes` backend runs a sandbox, its settings, and troubleshooting.
* See {ref}`ray-core-sandboxes` for the full Ray Sandboxes API.
* See [Launching Ray Clusters on AWS](launching-clusters/aws.md) for more about the cluster launcher on AWS, and {ref}`vms-autoscaling` to tune the autoscaler.
