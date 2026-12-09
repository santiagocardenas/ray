---
myst:
  html_meta:
    description: "Deploy the Modal-compatible Ray Sandbox gRPC facade on Amazon EC2, run each sandbox as an AWS Nitro Sandbox with Ray's nitro-sandboxes backend, and manage sandboxes with the Modal Python SDK."
---

(vm-modal-sandbox-nitro-sandboxes)=

# Deploy a Modal-compatible Ray Sandbox service on AWS Nitro Sandboxes

This guide deploys the Modal-compatible Ray Sandbox gRPC facade on a Ray cluster of Amazon EC2 instances, runs each sandbox as an [AWS Nitro Sandbox](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nitro-sandboxes.html) with Ray's {ref}`nitro-sandboxes backend <ray-core-sandboxes-nitro-sandboxes>`, and creates and manages sandboxes with the Modal Python SDK. It's the EC2 counterpart of {ref}`kuberay-modal-sandbox`, which runs sandboxes with gVisor on Google Kubernetes Engine (GKE). The facade, the client code, and the network settings are the same, and the cluster and the sandbox backend differ.

Each sandbox is a lightweight virtual machine (VM) beside a Ray worker node's EC2 instance, with its own Linux kernel, and the AWS Nitro System enforces the boundary around it. The `nitro-sandboxes` backend launches each VM with Firecracker through the instance's Nitro Enclaves driver, so Ray on the worker nodes runs on the EC2 instance itself, as root, rather than in a container. Firecracker doesn't run as root. The backend starts each sandbox's Firecracker through Firecracker's jailer, as a user of its own, in a directory of its own.

:::{warning}
Ray Sandboxes is an {ref}`alpha <api-stability-alpha>` library in the `ray.experimental.sandbox` package, and the `nitro-sandboxes` backend is part of it. The API and the backend's settings can change in any release.
:::

## How does the service work?

The Modal Python client connects to Ray Serve's gRPC proxy on port 9000 of the Ray head node, through an AWS Systems Manager Session Manager port forward, and authenticates each request with a shared bearer token. The proxy routes the `ModalClient` and `TaskCommandRouter` calls to `RaySandboxGrpcFacade`, the Ray Serve deployment that `ray.experimental.sandbox.http.grpc_app:build_app` builds.

For each sandbox, the facade schedules a named, detached `SandboxHost` actor on a worker node. The worker nodes run Ray with `RAY_SANDBOX_BACKEND=nitro-sandboxes`, so each `SandboxHost` boots its sandbox as a Nitro Sandbox and runs commands and file calls in it through Ray's guest agent. The head node runs with no CPUs for Ray tasks, so no sandbox and no facade replica runs on it.

None of the instances accepts connections from outside the cluster. Their security group admits traffic only from the cluster's own instances, and you reach the head node through Session Manager. A sandbox's traffic leaves its worker node with the node's own address, which that security group admits, so each worker node also drops sandbox traffic to the address ranges of the virtual private cloud (VPC).

Ray sends the cluster's token between the nodes in plaintext over insecure connections, as {ref}`token-auth` explains. Here that traffic stays inside the VPC, and the security group admits only the cluster's own instances. Use network-level encryption within the VPC if that isn't enough for your workload.

## Prerequisites

You need the following:

* A Bash shell. The commands in this guide use Bash's word splitting.
* The AWS Command Line Interface (AWS CLI) version 2, with credentials that can create, describe, and delete a security group, an AWS Identity and Access Management (IAM) role and instance profile, two Systems Manager parameters, and EC2 instances, and that can create an AWS Key Management Service (AWS KMS) key and schedule its deletion. The credentials must also be able to pass the role to EC2 with `iam:PassRole`, tag what they create, encrypt and decrypt with the key, read the parameters with `ssm:GetParameter` and the public Amazon Linux Amazon Machine Image (AMI) parameter with `ssm:GetParameters`, delete the parameters with `ssm:DeleteParameters`, and start Session Manager sessions on the instances.
* The [Session Manager plugin for the AWS CLI](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html).
* A subnet whose instances can reach the internet, to install packages, Ray, and Firecracker and to pull container images. That's a public subnet that gives each instance a public IPv4 address, or a private subnet with a route to a Network Address Translation (NAT) gateway. No inbound rule admits traffic from the internet in either case.
* `openssl`, which Step 3 uses to generate the tokens.
* Python 3.11 or later and the `modal` client package, installed with `pip install modal==1.7.0`, on your local machine.
* For the worker nodes, an instance type that supports Nitro Sandboxes. The supported types are under Considerations and limitations in [Isolate workloads with AWS Nitro Sandboxes](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nitro-sandboxes.html), in the Amazon EC2 User Guide. This guide uses `m7i.4xlarge`.

## Step 1: Set variables

Set your AWS Region, the subnet for the cluster, a name for the resources this guide creates, and the Ray package to install on every node:

```bash
export AWS_REGION=us-west-2
export SUBNET_ID=<your-subnet-id>
export NAME=ray-modal-nitro-sandboxes
export RAY_PACKAGE="ray[serve]==<version>"
export VPC_ID=$(aws ec2 describe-subnets --subnet-ids "$SUBNET_ID" \
    --query 'Subnets[0].VpcId' --output text)
export VPC_CIDR=$(aws ec2 describe-vpcs --vpc-ids "$VPC_ID" \
    --query "Vpcs[0].CidrBlockAssociationSet[?CidrBlockState.State=='associated'].CidrBlock" \
    --output text | tr '\t' ',')
export ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
export AWS_PAGER=""
: "${VPC_CIDR:?describe-vpcs returned no CIDR block}"
case "$RAY_PACKAGE" in *"<"*) echo "Set RAY_PACKAGE to a Ray version" >&2 ;; esac
```

`VPC_CIDR` lists the VPC's IPv4 address ranges, which Step 5 closes to sandboxes. `AWS_PAGER=""` keeps the AWS CLI from holding the terminal in a pager when a command's output is long, and the last two lines report an error if `VPC_CIDR` is empty, which would leave the VPC open to sandboxes, or if `RAY_PACKAGE` still holds the placeholder. Here and in the later steps, a variable that a command sets is empty when the command fails. If a command in this step fails, fix the error and run the whole block again. In the later steps, fix the error and run only the command that failed, because a command that already created a resource creates another one or fails when it runs again.

Every node of a Ray cluster must run the same Ray version. Set `RAY_PACKAGE` to a Ray release that includes the `nitro-sandboxes` backend, or to a nightly wheel of one commit, as in [Installing from a specific commit](../../../ray-overview/installation.md#installing-from-a-specific-commit), such as `ray[serve] @ https://s3-us-west-2.amazonaws.com/ray-wheels/master/<commit>/ray-3.0.0.dev0-cp312-cp312-manylinux2014_x86_64.whl`. Don't use the wheel under `latest`, which changes every day, so a worker node you launch later could install a different version. The nodes run Python 3.12.

The commands in this guide launch x86_64 instances. On AWS Graviton, use the `al2023-ami-kernel-6.18-arm64` AMI in Steps 4 and 5 and Graviton instance types for every node, such as `m7g.large` for the head node and `m7g.4xlarge` for the worker nodes, and the `manylinux2014_aarch64` Ray wheel.

## Step 2: Create a security group and an instance role

Create a security group whose only inbound rule admits traffic from the group itself, so that Ray's nodes reach each other and no other address reaches them:

```bash
export SG_ID=$(aws ec2 create-security-group \
    --group-name "$NAME" \
    --description "Ray cluster that runs Nitro Sandboxes" \
    --vpc-id "$VPC_ID" \
    --tag-specifications "ResourceType=security-group,Tags=[{Key=Name,Value=$NAME}]" \
    --query GroupId --output text)
aws ec2 authorize-security-group-ingress --group-id "$SG_ID" \
    --ip-permissions "IpProtocol=-1,UserIdGroupPairs=[{GroupId=$SG_ID}]"
```

Create an AWS KMS key to encrypt the two tokens that Step 3 stores. With the AWS managed key `aws/ssm`, any principal in the account that may call `ssm:GetParameter` on a parameter can read it, because you can't set access control policies for that key. With this key's default key policy, your account's IAM policies grant its use, so only principals whose IAM policies allow `kms:Decrypt` on it can read the parameters:

```bash
export KEY_ARN=$(aws kms create-key \
    --description "Tokens of the ${NAME} Ray cluster" \
    --tags "TagKey=Name,TagValue=${NAME}" \
    --query KeyMetadata.Arn --output text)
```

Create an IAM role for the instances. The `session-manager` policy holds the minimal permissions for Session Manager, through which you reach the instances, and with the `read-cluster-tokens` policy, the instances read and decrypt the two tokens. The role grants nothing else, so the instances can't read other parameters:

```bash
aws iam create-role --role-name "$NAME" --assume-role-policy-document '{
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]
}'
aws iam put-role-policy --role-name "$NAME" --policy-name session-manager \
    --policy-document '{
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "ssm:UpdateInstanceInformation",
            "ssmmessages:CreateControlChannel",
            "ssmmessages:CreateDataChannel",
            "ssmmessages:OpenControlChannel",
            "ssmmessages:OpenDataChannel"
        ]}]
    }'
aws iam put-role-policy --role-name "$NAME" --policy-name read-cluster-tokens \
    --policy-document "{
        \"Version\": \"2012-10-17\",
        \"Statement\": [
            {\"Effect\": \"Allow\", \"Action\": \"ssm:GetParameter\", \"Resource\": [
                \"arn:aws:ssm:${AWS_REGION}:${ACCOUNT_ID}:parameter/${NAME}/api-token\",
                \"arn:aws:ssm:${AWS_REGION}:${ACCOUNT_ID}:parameter/${NAME}/ray-auth-token\"]},
            {\"Effect\": \"Allow\", \"Action\": \"kms:Decrypt\", \"Resource\": \"${KEY_ARN}\"}
        ]
    }"
aws iam create-instance-profile --instance-profile-name "$NAME"
aws iam add-role-to-instance-profile --instance-profile-name "$NAME" --role-name "$NAME"
aws iam wait instance-profile-exists --instance-profile-name "$NAME"
```

If your account's Session Manager preferences encrypt sessions with a KMS key or send session logs to Amazon S3 or Amazon CloudWatch Logs, add the permissions that those preferences need to the `session-manager` policy, as in [Create a custom IAM role for Session Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/getting-started-create-iam-instance-profile.html).

IAM changes take a few seconds to reach EC2. If `run-instances` in Step 4 reports that the instance profile is invalid, wait a few seconds and run it again.

Code in a sandbox can't use this role, because the `nitro-sandboxes` backend rejects every sandbox's traffic to the instance metadata service, where the role's credentials are, whatever the sandbox's egress allowlist says.

## Step 3: Store the tokens

The cluster needs two tokens:

* A cluster token. Ray turns on {ref}`token authentication <token-auth>` for every cluster, and `ray start` doesn't create a token, so every node and every client of the cluster needs the same one.
* An API token for the gRPC facade, in the `RAY_SANDBOX_API_TOKEN` environment variable of the Ray nodes. Both `build_app` and the facade's replica refuse to start without it, because Ray Serve's proxies listen on every node's network address. A Modal client needs only this token. Your credentials from the Prerequisites can also start a shell on the instances, so you hold both tokens. To give other people only the API token, see {ref}`vm-modal-sandbox-nitro-sandboxes-client-access`.

Generate each token in a file that only you can read, in the format that `ray get-auth-token --generate` creates. Store each token as a `SecureString` parameter, which the nodes read at first boot, and then delete the files. Reading the values from files keeps the tokens off the command line, where other users of your machine could see them:

```bash
(umask 077 && for token in api-token ray-auth-token; do
    openssl rand -hex 32 | tr -d '\n' > "${token}.txt"
done)
for token in api-token ray-auth-token; do
    aws ssm put-parameter --name "/${NAME}/${token}" --type SecureString \
        --key-id "$KEY_ARN" --value "file://${token}.txt" \
        --tags "Key=Name,Value=${NAME}"
done
rm api-token.txt ray-auth-token.txt
```

:::{warning}
On the nodes, both tokens are in files that only root can read, and the API token is also in the environment of every Ray process. Ray jobs and tasks run as root, so code in any of them can read both tokens, and so can anyone who can open a shell on the instances with Session Manager or run commands on them with Run Command. Anyone who holds the cluster token can submit Ray jobs. The security group admits only the cluster's own instances, so a session or a command on one of them is also the way to submit a Ray job. Anyone who can run commands on these instances, for example with `ssm:StartSession` and a document that opens a shell, `ssm:SendCommand`, or a State Manager association, can hold both tokens, and so can anyone who can read the two parameters and decrypt them with the key, or launch an instance with the role, or copy the instances' volumes, for example with `ec2:CreateSnapshot` or `ec2:CreateImage`. Grant those permissions only to people who may hold both tokens. For a policy that gives a Modal client only the port forward and the API token, see {ref}`vm-modal-sandbox-nitro-sandboxes-client-access`.
:::

## Step 4: Launch the head node

Save the following script as `head-user-data.sh`. At the instance's first boot, it installs Ray and writes the two tokens to files that only root can read. It sets `PATH` and the cluster token's path, `RAY_AUTH_TOKEN_PATH`, for login shells, and runs the Ray head node under systemd with no CPUs for tasks, so that the sandboxes and the facade run on the worker nodes:

```bash
#!/bin/bash
set -euo pipefail
dnf install -y python3.12 python3.12-pip
python3.12 -m venv /opt/ray
/opt/ray/bin/pip install "@RAY_PACKAGE@"
printf '%s\n' 'export PATH=/opt/ray/bin:$PATH' 'export RAY_AUTH_TOKEN_PATH=/etc/ray/auth_token' \
    > /etc/profile.d/ray.sh

install -d -m 700 /etc/ray
(
    umask 077
    # Retry until the instance profile's credentials reach the instance.
    for _ in $(seq 30); do
        TOKEN=$(aws ssm get-parameter --region "@REGION@" --name "/@NAME@/api-token" \
            --with-decryption --query Parameter.Value --output text) &&
            RAY_TOKEN=$(aws ssm get-parameter --region "@REGION@" --name "/@NAME@/ray-auth-token" \
                --with-decryption --query Parameter.Value --output text) && break
        sleep 10
    done
    printf 'RAY_SANDBOX_API_TOKEN=%s\n' "${TOKEN:?no API token}" > /etc/ray/ray.env
    printf '%s\n' "${RAY_TOKEN:?no Ray cluster token}" > /etc/ray/auth_token
)

cat > /etc/systemd/system/ray.service <<'EOF'
[Unit]
Description=Ray head node
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/ray/ray.env
Environment=PATH=/opt/ray/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin
Environment=RAY_AUTH_TOKEN_PATH=/etc/ray/auth_token
ExecStart=/opt/ray/bin/ray start --head --num-cpus=0 --block
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now ray.service
```

Fill in the placeholders and launch the head node from the Amazon Linux 2023 AMI. The instance metadata service accepts only Instance Metadata Service Version 2 (IMDSv2) requests, with a hop limit of 1. Whether or not your account turns on Amazon Elastic Block Store (EBS) encryption by default, `Encrypted=true` encrypts the root volume, which holds the token files, with your account's default KMS key for EBS, as [Use encryption with EBS-backed AMIs](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/AMIEncryption.html) describes. If that default key is a customer managed key, the credentials that launch the instances also need the AWS KMS permissions in [Requirements for Amazon EBS encryption](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption-requirements.html):

```bash
sed -e "s|@RAY_PACKAGE@|${RAY_PACKAGE}|" -e "s|@REGION@|${AWS_REGION}|" \
    -e "s|@NAME@|${NAME}|" head-user-data.sh > head-user-data.filled.sh
export HEAD_ID=$(aws ec2 run-instances \
    --image-id resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.18-x86_64 \
    --instance-type m7i.large \
    --subnet-id "$SUBNET_ID" \
    --security-group-ids "$SG_ID" \
    --iam-instance-profile Name="$NAME" \
    --metadata-options HttpTokens=required,HttpPutResponseHopLimit=1 \
    --block-device-mappings 'DeviceName=/dev/xvda,Ebs={VolumeSize=30,VolumeType=gp3,Encrypted=true}' \
    --user-data file://head-user-data.filled.sh \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=${NAME}-head}]" \
    --query 'Instances[0].InstanceId' --output text)
aws ec2 wait instance-running --instance-ids "$HEAD_ID"
export HEAD_IP=$(aws ec2 describe-instances --instance-ids "$HEAD_ID" \
    --query 'Reservations[0].Instances[0].PrivateIpAddress' --output text)
```

## Step 5: Launch the Nitro Sandboxes worker nodes

Each worker node is a Nitro Sandboxes parent instance, prepared as in {ref}`ray-core-sandboxes-nitro-sandboxes-prepare` on the `nitro-sandboxes` backend's page, whose Requirements name the kernel version that Nitro Sandboxes need. Save the following script as `worker-user-data.sh`. At the instance's first boot, it stops if the head node's address or the VPC's address ranges were filled in empty, then installs Firecracker and its jailer after checking their release archive against its published checksum, the tools the backend runs, and Ray, and writes the two tokens to files that only root can read. It turns on IPv4 forwarding, which `network="public"` sandboxes need, and writes a systemd unit that raises the instance's Nitro Sandbox slots to 20, closes the VPC's address ranges to sandboxes with `RAY_SANDBOX_EGRESS_DENY`, and starts Ray with `RAY_SANDBOX_BACKEND=nitro-sandboxes`. With `RAY_SANDBOX_NITRO_SANDBOXES_JAILER`, the unit has the backend start each sandbox's Firecracker through the jailer. The script reserves a 16 GiB memory pool for sandboxes and reboots to apply it:

```bash
#!/bin/bash
set -euo pipefail
# Stop if a placeholder was filled with an empty value: an empty VPC range would leave the VPC open to sandboxes.
test -n "@VPC_CIDR@"
test -n "@HEAD_IP@"
dnf install -y python3.12 python3.12-pip dracut kmod e2fsprogs erofs-utils iproute nftables

cd "$(mktemp -d)"
VERSION=1.18.0
ARCH=$(uname -m)
RELEASE=https://github.com/firecracker-microvm/firecracker/releases/download/v${VERSION}
curl -sSfLO "${RELEASE}/firecracker-v${VERSION}-${ARCH}.tgz"
curl -sSfLO "${RELEASE}/firecracker-v${VERSION}-${ARCH}.tgz.sha256.txt"
# Stop the script if the archive doesn't match its published checksum.
sha256sum -c "firecracker-v${VERSION}-${ARCH}.tgz.sha256.txt"
tar -xzf "firecracker-v${VERSION}-${ARCH}.tgz"
install -m 755 "release-v${VERSION}-${ARCH}/firecracker-v${VERSION}-${ARCH}" /usr/local/bin/firecracker
install -m 755 "release-v${VERSION}-${ARCH}/jailer-v${VERSION}-${ARCH}" /usr/local/bin/jailer
cd /

python3.12 -m venv /opt/ray
/opt/ray/bin/pip install "@RAY_PACKAGE@"
printf '%s\n' 'export PATH=/opt/ray/bin:$PATH' 'export RAY_AUTH_TOKEN_PATH=/etc/ray/auth_token' \
    > /etc/profile.d/ray.sh

install -d -m 700 /etc/ray
(
    umask 077
    # Retry until the instance profile's credentials reach the instance.
    for _ in $(seq 30); do
        TOKEN=$(aws ssm get-parameter --region "@REGION@" --name "/@NAME@/api-token" \
            --with-decryption --query Parameter.Value --output text) &&
            RAY_TOKEN=$(aws ssm get-parameter --region "@REGION@" --name "/@NAME@/ray-auth-token" \
                --with-decryption --query Parameter.Value --output text) && break
        sleep 10
    done
    printf 'RAY_SANDBOX_API_TOKEN=%s\n' "${TOKEN:?no API token}" > /etc/ray/ray.env
    printf '%s\n' "${RAY_TOKEN:?no Ray cluster token}" > /etc/ray/auth_token
)
echo net.ipv4.ip_forward=1 > /etc/sysctl.d/90-ray-nitro-sandboxes.conf

cat > /etc/systemd/system/ray.service <<'EOF'
[Unit]
Description=Ray worker node that runs Nitro Sandboxes
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/ray/ray.env
Environment=PATH=/opt/ray/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin
Environment=RAY_AUTH_TOKEN_PATH=/etc/ray/auth_token
Environment=RAY_SANDBOX_BACKEND=nitro-sandboxes
# Start each sandbox's Firecracker through the jailer, as a user of its own.
Environment=RAY_SANDBOX_NITRO_SANDBOXES_JAILER=/usr/local/bin/jailer
# Keep sandboxes from reaching the VPC, which holds the cluster's nodes.
Environment=RAY_SANDBOX_EGRESS_DENY=@VPC_CIDR@
# Raise the slots to 20 at every boot, because they return to four. That takes 256 MiB of the pool.
ExecStartPre=-/bin/sh -c 'echo 20 > /sys/class/misc/nitro_enclaves/pcie_slots'
ExecStart=/opt/ray/bin/ray start --address=@HEAD_IP@:6379 --block
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable ray.service

grubby --update-kernel=ALL --args="nitro_enclaves.mempool=16G@0"
reboot
```

Size the memory pool for the memory of every sandbox that a node runs at the same time, plus the overhead in {ref}`ray-core-sandboxes-nitro-sandboxes-size` on the `nitro-sandboxes` backend's page. An instance with more than one Non-Uniform Memory Access (NUMA) node needs a pool on each NUMA node, as that section explains. If the unit can't raise the slots, Ray still starts, the backend refuses each sandbox past the fourth and names the setting, and `journalctl -u ray` shows why the write failed.

The jailer of Firecracker 1.18.0 creates `/dev/nitro_enclaves` in Firecracker's directory only when the device's minor number, the first field of `grep nitro_enclaves /proc/misc`, is 100 or more. On a node where it's lower, the backend refuses each sandbox with an error that says so. There, either install a Firecracker release that includes the fix for [Firecracker issue 6490](https://github.com/firecracker-microvm/firecracker/issues/6490), with its jailer, or remove the `RAY_SANDBOX_NITRO_SANDBOXES_JAILER` line and give the device the group that {ref}`ray-core-sandboxes-nitro-sandboxes-prepare` describes, as {ref}`ray-core-sandboxes-nitro-sandboxes-firecracker` explains.

The root volume holds the container images and each sandbox's scratch disk, under `/var/lib/ray/sandbox/nitro-sandboxes`. A scratch disk is a sparse file that takes space only as the sandbox writes to it. The disks are 10 GiB each by default, so 20 sandboxes can address more than the 30 GiB volume holds. Size the volume for your images and for what your sandboxes write.

Fill in the placeholders and launch the worker nodes with Nitro Enclaves enabled and encrypted root volumes, as for the head node. Raise `--count` for more worker nodes:

```bash
sed -e "s|@RAY_PACKAGE@|${RAY_PACKAGE}|" -e "s|@REGION@|${AWS_REGION}|" \
    -e "s|@NAME@|${NAME}|" -e "s|@HEAD_IP@|${HEAD_IP}|" -e "s|@VPC_CIDR@|${VPC_CIDR}|" \
    worker-user-data.sh > worker-user-data.filled.sh
export WORKER_IDS=$(aws ec2 run-instances \
    --image-id resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.18-x86_64 \
    --instance-type m7i.4xlarge \
    --count 1 \
    --enclave-options Enabled=true \
    --subnet-id "$SUBNET_ID" \
    --security-group-ids "$SG_ID" \
    --iam-instance-profile Name="$NAME" \
    --metadata-options HttpTokens=required,HttpPutResponseHopLimit=1 \
    --block-device-mappings 'DeviceName=/dev/xvda,Ebs={VolumeSize=30,VolumeType=gp3,Encrypted=true}' \
    --user-data file://worker-user-data.filled.sh \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=${NAME}-worker}]" \
    --query 'Instances[].InstanceId' --output text)
declare -p AWS_REGION AWS_PAGER NAME SUBNET_ID VPC_ID VPC_CIDR ACCOUNT_ID RAY_PACKAGE \
    SG_ID KEY_ARN HEAD_ID HEAD_IP WORKER_IDS > "${NAME}.env"
```

The last command saves the variables that the remaining steps use to `${NAME}.env`, which is `ray-modal-nitro-sandboxes.env` with the name that Step 1 sets. To use them in another terminal, run `source ray-modal-nitro-sandboxes.env` there, in the same directory.

## Step 6: Deploy the gRPC facade

Open a session on the head node:

```bash
aws ssm start-session --target "$HEAD_ID"
```

In the session, wait for the head node's first boot to finish, and then become root. The root login shell reads the `PATH` and `RAY_AUTH_TOKEN_PATH` settings that the user data writes to `/etc/profile.d/ray.sh`, so Ray's command-line tools find the cluster token. A shell that `sudo su` opens doesn't read them:

```bash
timeout 900 cloud-init status --wait
sudo -i
```

In that shell, write the following Serve config to `sandbox-facade.yaml`:

```bash
cat > sandbox-facade.yaml <<'EOF'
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
EOF
```

`grpc_options` starts Ray Serve's gRPC proxy on port 9000 and registers the `modal.client.ModalClient` and `modal.task_command_router.TaskCommandRouter` services. `advertise_url` tells the facade to return that local URL as the command-router endpoint, which is where the port forward in Step 7 delivers it.

Check that the worker nodes have joined the cluster, then deploy the facade and check that it's running:

```bash
ray status
serve deploy sandbox-facade.yaml
serve status
```

`ray status` shows one active node for each instance, and its CPU total counts only the worker nodes' vCPUs, because the head node adds none. A worker node joins a few minutes after its launch, because it reboots once to reserve its memory pool. If a node doesn't join, start a session on it and read `/var/log/cloud-init-output.log`, which holds the output of its user data script, and `journalctl -u ray`. `serve status` reports the `sandbox-facade` application as `DEPLOYING` until its replica starts, and then as `RUNNING`. Run it again until it shows `RUNNING`.

Leave the head node with `exit` twice, once for the root shell and once for the session.

## Step 7: Run sandboxes with the Modal Python SDK

The port forward to the head node runs in the foreground, so it needs a terminal of its own. Open a second terminal with the same AWS credentials, in the directory you've used so far, load the variables, and forward local port 9000 to port 9000 on the head node:

```bash
source ray-modal-nitro-sandboxes.env
aws ssm start-session --target "$HEAD_ID" \
    --document-name AWS-StartPortForwardingSession \
    --parameters '{"portNumber":["9000"],"localPortNumber":["9000"]}'
```

Leave it running, and run the remaining steps of this guide in the first terminal. By default, Session Manager ends a session after 20 minutes of inactivity, a preference your account can set from 1 to 60 minutes, as in [Specify an idle session timeout value](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-preferences-timeout.html). If the port forward ends, run it again. In the first terminal, configure the Modal SDK:

```bash
export MODAL_SERVER_URL=http://127.0.0.1:9000
export MODAL_SANDBOX_V2=0
export RAY_SANDBOX_API_TOKEN=$(aws ssm get-parameter --name "/${NAME}/api-token" \
    --with-decryption --query Parameter.Value --output text)
```

:::{important}
Set `MODAL_SANDBOX_V2=0`. The Ray Sandbox gRPC facade implements Modal's original Sandbox API, and `modal` 1.7.0 uses a newer one by default.
:::

Save the following script as `run_modal_sandbox.py`. It stops unless `MODAL_SERVER_URL` names the port forward, because without that variable, the Modal SDK connects to the server that your `.modal.toml` profile names, or by default to Modal's hosted service, and sends it the API token. It then creates a sandbox from `python:3.12-slim` with 2 vCPUs and 1024 MiB of memory, writes a Python script into it, runs the script, reads back the file the script writes, and stops the sandbox:

```python
import os
import sys
import modal

# Stop unless the SDK connects through the port forward, so the token goes only to the facade.
if os.environ.get("MODAL_SERVER_URL") != "http://127.0.0.1:9000":
    sys.exit("Set MODAL_SERVER_URL=http://127.0.0.1:9000, the port forward to the head node.")

# Authenticate with any non-empty token ID and the RAY_SANDBOX_API_TOKEN secret.
client = modal.Client.from_credentials(
    "ak-ray",
    os.environ["RAY_SANDBOX_API_TOKEN"],
)

app = modal.App.lookup("ray-sandbox-demo", create_if_missing=True, client=client)

# Give each sandbox VM 2 vCPUs and 1024 MiB of memory.
sb = modal.Sandbox.create(
    app=app,
    image=modal.Image.from_registry("python:3.12-slim"),
    cpu=2.0,
    memory=1024,
    workdir="/workspace",
    timeout=600,
    client=client,
)

script = b"""\
import os
import platform
import sys

with open("/proc/meminfo") as f:
    memory_mib = int(f.readline().split()[1]) // 1024
summary = (
    f"Python: {sys.version.split()[0]}\\n"
    f"Platform: {platform.platform()}\\n"
    f"vCPUs: {os.cpu_count()}, memory: {memory_mib} MiB\\n"
)
print(summary, end="")
with open("/workspace/result.txt", "w") as f:
    f.write(summary)
"""
sb.filesystem.write_bytes(script, "/workspace/main.py")

process = sb.exec("python3", "/workspace/main.py")
exit_code = process.wait()
print(f"Exit code: {exit_code}")
print("Stdout:")
print(process.stdout.read(), end="")

result_bytes = sb.filesystem.read_bytes("/workspace/result.txt")
print("Read from /workspace/result.txt:")
print(result_bytes.decode("utf-8"), end="")

# Stop the VM and release its Ray actor reservation.
sb.terminate()
```

Run the script:

```bash
python3 run_modal_sandbox.py
```

The output is similar to the following. The `Platform` line shows the sandbox's own kernel, which by default is the worker node's kernel booted inside the VM, and the last line shows the VM's size. The kernel reports less memory than the VM has, because it keeps part of it for itself:

```text
Exit code: 0
Stdout:
Python: 3.12.16
Platform: Linux-6.18.65-130.183.amzn2023.x86_64-x86_64-with-glibc2.41
vCPUs: 2, memory: 945 MiB
Read from /workspace/result.txt:
Python: 3.12.16
Platform: Linux-6.18.65-130.183.amzn2023.x86_64-x86_64-with-glibc2.41
vCPUs: 2, memory: 945 MiB
```

(vm-modal-sandbox-nitro-sandboxes-client-access)=
## Give other people access to the service

The credentials that you use in Step 7 can also start a shell on the instances, so they can read both tokens, as the warning in Step 3 explains. A Modal client needs only a port forward to port 9000 on the head node and the API token. To give another person or an application only those, create a session document that forwards to port 9000 only, give their IAM principal a policy that allows that document and the API token, and give them the values of `AWS_REGION`, `NAME`, and `HEAD_ID`, which Step 7 uses.

From the first terminal, create the session document. It's a `Port` session document like `AWS-StartPortForwardingSession`, which Step 7 uses, but its `properties` set the port on the head node to 9000 instead of taking it as a parameter, as in [Session document schema](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-schema.html). Its `localPortNumber` parameter defaults to 9000, and the client keeps that default, because the facade gives clients a command-router URL on local port 9000, the `advertise_url` of Step 6. This section needs `ssm:CreateDocument` and `ssm:DeleteDocument` for the document, and `iam:PutRolePolicy` and `iam:DeleteRolePolicy` on the client's role. Anyone who can update the document or its default version, with `ssm:UpdateDocument` or `ssm:UpdateDocumentDefaultVersion`, or delete and re-create it, with `ssm:DeleteDocument` and `ssm:CreateDocument`, may be able to change the port that the client's policy allows. Give those permissions only to the people who could already start a shell on the instances:

```bash
cat > modal-port-forward.json <<'EOF'
{
    "schemaVersion": "1.0",
    "description": "Forward a local port to port 9000 on the head node",
    "sessionType": "Port",
    "parameters": {
        "localPortNumber": {
            "type": "String",
            "description": "Port number on the local machine to forward traffic to.",
            "allowedPattern": "^([0-9]|[1-9][0-9]{1,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$",
            "default": "9000"
        }
    },
    "properties": {
        "portNumber": "9000",
        "type": "LocalPortForwarding",
        "localPortNumber": "{{ localPortNumber }}"
    }
}
EOF
aws ssm create-document --name "${NAME}-modal-port-forward" --document-type Session \
    --document-format JSON --content file://modal-port-forward.json \
    --tags "Key=Name,Value=${NAME}"
```

Then write the policy to `modal-client-policy.json`:

```bash
cat > modal-client-policy.json <<EOF
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PortForwardToHeadNode",
            "Effect": "Allow",
            "Action": "ssm:StartSession",
            "Resource": [
                "arn:aws:ec2:${AWS_REGION}:${ACCOUNT_ID}:instance/${HEAD_ID}",
                "arn:aws:ssm:${AWS_REGION}:${ACCOUNT_ID}:document/${NAME}-modal-port-forward"
            ]
        },
        {
            "Sid": "ManageOwnSessions",
            "Effect": "Allow",
            "Action": ["ssm:TerminateSession", "ssm:ResumeSession", "ssmmessages:OpenDataChannel"],
            "Resource": "arn:aws:ssm:*:*:session/*",
            "Condition": {"StringEquals": {"ssm:resourceTag/aws:ssmmessages:session-id": "\${aws:userid}"}}
        },
        {
            "Sid": "ReadApiToken",
            "Effect": "Allow",
            "Action": "ssm:GetParameter",
            "Resource": "arn:aws:ssm:${AWS_REGION}:${ACCOUNT_ID}:parameter/${NAME}/api-token"
        },
        {
            "Sid": "DecryptApiToken",
            "Effect": "Allow",
            "Action": "kms:Decrypt",
            "Resource": "${KEY_ARN}",
            "Condition": {"StringEquals": {
                "kms:EncryptionContext:PARAMETER_ARN": "arn:aws:ssm:${AWS_REGION}:${ACCOUNT_ID}:parameter/${NAME}/api-token"
            }}
        }
    ]
}
EOF
```

The backslash keeps Bash from expanding `${aws:userid}`, an IAM policy variable. The policy grants the following, and nothing else. Its limits hold only while the client's other policies don't allow `ssm:StartSession`, `ssm:SendCommand`, or reading the cluster token's parameter:

* The first statement grants `ssm:StartSession` on the head node with only the `${NAME}-modal-port-forward` document. Session Manager checks the document that a session names against the caller's IAM policies, as [Start a session with a document by specifying the session documents in IAM policies](https://docs.aws.amazon.com/systems-manager/latest/userguide/getting-started-specify-session-document.html) describes, so the policy allows no other document. It doesn't allow a shell, because `start-session` without `--document-name` uses the `SSM-SessionManagerRunShell` document, which a policy must name to allow a shell, as in [Start a default shell session by specifying the default session document in IAM policies](https://docs.aws.amazon.com/systems-manager/latest/userguide/getting-started-default-session-document.html). It doesn't allow `AWS-StartPortForwardingSession`, which forwards to whichever port on the head node the caller names. It also doesn't allow `AWS-StartPortForwardingSessionToRemoteHost`, which forwards to other hosts through the instance. AWS security bulletin [2026-107-AWS](https://aws.amazon.com/security/security-bulletins/2026-107-aws/) describes how, with SSM Agent versions earlier than 3.3.4851.0, a user who can start that document could obtain the instance's IAM role credentials.
* With the second statement, the client can end and resume only the sessions that it starts, and open their data channels, which carry the forwarded traffic. Session Manager tags each session with the ID of the caller that started it, as in [Additional sample IAM policies for Session Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/getting-started-restrict-access-examples.html).
* The last two statements grant reading and decrypting the API token's parameter, and no other parameter. Parameter Store passes the parameter's Amazon Resource Name (ARN) to AWS KMS as the encryption context, so the condition limits the key to that parameter, as in [AWS KMS encryption for Parameter Store SecureString parameters](https://docs.aws.amazon.com/systems-manager/latest/userguide/secure-string-parameter-kms-encryption.html).

Attach the policy to the client's IAM role, for example as an inline policy:

```bash
aws iam put-role-policy --role-name <client-role> --policy-name "${NAME}-modal-client" \
    --policy-document file://modal-client-policy.json
```

The client sets `AWS_REGION`, `NAME`, and `HEAD_ID` instead of running `source ray-modal-nitro-sandboxes.env`, and forwards the port with the session document instead of Step 7's `start-session` command:

```bash
aws ssm start-session --target "$HEAD_ID" --document-name "${NAME}-modal-port-forward"
```

The client then runs the rest of Step 7 in another terminal. With this policy, the client can create and manage sandboxes through the facade, but can't open a shell on the instances, reach another port on them, or read the cluster token.

## Size a sandbox

A Nitro Sandbox keeps the size that it boots with, so the Modal SDK's `cpu` and `memory` set it. The VM gets `ceil(cpu)` vCPUs and `memory` MiB, rounded up to 2 MiB, and the `SandboxHost` actor reserves the requested CPUs and memory on the Ray node. When you pass a request and a limit, such as `memory=(512, 2048)`, the VM gets the limit and the actor reserves only the request, so Ray can place more sandboxes on a node than the node fits, and the backend refuses those. Ray places these sandboxes by their 512 MiB, but the 16 GiB pool of Step 5 fits seven VMs of 2048 MiB. A fractional `cpu` does the same, because the VM gets whole vCPUs. With `cpu=0.25`, the actor reserves 0.25 CPU and the VM gets 1 vCPU. Without `cpu` or `memory`, the VM gets the facade's default actor reservation of 1 CPU, and `RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_MEMORY`, which is 512 MiB unless you set it in the worker's environment. The Modal SDK doesn't request disk, so each sandbox's scratch disk is `RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_DISK`, 10 GiB unless you set it.

A sandbox needs at least 256 MiB of memory, and its memory comes from the worker node's memory pool, so a node can run out of pool memory before Ray's memory resource runs out. In the default confidential mode, a sandbox with a network takes its memory plus 66 MiB from the pool, so after the 256 MiB that the 20 slots take, the 16 GiB pool of Step 5 fits 14 sandboxes of 1024 MiB. By CPU, Ray places 16 sandboxes of 1 CPU on an `m7i.4xlarge`, or 15 on the worker node that also runs the facade's replica, which reserves 1 CPU. Each sandbox also holds one of the node's slots, of which the unit in Step 5 makes 20. On an instance with two threads per core, such as `m7i.4xlarge`, a core runs only one sandbox, or only the parent instance, at a time, so the physical cores bound the compute available to the sandboxes, about half the vCPUs. AWS Graviton instances, such as `m7g.4xlarge`, have one thread per core. The backend refuses a sandbox that a node can't fit and names the setting to change. See {ref}`ray-core-sandboxes-nitro-sandboxes-size` for the limits per node.

(vm-modal-sandbox-nitro-sandboxes-networking)=
## Configure sandbox networking

The facade maps the Modal SDK's network settings onto Ray Sandbox network modes and egress allowlists, as in {ref}`the KubeRay guide <kuberay-modal-sandbox>`. With the `nitro-sandboxes` backend, the worker node enforces each sandbox's rules in an nftables table, `inet ray_nitro_sandboxes`, outside the VM.

| Modal SDK setting | Nitro Sandbox behavior |
| --- | --- |
| `block_network=True` | `network="none"`. The VM has no network interface. |
| No network setting | `network="public"` with the default `["internet"]` allowlist. The VM gets a network interface whose traffic the worker node forwards to public internet addresses only. |
| `outbound_cidr_allowlist=[...]` | `network="public"`, restricted to the listed Classless Inter-Domain Routing (CIDR) ranges and ports, plus Domain Name System (DNS) queries to the sandbox's resolvers. |
| `_experimental_set_outbound_network_policy(...)` | Replaces the egress allowlist of a running `network="public"` sandbox. |

Whatever the allowlist says, the worker node accepts only packets from the sandbox's own address, rejects its traffic to the instance metadata service, and drops its traffic to the other sandboxes and services on the node and to the VPC's address ranges in `RAY_SANDBOX_EGRESS_DENY`. The node accepts DNS queries to the sandbox's resolvers before it applies `RAY_SANDBOX_EGRESS_DENY`. By default those resolvers are public, `8.8.8.8` and `1.1.1.1`, and a resolver in the VPC that you set with `RAY_SANDBOX_DEFAULT_DNS` stays reachable on port 53.

A sandbox's traffic leaves with its node's address and through the VPC's routes, so whatever trusts the cluster's network also trusts its sandboxes, such as a bucket policy that grants access to a VPC endpoint with `aws:SourceVpce`, or a service that trusts your NAT gateway's address. Add the CIDR blocks of the networks that the VPC connects to, such as peered VPCs and on-premises networks, to `RAY_SANDBOX_EGRESS_DENY`.

`modal` 1.7.0 marks `outbound_cidr_allowlist` and `_experimental_set_outbound_network_policy` as deprecated, in favor of `outbound_policy` and `set_outbound_policy`, and prints a warning when you use them. Use them anyway, and don't pass `outbound_policy`. The facade implements only the settings in the preceding table, so it doesn't apply `outbound_policy`, and it doesn't implement `set_outbound_policy`.

:::{warning}
A sandbox created with only `outbound_policy` gets the default allowlist, the public internet, as though you passed no network setting, because `modal` 1.7.0 then sends open network access and puts the policy in a field that the facade doesn't read.
:::

For untrusted code that needs to install packages and then run with no egress except DNS queries to its resolvers, start the sandbox with an HTTPS allowlist and tighten it at runtime. Only `block_network=True` leaves a sandbox with no network at all:

```python
import os
import sys
import modal

if os.environ.get("MODAL_SERVER_URL") != "http://127.0.0.1:9000":
    sys.exit("Set MODAL_SERVER_URL=http://127.0.0.1:9000, the port forward to the head node.")

client = modal.Client.from_credentials(
    "ak-ray",
    os.environ["RAY_SANDBOX_API_TOKEN"],
)
app = modal.App.lookup("ray-sandbox-demo", create_if_missing=True, client=client)

sb = modal.Sandbox.create(
    app=app,
    image=modal.Image.from_registry("python:3.12-slim"),
    outbound_cidr_allowlist=["internet:443"],
    client=client,
)

# Install dependencies over HTTPS.
sb.exec("pip", "install", "--quiet", "requests").wait()

# Allow nothing but DNS from here on.
sb._experimental_set_outbound_network_policy(outbound_cidr_allowlist=[])
sb.terminate()
```

To block more destinations on every sandbox of a node, add their CIDR blocks, separated by commas, to `RAY_SANDBOX_EGRESS_DENY` in the worker's systemd unit, and in `worker-user-data.sh` for the nodes you launch later. No allowlist entry opens them, apart from DNS to the sandbox's resolvers. Ray reads the setting when it starts, so run `systemctl daemon-reload` and `systemctl restart ray` on the node, which stops the sandboxes it runs, and the facade's replica if it runs there, until Ray Serve starts it again. See {ref}`ray-sandbox-egress-allowlist`.

## Run sandboxes from a Ray job

The same cluster runs sandboxes for Ray jobs too, as {ref}`kuberay-sandboxing` does on KubeRay. Open a root shell on the head node, as in Step 6, and write the following driver script to `sandbox_job/main.py`:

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

Submit it:

```bash
ray job submit --address http://127.0.0.1:8265 --working-dir sandbox_job -- python main.py
```

The `Sandbox` actor runs on a worker node, whose `RAY_SANDBOX_BACKEND=nitro-sandboxes` makes it a Nitro Sandbox, so the output shows the VM's kernel:

```text
...
(Sandbox pid=5721, ip=172.31.33.176) Booted Nitro Sandbox ray-sandbox-cf3f9449afe1 (1 vCPUs, 1024 MiB) in 1.55s
Exit code: 0
Sandbox output:
=== Hello from inside Ray Sandbox! ===
Python Version : 3.12.16 (main, Nov 24 2026, 05:00:06) [GCC 14.2.0]
Platform       : Linux-6.18.65-130.183.amzn2023.x86_64-x86_64-with-glibc2.41

------------------------------------------
Job 'raysubmit_BJVN18nsbggsTusw' succeeded
------------------------------------------
```

## Limitations

The facade has these limitations with every backend:

* Keep `sandbox-facade` as the only application in the Serve config, because the Modal SDK doesn't send Ray Serve's application routing header.
* Use prebuilt registry images, with `modal.Image.from_registry()`. The facade refuses images with build steps, such as `.pip_install()` or `.run_commands()`. Set the working directory and environment variables when you create the sandbox, with `workdir=` and `secrets=`, not on the image with `.workdir()` or `.env()`. The facade accepts an image with `.workdir()` or `.env()`, but its sandbox fails to start, with an error that the image `base` can't be pulled.
* Egress allowlists name IP addresses, CIDR blocks, or `internet`, each with an optional port or port range. The facade refuses `outbound_domain_allowlist`, because Ray Sandboxes filter egress by IP address and port.
* Secrets work only as inline dictionaries, such as `modal.Secret.from_dict()`.
* Commands don't take standard input. Pass input files with `sb.filesystem.write_bytes()`.
* A command's output arrives when the command exits, not while it runs.
* The facade ignores `idle_timeout` and the port options, such as `encrypted_ports`. A sandbox runs until its `timeout` ends or you terminate it, and nothing exposes its ports.
* The facade ignores the command that you create a sandbox with, as in `modal.Sandbox.create("python", "app.py", ...)`. Run commands with `sb.exec()`.
* `sb.filesystem` reads and writes files, but `list_files()` returns an empty list, and `stat()`, `make_directory()`, `remove()`, and `watch()` fail, because the facade doesn't implement them.
* The facade doesn't apply `outbound_policy`, so a sandbox created with it gets the default allowlist, and it doesn't implement `set_outbound_policy`. Use the settings in {ref}`vm-modal-sandbox-nitro-sandboxes-networking`.

The `nitro-sandboxes` backend adds these four limitations:

* It doesn't support GPUs, host mounts, checkpoints, or committing a sandbox to an image. See {ref}`ray-core-sandboxes-nitro-sandboxes`.
* The facade gives each sandbox Docker's default capabilities, which include `CAP_SYS_CHROOT`, so root in a sandbox can leave its root filesystem in the VM and change Ray's agent there. The VM and the node's rules still contain the sandbox. To keep root inside, add `default_capabilities` with a shorter list to the application's `args` in Step 6, such as `[CAP_AUDIT_WRITE, CAP_KILL, CAP_NET_BIND_SERVICE]`, with which tools that change file owners or users, such as `apt-get`, fail. See {ref}`ray-core-sandboxes-nitro-sandboxes`.
* A sandbox boots its own Linux kernel, and its memory comes from the node's memory pool, which the node reserves at boot. Leave enough memory outside the pool for Ray, the node's own processes, and each sandbox's Firecracker process, which the backend limits to 256 MiB by default.
* Ray on each worker node runs as root, because the backend gives each sandbox's Firecracker a user, a directory, and limits of its own, and, for `network="public"`, creates network devices and nftables rules. Firecracker itself doesn't run as root. The VM boundary protects the node from a sandbox, not a sandbox from the node. In confidential mode, the default, the node can't read a sandbox's memory, but it chooses the image, and Ray's agent in the guest runs the commands that the node sends, so anyone with root on a worker node can run commands in its sandboxes.

## Clean up

The instances, their volumes, and the KMS key incur charges until you delete them. Stop the port forward with Ctrl+C in its terminal, then delete the resources that this guide created from the first terminal. If you use a different terminal, run `source ray-modal-nitro-sandboxes.env` in it first. If you launched more worker nodes after Step 5, add their instance IDs to the first two commands. If you followed {ref}`vm-modal-sandbox-nitro-sandboxes-client-access`, first delete its policy from the client's role and its session document:

```bash
aws iam delete-role-policy --role-name <client-role> --policy-name "${NAME}-modal-client"
aws ssm delete-document --name "${NAME}-modal-port-forward"
```

Then delete the rest:

```bash
aws ec2 terminate-instances --instance-ids "$HEAD_ID" $WORKER_IDS
aws ec2 wait instance-terminated --instance-ids "$HEAD_ID" $WORKER_IDS
aws ec2 delete-security-group --group-id "$SG_ID"
aws ssm delete-parameters --names "/${NAME}/api-token" "/${NAME}/ray-auth-token"
aws kms schedule-key-deletion --key-id "$KEY_ARN" --pending-window-in-days 7
aws iam remove-role-from-instance-profile --instance-profile-name "$NAME" --role-name "$NAME"
aws iam delete-instance-profile --instance-profile-name "$NAME"
aws iam delete-role-policy --role-name "$NAME" --policy-name read-cluster-tokens
aws iam delete-role-policy --role-name "$NAME" --policy-name session-manager
aws iam delete-role --role-name "$NAME"
rm -f head-user-data.sh head-user-data.filled.sh worker-user-data.sh worker-user-data.filled.sh \
    modal-client-policy.json modal-port-forward.json "${NAME}.env"
unset RAY_SANDBOX_API_TOKEN MODAL_SERVER_URL MODAL_SANDBOX_V2
```

The command leaves `$WORKER_IDS` unquoted so that Bash passes each instance ID as its own argument. If `delete-security-group` reports a `DependencyViolation`, the instances' network interfaces aren't released yet. Wait a minute and run it again. AWS KMS deletes the key after a waiting period of 7 days, the shortest waiting period, and doesn't charge for a key while it waits, as [AWS KMS pricing](https://aws.amazon.com/kms/pricing/) says. To keep the key, run `aws kms cancel-key-deletion --key-id "$KEY_ARN"` before the period ends, then `aws kms enable-key --key-id "$KEY_ARN"`, because a key whose deletion you cancel is disabled. AWS KMS then charges for the key as though its deletion was never scheduled.

## Next steps

* See {ref}`ray-core-sandboxes-nitro-sandboxes` for how the `nitro-sandboxes` backend runs a sandbox, its settings, and troubleshooting.
* See {ref}`ray-core-sandboxes` for the full Ray Sandboxes API.
* See {ref}`kuberay-modal-sandbox` to run the same facade with gVisor on KubeRay.
