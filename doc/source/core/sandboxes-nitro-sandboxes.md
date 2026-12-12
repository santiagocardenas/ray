---
myst:
  html_meta:
    description: "Run Ray Sandboxes as AWS Nitro Sandboxes, which are lightweight virtual machines beside the Ray node that the AWS Nitro System isolates."
---

(ray-core-sandboxes-nitro-sandboxes)=

# AWS Nitro Sandboxes backend

The `nitro-sandboxes` backend runs each Ray sandbox as an [AWS Nitro Sandbox](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nitro-sandboxes.html), a lightweight virtual machine (VM) that runs beside the Amazon EC2 instance of a Ray node, on vCPUs and memory that the instance contributes. The AWS Nitro System enforces the boundary around each sandbox, so code in a sandbox runs on its own kernel and can't reach the node's memory or another sandbox's. The node keeps running Ray. The backend launches each sandbox with [Firecracker](https://github.com/firecracker-microvm/firecracker) through the node's Nitro Enclaves driver, and talks to it over vsock.

:::{warning}
Ray Sandboxes is an {ref}`alpha <api-stability-alpha>` library in the `ray.experimental.sandbox` package, and the `nitro-sandboxes` backend is part of it. The API and the backend's settings can change in any release.
:::

Use the `nitro-sandboxes` backend when a sandbox needs a VM boundary that the Nitro System enforces, such as for code from the users of an AI agent, or code that one tenant runs on nodes that serve others. The boundary protects the node and its other sandboxes from a sandbox, not a sandbox from the node. Ray on the node runs every command and file call in the sandbox, so anyone with root on the node can too. Each sandbox boots a Linux kernel, takes its memory from a pool that the node reserves at boot, and holds one of the node's Nitro Sandbox slots. To compare the backends, see {ref}`Choose a backend <ray-sandbox-choose-backend>`. For the options and operations that this backend doesn't support, see {ref}`ray-core-sandboxes-nitro-sandboxes-unsupported`.

(ray-core-sandboxes-nitro-sandboxes-requirements)=
## Requirements

Every Ray node that runs sandboxes on the `nitro-sandboxes` backend needs the following:

* An EC2 instance type that supports Nitro Sandboxes, launched with Nitro Enclaves enabled. The supported types are under Considerations and limitations in [Isolate workloads with AWS Nitro Sandboxes](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nitro-sandboxes.html), in the Amazon EC2 User Guide. Nitro Sandboxes run on Intel, AMD, and AWS Graviton instances, but not on flex instances or on instances with nested virtualization enabled.
* A kernel whose Nitro Enclaves driver supports Nitro Sandboxes, such as version `6.18.51-120.162.amzn2023` or later of the Amazon Linux 2023 (AL2023) `kernel6.18` package, and a memory pool that the `nitro_enclaves.mempool=` kernel parameter reserves at boot. Without a pool, no sandbox launches.
* Firecracker 1.18 or later, and if you start Firecracker through its jailer, the jailer of the same release. The backend looks them up in `/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin`, `/usr/bin`, `/sbin`, and `/bin`, not in the Ray worker's `PATH`, or takes them from `RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER` and `RAY_SANDBOX_NITRO_SANDBOXES_JAILER`. See {ref}`ray-core-sandboxes-nitro-sandboxes-firecracker`.
* Ray running as root. The backend gives each sandbox's Firecracker a user and limits of its own, and with `network="public"` creates network namespaces, TAP devices, and nftables rules. No sandbox's Firecracker runs as root.
* The tools that the backend runs. It formats scratch disks with `mkfs.ext4` from e2fsprogs. Unless you give it a guest image, it builds one with `dracut`, `modinfo` from kmod, and `ip` from iproute. With `network="public"`, it runs `ip` and `nft` from nftables. It looks up `dracut` and `modinfo` in `/usr/sbin`, `/usr/bin`, `/sbin`, and `/bin`, and every other tool in the directories above. It refuses a tool or a guest image file that a user other than root or the user that runs Ray could change. Pulling images needs `mkfs.erofs` 1.7 or later from erofs-utils. See the {ref}`requirements of Ray Sandboxes <ray-sandbox-requirements>`.

(ray-core-sandboxes-nitro-sandboxes-prepare)=
### Prepare a node

The following steps prepare an AL2023 node. They follow [Run Nitro Sandboxes with Firecracker](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitro-sandboxes-run-firecracker.html) in the Amazon EC2 User Guide, which has the details. To prepare the worker nodes of a cluster that Ray's cluster launcher starts, see {ref}`vm-cluster-nitro-sandboxes`.

1. Launch the instance with Nitro Enclaves enabled, from the AL2023 `kernel6.18` Amazon Machine Image (AMI). Replace the subnet and security group with yours. The instance incurs charges until you terminate it:

   ```bash
   aws ec2 run-instances \
       --image-id resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.18-x86_64 \
       --instance-type m7i.4xlarge \
       --enclave-options Enabled=true \
       --block-device-mappings 'DeviceName=/dev/xvda,Ebs={VolumeSize=30,VolumeType=gp3}' \
       --subnet-id <subnet-id> \
       --security-group-ids <security-group-id>
   ```

   On AWS Graviton, use `al2023-ami-kernel-6.18-arm64` and a Graviton instance type, such as `m7g.4xlarge`. To connect to the instance, add `--key-name`, or an `--iam-instance-profile` for Session Manager.

1. Reserve the memory pool and reboot. Size the pool for the memory of every sandbox that the node runs at the same time, plus the overhead in {ref}`ray-core-sandboxes-nitro-sandboxes-size`. On an instance with more than one Non-Uniform Memory Access (NUMA) node, reserve a pool on each NUMA node, such as `nitro_enclaves.mempool=8G@0,8G@1`. Each sandbox runs on one NUMA node, and its memory comes from that NUMA node's pool. On Graviton, the parameter takes at most three entries. See [Nitro Sandboxes on instances with multiple NUMA nodes](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitro-sandboxes-numa.html).

   The `nitro-sandboxes` backend keeps its image cache, its guest images, and the sandboxes' scratch disks in `/var/lib/ray/sandbox/nitro-sandboxes`, on the root volume. Size the root volume for the images and for what the sandboxes write.

   ```bash
   sudo grubby --update-kernel=ALL --args="nitro_enclaves.mempool=8G@0"
   sudo reboot
   ```

   If the node also runs sandboxes on the gVisor backend, which keeps its own image cache under `/tmp/ray/sandbox`, also bind-mount a directory on the root volume there before you reboot. AL2023 [mounts `/tmp` as a `tmpfs`](https://docs.aws.amazon.com/linux/al2023/ug/compare-al2-al2023-tmp.html), in memory and limited to half of it, so the bind mount keeps gVisor's images on disk. With `nofail`, the instance still boots if the mount fails, so check that `findmnt /tmp/ray/sandbox` lists it before you start Ray, or start Ray from a systemd unit with `RequiresMountsFor=/tmp/ray/sandbox`. The two backends don't share images:

   ```bash
   sudo mkdir -p /var/lib/ray-sandbox
   echo "/var/lib/ray-sandbox /tmp/ray/sandbox none bind,nofail 0 0" | sudo tee -a /etc/fstab
   ```

1. Install Firecracker and the tools that the backend runs:

   ```bash
   cd "$(mktemp -d)"
   VERSION=1.19.0
   ARCH=$(uname -m)
   RELEASE=https://github.com/firecracker-microvm/firecracker/releases/download/v${VERSION}
   curl -sSfLO ${RELEASE}/firecracker-v${VERSION}-${ARCH}.tgz
   curl -sSfLO ${RELEASE}/firecracker-v${VERSION}-${ARCH}.tgz.sha256.txt
   # Install the binary only if the download matches the checksum that comes with the release.
   sha256sum -c firecracker-v${VERSION}-${ARCH}.tgz.sha256.txt \
       && tar -xzf firecracker-v${VERSION}-${ARCH}.tgz \
       && sudo install -m 755 release-v${VERSION}-${ARCH}/firecracker-v${VERSION}-${ARCH} /usr/local/bin/firecracker \
       && sudo install -m 755 release-v${VERSION}-${ARCH}/jailer-v${VERSION}-${ARCH} /usr/local/bin/jailer
   sudo dnf install -y dracut kmod e2fsprogs erofs-utils iproute nftables
   cd -
   ```

1. Give Firecracker access to `/dev/nitro_enclaves` unless you start it through its jailer. The device belongs to `root:root` with mode `0660`, and each sandbox's Firecracker runs as a user of its own, so give the device a group of its own with a udev rule. The backend adds each Firecracker to the device's group, and refuses to start Firecracker without the jailer while that group is `root`. Every member of the group can launch Nitro Sandboxes on the node, so add no user to it:

   ```bash
   sudo groupadd --system ray-nitro-sandboxes
   echo 'KERNEL=="nitro_enclaves", GROUP="ray-nitro-sandboxes", MODE="0660"' | sudo tee /etc/udev/rules.d/90-ray-nitro-sandboxes.rules
   sudo udevadm control --reload
   sudo udevadm trigger --action=change --sysname-match=nitro_enclaves
   ```

1. Raise the node's sandbox slots if it runs more than four sandboxes at a time. Slots grow in steps of eight, rounded up, to at most the number in `pcie_slots_total`. Each step takes 128 MiB of the memory pool, and you can't lower the slots again until the instance reboots, which returns them to four:

   ```bash
   echo 12 | sudo tee /sys/class/misc/nitro_enclaves/pcie_slots
   ```

1. For `network="public"`, turn on IPv4 forwarding. Ray doesn't turn it on, because it changes how the whole instance routes:

   ```bash
   sudo sysctl -w net.ipv4.ip_forward=1
   echo net.ipv4.ip_forward=1 | sudo tee /etc/sysctl.d/90-ray-nitro-sandboxes-forwarding.conf
   ```

1. On a node where nothing else needs io_uring, turn it off. Firecracker's seccomp filters allow io_uring, through which a process can open sockets that the filters otherwise refuse, and Firecracker uses it only for drives with its `Async` engine, which Ray doesn't configure:

   ```bash
   sudo sysctl -w kernel.io_uring_disabled=2
   echo kernel.io_uring_disabled=2 | sudo tee /etc/sysctl.d/90-ray-nitro-sandboxes-io-uring.conf
   ```

   The setting applies to every process on the instance. On a Kubernetes node that other Pods share, such as an Amazon EKS node, set it only when none of those Pods needs io_uring.

Raised slots return to four when the instance reboots, so raise them again on every boot, for example from a systemd unit. EC2 user data runs only on the instance's first boot, before the memory pool exists. The files in `/etc/sysctl.d` keep forwarding on and io_uring off.

To undo these steps on a node, delete the node's sandboxes and stop Ray. Then remove the memory pool, the backend's files, Firecracker and its jailer, the device's group, and the forwarding and io_uring settings, and reboot. A node without a pool has no slots. The reboot also removes the backend's nftables table and its cgroup, and leaves IPv4 forwarding off unless something else on the node turns it on:

```bash
sudo grubby --update-kernel=ALL --remove-args="nitro_enclaves.mempool"
sudo rm -rf /var/lib/ray/sandbox/nitro-sandboxes
sudo rm -f /usr/local/bin/firecracker /usr/local/bin/jailer
sudo rm -f /etc/sysctl.d/90-ray-nitro-sandboxes-forwarding.conf /etc/sysctl.d/90-ray-nitro-sandboxes-io-uring.conf
sudo rm -f /etc/udev/rules.d/90-ray-nitro-sandboxes.rules
sudo groupdel ray-nitro-sandboxes
sudo reboot
```

If you added the bind mount for gVisor, remove it before the reboot with `sudo sed -i '\|/tmp/ray/sandbox|d' /etc/fstab` and `sudo rm -rf /var/lib/ray-sandbox`.

Of the packages that you installed with Firecracker, remove only `erofs-utils` and `nftables` with `dnf remove`, and only if nothing else on the node uses them. The operating system uses the others. To delete an instance that you launched for Ray, run `aws ec2 terminate-instances --instance-ids <instance-id>`.

## Select the backend

Set `RAY_SANDBOX_BACKEND=nitro-sandboxes` in the environment of the Ray workers that create sandboxes. It applies to every `SandboxRuntime` that a process builds, including the ones inside `Sandbox` actors and the HTTP API's `SandboxHost`. See {ref}`ray-sandbox-backends`. To choose it per sandbox actor, pass it in the actor's runtime environment:

```python
import ray
from ray.experimental import sandbox

sb = sandbox.create(
    image="python:3.12-slim",
    cpu=2,
    memory="2Gi",
    disk="10Gi",
    runtime_env={"env_vars": {"RAY_SANDBOX_BACKEND": "nitro-sandboxes"}},
)
result = ray.get(sb.exec.remote(["sh", "-c", "nproc; grep MemTotal /proc/meminfo"]))
print(result.stdout)  # Expect the VM's own vCPUs and memory, not the node's.
ray.get(sb.delete.remote())
```

Without a `Sandbox` actor, such as in an actor or task of your own, pass the backend to the runtime:

```python
from ray.experimental.sandbox import SandboxRuntime

runtime = SandboxRuntime(backend="nitro-sandboxes")
sandbox_id = runtime.create(image="python:3.12-slim", cpu=1, memory="1Gi")
print(runtime.exec(sandbox_id, "uname -r").stdout)
runtime.delete(sandbox_id)
```

Images, `env`, `workdir`, the file calls, `ttl_seconds`, and `get_status()` work as {ref}`Ray Sandboxes <ray-core-sandboxes>` describes. So do commands with their `timeout`, `cwd`, `env`, and `shell`, and through `SandboxRuntime.exec()`, with `user` and `combine_output`. A command without `timeout` runs until it exits or the sandbox ends.

## How does a sandbox run?

Each sandbox is a VM with the following:

* **A guest image**: by default, the node's own kernel, `/boot/vmlinuz-$(uname -r)`, and an initial RAM disk that Ray builds on the node, with `dracut`, on first use. The RAM disk holds the drivers the guest needs, the Python interpreter that runs Ray on the node with only the standard library modules that Ray's guest agent imports, and the agent itself, which runs as the guest's first process. Ray caches the image under `/var/lib/ray/sandbox/nitro-sandboxes/guest-images` and builds it again when the kernel, the interpreter, a package on the node, or Ray's guest agent or image builder changes. A build takes place before the create's `timeout_seconds` starts, so the first create after one of those changes takes longer. Ray doesn't remove an image it no longer uses. Remove the image directories you no longer need when no sandbox is starting.
* **Two block devices**: the image's cached Enhanced Read-Only File System (EROFS) root filesystem, read-only and shared by every sandbox of the image, and a scratch disk of its own, which holds the sandbox's writes and which the backend deletes with the sandbox. The agent mounts an overlay of the two, and every command and file call runs inside it, so the sandbox sees the image as its root filesystem. The backend caches images in `/var/lib/ray/sandbox/nitro-sandboxes/images`, a cache of its own, and `RAY_SANDBOX_IMAGE_CACHE_MAX_BYTES` and `RAY_SANDBOX_IMAGE_CACHE_MIN_FREE_BYTES` bound it.
* **A vsock device**: the only way Ray talks to the guest.
* **A network interface**: with `network="public"` only.

Commands and file calls run as root with the `capabilities` that you pass, or by default with `CAP_AUDIT_WRITE`, `CAP_KILL`, and `CAP_NET_BIND_SERVICE`, and with an `RLIMIT_NOFILE` of 1024. A command enters its working directory with the same user and capabilities. Each command runs in a cgroup of its own in the guest, so a timeout kills it and every process it started. In the sandbox's root filesystem, `/proc/sys` is read-only, and `/dev` is a small `tmpfs` of its own, with `null`, `zero`, `full`, `random`, `urandom`, `tty`, and the `pts` and `shm` mounts, but not the devices of the guest's disks. A capability list with `CAP_MKNOD`, which `DOCKER_DEFAULT_CAPABILITIES` includes, lets root create those devices there. That root filesystem is a `chroot` in the guest, not a mount namespace. A capability list with `CAP_SYS_CHROOT`, which `DOCKER_DEFAULT_CAPABILITIES` includes, or with others such as `CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_PTRACE`, or `CAP_DAC_READ_SEARCH`, lets root in the sandbox leave it and change Ray's agent in the guest, so that later commands run without these limits. Ray's HTTP sandbox API passes the list in `SandboxAPISettings.default_capabilities`, which defaults to `DOCKER_DEFAULT_CAPABILITIES`, unless a request names its own, and its Modal-compatible facade passes that list for every sandbox. So their sandboxes are in this case unless you set `default_capabilities` to a list without `CAP_SYS_CHROOT` and the other capabilities named above. The VM still contains the sandbox, and the image's disk stays read-only, because Firecracker attaches it read-only. A command's output and a file call's file pass through the guest's memory and the node's, and a reply holds at most 4 GiB, so a call whose output or file approaches the sandbox's memory can stop the sandbox. Bound large output in the command, for example with `head -c`. Commands run in the same process namespace as Ray's agent, so a command can stop its own sandbox. File calls take regular files only. The backend refuses a named pipe or a device at the path rather than wait on it, and fails a file call that takes longer than five minutes.

To pin the guest image, for example to bake it into an AMI or to boot a kernel other than the node's, build it once and point the backend at it:

```bash
sudo "$(command -v python3)" -m ray.experimental.sandbox._internal.nitro_sandboxes.guest_image /opt/ray/nitro-sandboxes-guest
```

Then start Ray on the node with the image's paths in its environment, which its workers inherit:

```bash
export RAY_SANDBOX_NITRO_SANDBOXES_KERNEL=/opt/ray/nitro-sandboxes-guest/vmlinuz
export RAY_SANDBOX_NITRO_SANDBOXES_INITRD=/opt/ray/nitro-sandboxes-guest/initrd.img
```

Run it with the interpreter that runs Ray on the node, because the image carries that interpreter. Run it again after you upgrade Ray, because the backend refuses an image whose agent speaks another protocol. The module is internal to Ray and can change in any release. To remove the image, delete its directory with `sudo rm -rf /opt/ray/nitro-sandboxes-guest`.

The guest kernel must be an Extensible Firmware Interface (EFI) stub image, and in confidential mode it must support device memory buffers (DMB). The AL2023 `kernel6.18` kernels that the parent needs meet both requirements. `RAY_SANDBOX_NITRO_SANDBOXES_KERNEL` can also name a prebuilt Enclave Image File (EIF), without an initrd. Build it from Ray's guest image and for the launch settings that Ray uses, or the launch fails. The EC2 User Guide builds an EIF with `eif_build --pcie-virtio` for a sandbox without CPU overcommit, so set `RAY_SANDBOX_NITRO_SANDBOXES_CPU_OVERCOMMIT=0` with such an image. The command line in the EIF replaces Ray's, so include `panic=1 initcall_blacklist=i8042_init quiet` in it, and `console=ttyS0` to see the guest console in debug mode. See [Attest a Nitro Sandbox](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitro-sandboxes-attestation.html).

(ray-core-sandboxes-nitro-sandboxes-firecracker)=
## How does Firecracker run?

Firecracker runs a sandbox's device backends, which handle data from the guest, so the backend never runs a sandbox's Firecracker as root. Root runs Firecracker itself only with `--version`, to check its version. With the jailer, root runs the jailer, which sets up Firecracker's directory and drops to the sandbox's user before it starts Firecracker. Each sandbox's Firecracker runs as a user and group of its own, without capabilities, with the no-new-privileges flag, and under Firecracker's own seccomp filters. The backend also refuses io_uring to Firecracker and to the jailer with a seccomp filter of its own. Firecracker's filters allow io_uring, through which a process can open sockets that those filters' `socket` rule refuses, and Firecracker uses io_uring only for drives with its `Async` engine, which Ray doesn't configure.

The backend takes each sandbox's uid and gid from `RAY_SANDBOX_NITRO_SANDBOXES_UID_RANGE`, which defaults to `1879048192-1879049215`, a range that [systemd's UID and GID allocation](https://systemd.io/UIDS-GIDS/) leaves unused. That's 1,024 uids, one for each sandbox that a Ray node runs at the same time. Nothing but sandboxes may use them on the instance: no entry in `/etc/passwd`, directory service, or user namespace of a container. Two sandboxes of one Ray node never share a uid, even when Ray workers on it set different ranges, so one sandbox's Firecracker can't signal, trace, or open the files of another's. The backend gives a new sandbox a uid only when no process that it can see runs as it. Ray nodes in separate containers on one instance, such as the worker Pods of a RayCluster on one Kubernetes node, don't see each other's sandboxes, so they can give the same uid to two sandboxes at once. Each search for a free uid starts at a random uid of the range, which spreads the containers' uids over the range but doesn't keep them apart: the more sandboxes the other containers run, and the smaller the range, the likelier a shared uid is. To rule it out, give each container on the instance a range of its own. Two sandboxes that share a uid also share the limit on threads below, which then counts the threads of both sandboxes' Firecracker processes together. When the containers share neither the instance's process or network namespace nor a host directory that holds sandbox files, their own process, mount, and network namespaces keep those Firecracker processes apart.

Firecracker works in a directory of its own, `/var/lib/ray/sandbox/nitro-sandboxes/jail/firecracker/<sandbox-id>/root`, that only its uid can enter. The directory holds the sandbox's scratch disk and vsock socket, and hard links to the guest image and the image's root filesystem, which Firecracker can read but not change. The sandbox's TAP device belongs to the same uid, so Firecracker can attach to it, and to no other TAP device. The backend starts Firecracker in one of two ways:

* **Through Firecracker's jailer**, when `RAY_SANDBOX_NITRO_SANDBOXES_JAILER` names the jailer of the same Firecracker release, such as `/usr/local/bin/jailer`. The jailer creates `/dev/nitro_enclaves` in the directory, switches to it as its root in a mount namespace of its own, and drops to the sandbox's uid, so Firecracker sees only that directory. Firecracker's [production host setup](https://github.com/firecracker-microvm/firecracker/blob/v1.19.0/docs/prod-host-setup.md#jailer-configuration) recommends the jailer. The jailer of Firecracker 1.18.0 doesn't create the device when its minor number, the first field of `grep nitro_enclaves /proc/misc`, is below 100 ([issue #6490](https://github.com/firecracker-microvm/firecracker/issues/6490)), so on such a node the backend refuses to start with it. Firecracker 1.19.0 fixes it.
* **Without the jailer**, otherwise. The backend drops to the sandbox's uid itself, and Firecracker opens `/dev/nitro_enclaves` through the device's group, which {ref}`ray-core-sandboxes-nitro-sandboxes-prepare` sets up. Firecracker can then read what any unprivileged user on the node can read, and the jailer's directory, mount namespace, and device setup don't apply.

Either way, Firecracker gets a fixed environment, none of the Ray worker's open files, and the following limits:

* A file size limit of the sandbox's disk size, the largest file that it writes. That also bounds its log, which the guest can make it write. Firecracker exits if it reaches the limit, which ends that sandbox. Outside debug mode, Firecracker logs only warnings and errors.
* At most `RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER_FILES` open files, 1,024 by default, and `RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER_PIDS` threads, 64 by default, and no core dumps.
* Where the backend can create cgroup v2 groups, as it can for Ray running as root on the instance itself, a cgroup of its own under `/sys/fs/cgroup/ray-nitro-sandboxes`, with that thread limit in `pids.max` and `RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER_MEMORY`, 256 MiB by default, in `memory.max`. That memory includes the node's page cache that the sandbox's disk reads and writes fill, which the kernel reclaims at the limit. The sandbox's own memory comes from the memory pool and doesn't count. In a container, such as a Kubernetes Pod, the root of the cgroup tree is the container's own cgroup, which holds the container's processes, so the kernel doesn't let the backend create those groups, and Firecracker gets the other limits only.

These limits bound Firecracker's own process. They don't bound the sandbox's vCPUs or memory, which the Nitro System enforces. See {ref}`ray-core-sandboxes-nitro-sandboxes-size`.

(ray-core-sandboxes-nitro-sandboxes-isolation)=
## Security and isolation model

The backend isolates each sandbox in the following layers:

* **VM boundary**: Each sandbox is a VM with its own Linux kernel. The AWS Nitro System isolates it from the node and from other sandboxes. Code in it can't access the node's memory, and reaches the node only through its virtual devices.
* **Private root filesystem**: Sandboxes of one image share its cached EROFS root filesystem, which none of them can change. Each sandbox writes to a scratch disk of its own, which the backend deletes with the sandbox. See [How does a sandbox run?](#how-does-a-sandbox-run)
* **Network containment**: With `network="none"`, a sandbox has no network interface. With `network="public"`, nftables rules on the node, outside the VM, filter the sandbox's traffic, reject traffic to the instance metadata service, and keep sandboxes from reaching each other and the node's services. See [Networking](#networking).
* **Unprivileged device backends**: Firecracker, which handles the sandbox's device traffic on the node, runs as a user of its own, without capabilities and under limits, and with the jailer, in a directory of its own. See {ref}`ray-core-sandboxes-nitro-sandboxes-firecracker`.
* **Resource quotas**: The Nitro System enforces each sandbox's vCPUs and memory, and the scratch disk's size bounds its writes. See {ref}`ray-core-sandboxes-nitro-sandboxes-size`. Disk and network bandwidth are unlimited by default, so one sandbox can use all of the node's disk and network bandwidth. To bound each sandbox's, set `RAY_SANDBOX_NITRO_SANDBOXES_DISK_BANDWIDTH`, `RAY_SANDBOX_NITRO_SANDBOXES_DISK_IOPS`, and `RAY_SANDBOX_NITRO_SANDBOXES_NETWORK_BANDWIDTH`. See [Settings](#settings).

The boundary protects the node and its other sandboxes from a sandbox, not a sandbox from the node. Ray on the node runs every command and file call in the sandbox, and the node can read every block device it presents to the sandbox, so anyone with root on the node can reach the sandbox's workload. See [Confidential and direct modes](#confidential-and-direct-modes).

The backend runs as root, and it starts each sandbox's Firecracker through a launcher, `launcher.py` in Ray's package, which it runs with the Ray worker's Python interpreter. The backend checks the programs and guest image files that it runs or boots, and refuses one that a user other than root, or the user that runs Ray, could change, but it doesn't refuse the interpreter or Ray's package. Install them so that only root can change them and the directories above them, because a user who can change either runs code as root at the next sandbox launch. The image layer that every backend shares also runs `mkfs.erofs` and Docker's credential helpers, `docker-credential-<name>`, as root, and finds them on the Ray worker's `PATH`. Keep every directory on that `PATH`, and the programs in it, changeable only by root. When the backend starts in a Ray worker, it logs a warning, once, for each of these that another user could change: the interpreter, its standard library, Ray's sandbox package, and each directory on the worker's `PATH`, with the directories above each. An empty entry on `PATH`, which names the working directory, and a directory on it that doesn't exist but that another user could create get a warning too. Each warning names the file or directory, its owner's uid, and what to change, and the backend starts and runs as it would without it.

By default, the backend runs each sandbox with CPU overcommit, so the Nitro System time-shares the sandboxes' vCPUs over the node's CPUs, and sandboxes share CPU time with each other and with the node, as [Firecracker's Nitro Sandboxes documentation](https://github.com/firecracker-microvm/firecracker/blob/1a20f15d74d846472d073b4c521b8499fc6805ff/docs/nitro-sandboxes/features.md#dedicated-cores-or-overcommit) says. For sandboxes that must not share CPU time with each other or with the node, set `RAY_SANDBOX_NITRO_SANDBOXES_CPU_OVERCOMMIT=0`. Each sandbox then gets whole cores of its own from the Nitro Enclaves CPU pool, which the node's scheduler doesn't use while the sandbox holds them. The node then runs fewer sandboxes, since their vCPUs must fit in the CPU pool. See {ref}`ray-core-sandboxes-nitro-sandboxes-size`.

The Ray worker pulls every image that a caller names, from the registry that the name gives, over the node's own network and outside the sandboxes' egress rules, and it unpacks and converts the image as root. When the registry asks for credentials, the worker answers with the ones that the Docker configuration of the user that runs Ray holds for that registry, sending them to the registry or to the token service that the registry names, so a caller can pull any private image that those credentials can. The worker reaches the token service, and the storage that the registry redirects layer downloads to, over the node's network too. See [Pull from private registries](sandboxes.md#pull-from-private-registries). Pull only from registries that you trust, give the user that runs Ray only registry credentials that every caller may use, and control who can create sandboxes on the node.

(ray-core-sandboxes-nitro-sandboxes-size)=
## Size a sandbox

The Nitro System enforces a sandbox's size, so no cgroup on the node takes part. Each setting works as follows:

* `cpu` becomes `ceil(cpu)` vCPUs. Without `cpu`, the sandbox gets the CPU that Ray reserved for the actor or task that creates it, rounded up the same way, and the node's default, `RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_VCPUS`, when Ray reserved none. That default is 1 vCPU. By default, sandboxes share the node's vCPUs, which the EC2 User Guide calls CPU overcommit. With `RAY_SANDBOX_NITRO_SANDBOXES_CPU_OVERCOMMIT=0`, each vCPU takes a dedicated hardware thread from the Nitro Enclaves CPU pool, and on an instance with two threads per core, Ray rounds an odd count up to the next even one, since a sandbox gets whole cores.
* `memory` is the VM's memory, rounded up to 2 MiB. Without `memory`, the sandbox gets the memory that Ray reserved for its creator, and the node's default, `RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_MEMORY`, when Ray reserved none. That default is 512 MiB. The backend refuses less than 256 MiB. The memory comes from the memory pool. Each sandbox also takes 2 MiB of the pool, and in confidential mode 16 MiB for each of its devices. A sandbox has three devices, and a fourth with `network="public"`. Each step of eight slots that you add also takes 128 MiB of the pool.
* `disk` is the size of the scratch disk. Without `disk`, the size is `RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_DISK`, 10 GiB by default. Writes past it fail with `ENOSPC` in the sandbox. The disk is a sparse file under `/var/lib/ray/sandbox/nitro-sandboxes` on the node, so it takes space only as the sandbox writes, from the file system that holds that directory. The backend doesn't check that space, so size that file system for what the node's sandboxes write at the same time.

A VM can't use idle CPU or memory beyond its size, so the backend sizes a sandbox created without `cpu` or `memory` from its creator's reservation. A `Sandbox` actor reserves the CPU and memory it's scheduled with on the Ray node, and the Modal-compatible facade reserves Modal's `cpu` and `memory` requests for the actor that hosts each sandbox. The sandbox's memory itself comes from the memory pool, which the backend checks before each launch, so a node can run out of pool memory before Ray's memory resource runs out.

Before it launches a sandbox, the backend checks the limits in the EC2 User Guide's [Considerations and limitations](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nitro-sandboxes.html) against every Ray sandbox on the node, and refuses one that would break them. A node runs at most five sandboxes per vCPU and 896 in all, a sandbox has at most as many vCPUs as the node, and with CPU overcommit, the node's sandboxes have at most five times the node's vCPUs. The backend also checks the free slots and the free memory pool that the Nitro Enclaves driver reports, and without CPU overcommit the free CPU pool. It takes from them what Ray's sandboxes that are still booting use, and names the setting to change when one runs out. Before it refuses a sandbox, it deletes what sandboxes whose owner died left on the node, and checks again.

On an instance with two threads per core, a core runs only one Nitro Sandbox, or only the node itself, at a time, so the physical cores bound the compute available to sandboxes, about half the vCPUs. AWS Graviton instances have one thread per core.

On an instance with more than one NUMA node, the instance keeps a memory pool, a CPU pool, and slots for each NUMA node, and each sandbox runs on one NUMA node. The backend places each sandbox on the NUMA node with the fewest of Ray's sandboxes among the NUMA nodes that fit it. A NUMA node fits a sandbox when its free pool memory fits the sandbox's memory and it has enough vCPUs. With CPU overcommit, it needs at least as many vCPUs as the sandbox. Without CPU overcommit, it needs as many free vCPUs in its CPU pool. The backend counts slots for the whole instance only, so a NUMA node can run out of slots first, and Firecracker's launch then fails. The slots of each step of eight go to the NUMA nodes in turn, so raise `pcie_slots`, possibly by more than one step.

(ray-core-sandboxes-nitro-sandboxes-networking)=
## Networking

`network="none"`, the default, gives a sandbox no network interface at all.

`network="public"` gives each sandbox IPv4 egress through the node. The sandbox gets a TAP device, which is a virtual network device on the node, and a `/30` from `RAY_SANDBOX_NITRO_SANDBOXES_SUBNET`, and the node routes and masquerades its traffic. So the sandbox's traffic leaves with the node's address, and anything that grants access by network origin, such as a security group rule that names the node's security group, a VPC endpoint policy, or an allowlist on your own network, grants it to the node's sandboxes too. To keep sandboxes from such destinations, add them to `RAY_SANDBOX_EGRESS_DENY`. The default, `198.19.0.0/16`, holds no public addresses, but a virtual private cloud (VPC) can use it. If the node's VPC, a network it connects to, or your on-premises network uses any of it, set `RAY_SANDBOX_NITRO_SANDBOXES_SUBNET` to a range that none of them uses. The sandbox's `/etc/resolv.conf` lists the resolvers in `dns`. Without `dns`, it lists those in `RAY_SANDBOX_DEFAULT_DNS`, which default to `8.8.8.8` and `1.1.1.1`. The node enforces `cidr_allowlist` and `set_egress_allowlist()` outside the sandbox, with nftables rules that check each packet that a sandbox sends against these six rules, in this order:

1. It must be IPv4, from the sandbox's own address.
1. The table rejects traffic to the instance metadata service, `169.254.169.254`, so the sandbox can't read the credentials of the node's Identity and Access Management (IAM) role, whatever the allowlist says.
1. A sandbox can track at most `RAY_SANDBOX_NITRO_SANDBOXES_MAX_CONNECTIONS` connections, 4096 by default, so that one sandbox can't fill the connection tracking table that every sandbox on the node shares.
1. It accepts Domain Name System (DNS) traffic to the sandbox's resolvers.
1. It drops traffic to the denylist. The denylist holds link-local and loopback addresses, other clouds' metadata services, the Kubernetes API Service, and the networks in `RAY_SANDBOX_EGRESS_DENY`.
1. It accepts traffic to the allowlist and drops everything else.

Because the table checks every packet, flows that a new allowlist no longer permits stall from their next packet. Sandboxes can't reach each other or any service on the node itself, and nothing outside can open a connection to a sandbox. The table also drops every IP packet that a process with a uid of `RAY_SANDBOX_NITRO_SANDBOXES_UID_RANGE` sends from the node itself, because the sandboxes' Firecracker processes open no inet socket. The table sets the connection tracking mark of every connection that a sandbox opens, and forwards a reply only to the sandbox with that connection's mark, so a sandbox that gets the `/30` of an earlier one receives none of its replies. A connection of the new sandbox whose addresses and ports match one of the earlier sandbox's connections stalls until connection tracking forgets the earlier one. Don't let other rulesets on the node change the marks of those connections.

Where the backend can create network namespaces, as when Ray runs as root on an EC2 instance, each `network="public"` sandbox gets one of its own, `ray-nsb-<id>` under `/run/netns`. The sandbox's TAP device, its Firecracker, and a table with only its rules live there, so `nft flush ruleset` on the node, or a firewall service that replaces the node's ruleset, leaves the sandbox's filtering in place. A pair of virtual Ethernet (veth) devices joins the namespace to the node, with the `/30` of `RAY_SANDBOX_NITRO_SANDBOXES_LINK_SUBNET` at the same position as the sandbox's own `/30`. One nftables table that every Ray process on the node shares, `inet ray_nitro_sandboxes`, keeps those devices apart, drops what they send to the node itself, lets only replies reach them, and masquerades their traffic. A Ray process that can't create a network namespace, such as a worker in a container without the `CAP_SYS_ADMIN` capability or with a read-only `/proc/sys`, puts its sandboxes' rules in that shared table instead, and logs that once. `RAY_SANDBOX_NITRO_SANDBOXES_NETNS=1` makes such a create fail, and `RAY_SANDBOX_NITRO_SANDBOXES_NETNS=0` puts every sandbox's rules in the shared table. The default link subnet, `198.18.0.0/16`, is part of the range reserved for network benchmarking, so it holds no public addresses. If the node's VPC, a network it connects to, or your on-premises network uses any of it, set `RAY_SANDBOX_NITRO_SANDBOXES_LINK_SUBNET` to a range that none of them uses, at least as large as `RAY_SANDBOX_NITRO_SANDBOXES_SUBNET`. The backend refuses one that overlaps that subnet, or a network on the node's devices or in its routing table.

The shared table must stay while sandboxes run. Without it, the node still forwards the traffic of the sandboxes whose rules it held, unfiltered, and they can reach the node's own ports, Ray's included. Sandboxes in namespaces of their own keep their rules. But the node no longer keeps their namespaces apart, they can reach the node's own ports that their allowlists open, and the node no longer masquerades their traffic, so their connections out of it fail. `nft flush ruleset` removes the table, and so can a firewall service that replaces the node's ruleset when it starts or reloads. Each `network="public"` sandbox's directory keeps a record of what the backend built its rules from. While such sandboxes run on the node, the backend checks the table against those records: each base chain's type, hook, priority, policy, and rules; each sandbox's chain, connection set, and elements in the table's map and sets; that every entry in the map jumps to its own sandbox's chain; and that the set of sandbox uids covers the running sandboxes' uids. It builds a second table from the records, without hooks, so that the same `nft` lists both. With an `nft` that has no JSON support, it checks only that the base chains are there. It checks before each create and each allowlist change, and every `RAY_SANDBOX_NITRO_SANDBOXES_TABLE_CHECK_SECONDS`. One Ray process on the node also subscribes to nftables' change notifications and checks as soon as a change to the table is committed. A process that can't subscribe, such as one without the `CAP_NET_ADMIN` capability, checks every 5 seconds instead. When something changed, the backend logs an error that says what changed, rewrites the table with the rules in the records, and refuses the create or change that found it. Each sandbox then has the rules that the backend installed for it, so a ruleset saved before an allowlist change and restored afterwards, as a firewall service can restore one, doesn't bring the old allowlist back. A sandbox whose record the backend can't read loses its network rather than its filtering: delete it. Otherwise, repeat the create or change. The backend checks the table in each sandbox's network namespace the same way every `RAY_SANDBOX_NITRO_SANDBOXES_TABLE_CHECK_SECONDS`, and before an allowlist change of that sandbox.

To use the Amazon DNS server of the VPC, pass `dns=["169.254.169.253"]`. The table accepts DNS to a sandbox's resolvers before it checks the denylist. The `dns` entries must be IPv4 addresses. The backend doesn't check that a sandbox can reach them.

`network="host"` and `network="sandbox"` aren't supported.

## Confidential and direct modes

A sandbox runs in confidential mode by default. The Nitro System removes its memory from the node, so the node can't read or change it directly, and each device exchanges data through its own buffer. The node still carries the device traffic, chooses the image, and controls when the sandbox runs. With `RAY_SANDBOX_NITRO_SANDBOXES_MODE=direct`, the node shares the sandbox's memory and can read and write it, and devices move data through it without buffers, with the trust model of a nested VM. Choose direct mode only when the same party operates the node and every sandbox on it.

In either mode, the backend doesn't keep a workload private from the node's administrators. Ray's agent in the guest runs every command and file call that the node sends it, and the node can read every block device it presents to a sandbox, including the scratch disk that holds the sandbox's writes.

Ray doesn't relay attestation. The default guest image includes the `nsm` driver when the kernel builds it. The Nitro System measures the guest image, which is the kernel, the initrd, and the command line, along with the launch settings, the devices at boot, and the parent's identity. It doesn't measure the contents of block devices. So the measurements cover Ray's agent and interpreter, but not the container image, which the sandbox reads from a block device. See [Attest a Nitro Sandbox](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitro-sandboxes-attestation.html) in the Amazon EC2 User Guide.

:::{warning}
Don't write an AWS Key Management Service (KMS) key policy that releases secrets on the measurements of an image that runs Ray's agent. The agent runs every command that the node sends it, so the node could read what the key decrypts.
:::

:::{caution}
`RAY_SANDBOX_NITRO_SANDBOXES_DEBUG=1` boots sandboxes in debug mode, which writes the guest console to the sandbox's `firecracker.log`. A debug-mode sandbox records no image measurements, so don't use it in production.
:::

(ray-core-sandboxes-nitro-sandboxes-unsupported)=
## What doesn't the backend support?

`create()` raises `SandboxCreationError` for what a Nitro Sandbox can't do, rather than ignore it. It refuses the following:

* `gpu_ids`, because GPU passthrough into a Nitro Sandbox is unavailable.
* `mounts`.
* `network="host"` and `network="sandbox"`.
* `_oci_spec_transform_fn`, because no Open Container Initiative (OCI) runtime runs.
* Unknown capability names, and, with `network="public"`, `dns` entries that aren't IPv4 addresses or that are loopback or unspecified addresses.

The backend ignores `rootless`. Nitro Sandboxes don't support snapshot and restore, or pause and resume, so `checkpoint()`, `restore()`, `pause()`, and `resume()` raise `NotImplementedError`, and so does `commit()`. That includes checkpoints on shared storage with `remote=True`.

## Settings

Set these in the environment of the Ray workers that create sandboxes:

| Variable | Meaning |
| --- | --- |
| `RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER` | The Firecracker binary. Defaults to `firecracker` in `/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin`, `/usr/bin`, `/sbin`, or `/bin`. The file and its directories must belong to root or to the user that runs Ray, and only their owner may write to them. |
| `RAY_SANDBOX_NITRO_SANDBOXES_JAILER` | The jailer of the same Firecracker release, such as `/usr/local/bin/jailer`, to start Firecracker through. Unset, the backend drops Firecracker's privileges itself. See {ref}`ray-core-sandboxes-nitro-sandboxes-firecracker`. |
| `RAY_SANDBOX_NITRO_SANDBOXES_UID_RANGE` | `FIRST-LAST`, the uids and gids that sandboxes' Firecracker processes run as, one for each sandbox, which nothing else on the node may use. The default is `1879048192-1879049215`. |
| `RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER_MEMORY`, `RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER_PIDS`, `RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER_FILES` | The memory, threads, and open files of each sandbox's Firecracker process. The defaults are `256Mi`, `64`, and `1024`. The memory limit needs a writable cgroup v2 tree, and `0` removes it. |
| `RAY_SANDBOX_NITRO_SANDBOXES_DISK_BANDWIDTH`, `RAY_SANDBOX_NITRO_SANDBOXES_DISK_IOPS` | The bytes and the operations per second of each of a sandbox's two disks, such as `100Mi` and `3000`. Unset, they're unlimited. |
| `RAY_SANDBOX_NITRO_SANDBOXES_NETWORK_BANDWIDTH` | The bytes per second in each direction of a `network="public"` sandbox's network interface, such as `50Mi`. Unset, it's unlimited. |
| `RAY_SANDBOX_NITRO_SANDBOXES_KERNEL`, `RAY_SANDBOX_NITRO_SANDBOXES_INITRD` | A prebuilt guest image. The kernel can be an EIF, without an initrd. The files and their directories must belong to root or to the user that runs Ray, and only their owner may write to them. Unset, Ray builds one on the node. |
| `RAY_SANDBOX_NITRO_SANDBOXES_MODE` | `confidential`, the default, or `direct`. |
| `RAY_SANDBOX_NITRO_SANDBOXES_CPU_OVERCOMMIT` | `1`, the default, shares the node's vCPUs. `0` gives each sandbox dedicated cores. |
| `RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_VCPUS`, `RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_MEMORY`, `RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_DISK` | The size of a sandbox created without `cpu`, `memory`, or `disk`, and for `cpu` and `memory`, without a Ray reservation either. The defaults are `1`, `512Mi`, and `10Gi`. |
| `RAY_SANDBOX_NITRO_SANDBOXES_SUBNET` | The IPv4 network that `network="public"` sandboxes get their addresses from. The default is `198.19.0.0/16`. |
| `RAY_SANDBOX_NITRO_SANDBOXES_MAX_CONNECTIONS` | The tracked connections that a `network="public"` sandbox can hold. The default is `4096`. |
| `RAY_SANDBOX_NITRO_SANDBOXES_NETNS` | `auto`, the default, gives each `network="public"` sandbox a network namespace of its own when the Ray process can create one. `1` requires one, and `0` puts every sandbox's rules in the node's shared table. |
| `RAY_SANDBOX_NITRO_SANDBOXES_LINK_SUBNET` | The IPv4 network that the veth pairs of sandboxes in namespaces of their own get their addresses from. The default is `198.18.0.0/16`. |
| `RAY_SANDBOX_NITRO_SANDBOXES_TABLE_CHECK_SECONDS` | The seconds between checks of the node's shared nftables table while nothing changes it, and between checks of the tables in sandboxes' network namespaces. The default is `60`. |
| `RAY_SANDBOX_NITRO_SANDBOXES_DEBUG` | `1` boots sandboxes in debug mode, which writes the guest console to the sandbox's `firecracker.log`. In debug mode, the guest kernel boots without `quiet`, so the console shows the whole boot. Don't use it in production. |

Each bandwidth and operations limit refills every second, so a sandbox can use one second's worth at once, and the limits hold approximately rather than exactly. The limits on the image's disk also slow the sandbox's reads of its image. Firecracker enforces them in its device backends, outside the VM.

## Lifecycle on the node

Each sandbox has a directory under `/var/lib/ray/sandbox/nitro-sandboxes/` with its Firecracker configuration and log, and its Firecracker's directory under `jail/firecracker/`, with its vsock socket and its scratch disk. Firecracker runs in the process group of the Ray worker that created the sandbox, so a sandbox stops with its worker, and the next backend on the node that finds the directory of a sandbox whose owner died deletes what's left of it. That's the VM, its TAP device, rules, and network namespace, the scratch disk, Firecracker's directory and cgroup, and the pin on the cached image. A backend looks for those directories when it creates a sandbox, at most once a minute, and again when the node is full. Then it also deletes the network namespaces and veth pairs of sandboxes whose directory is gone. A Firecracker process that doesn't exit when the backend deletes its sandbox keeps the sandbox's directory, so that the next cleanup tries again. Without the jailer, the kernel also stops Firecracker when the process that created the sandbox exits, however it exits, such as a driver script that created it outside a Ray worker. With the jailer, which changes its user before it starts Firecracker, the kernel doesn't, so a sandbox created outside a Ray worker keeps running after its creator exits, and holds its slot and its pool memory, until that cleanup stops it, so delete those explicitly. A Firecracker with a cgroup of its own is no longer in the cgroup of the systemd service that started it, so systemd doesn't signal it. `systemctl stop` lets Ray shut down, and Ray's shutdown ends the Sandbox actors, which delete their sandboxes; in tests, a stop ended a running sandbox both with and without the jailer. When systemd kills Ray's processes instead, as at the end of a stop that times out, the rules above apply: without the jailer the kernel stops Firecracker, and with the jailer the sandbox keeps running until the next backend on the node deletes it as a sandbox whose owner died. When the instance stops or reboots, its sandboxes stop too. The `inet ray_nitro_sandboxes` table stays after the last `network="public"` sandbox goes, with rules that match only the sandboxes' TAP and veth devices and the uids of their Firecracker processes. To remove it, run `sudo nft delete table inet ray_nitro_sandboxes`.

(ray-core-sandboxes-nitro-sandboxes-troubleshooting)=
## Troubleshooting

The following table lists the backend's errors and their fixes.

| Error | Fix |
| --- | --- |
| `/dev/nitro_enclaves not found` | Launch the instance with Nitro Enclaves enabled, on a supported instance type, with a kernel whose driver supports Nitro Sandboxes. |
| `needs read and write access to /dev/nitro_enclaves` | Run Ray as root on the node. |
| `Firecracker not found` | Install Firecracker in `/usr/local/bin`, or set `RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER`. See {ref}`ray-core-sandboxes-nitro-sandboxes-prepare`. |
| `Firecracker runs as an unprivileged user, which opens /dev/nitro_enclaves through the device's group` | Give the device a group of its own, as {ref}`ray-core-sandboxes-nitro-sandboxes-prepare` shows, or set `RAY_SANDBOX_NITRO_SANDBOXES_JAILER`. |
| `The jailer of Firecracker 1.18.0 doesn't create /dev/nitro_enclaves in its chroot` | Install Firecracker 1.19.0 or later, which fixes [Firecracker issue 6490](https://github.com/firecracker-microvm/firecracker/issues/6490), with its jailer, or unset `RAY_SANDBOX_NITRO_SANDBOXES_JAILER`. |
| `must belong to root or user N, and only its owner may write to it`, or `only they may write to it unless its sticky bit is set` | Root runs or boots the file that the error names, so the backend refuses it while another user could change it or a directory above it. Give the file and those directories to root, and take away other users' write access. |
| `Every uid of RAY_SANDBOX_NITRO_SANDBOXES_UID_RANGE ... belongs to a sandbox on this node or to a running process` | Find any process other than a sandbox's Firecracker that runs as a uid of the range, such as a process that a Firecracker the backend no longer tracks left behind, and stop it. Otherwise, set a larger range, of uids that nothing else on the instance uses. |
| `The nftables table inet ray_nitro_sandboxes is gone while N network='public' Nitro Sandboxes run on this node`, the same error for one of its base chains, `The nftables table inet ray_nitro_sandboxes changed (...)`, or `... differs from the rules that Ray installed (...)` | Find what removed or changed the table, such as a firewall service or a tool that edits it, and keep it from doing so again. The backend has put the table back with the rules that it installed for each sandbox. If the error says that it cut off the network of sandboxes whose network record it couldn't read, or that their rules couldn't be put back, delete those sandboxes. Otherwise, repeat the create or change. If the error says that the backend couldn't add the base chains back or rewrite the table, delete every `network="public"` sandbox on the node, and the next create with `network="public"` sets the table up again. |
| `RAY_SANDBOX_NITRO_SANDBOXES_NETNS=1, but this process can't create a network namespace` | The error says what refused it. Run Ray as root on the instance, or set `RAY_SANDBOX_NITRO_SANDBOXES_NETNS` to `auto` or `0`, so that the sandboxes' rules go in the node's shared table. |
| `RAY_SANDBOX_NITRO_SANDBOXES_LINK_SUBNET=... overlaps` | Set `RAY_SANDBOX_NITRO_SANDBOXES_LINK_SUBNET` to a range that the node, its VPC, and `RAY_SANDBOX_NITRO_SANDBOXES_SUBNET` don't use. |
| `This node has no Nitro Sandbox slots` | Reserve a memory pool with `nitro_enclaves.mempool=` and reboot. See {ref}`ray-core-sandboxes-nitro-sandboxes-prepare`. |
| `All N Nitro Sandbox slots of this node are in use`, or Firecracker's `No space left on device` | Raise `pcie_slots`, up to `pcie_slots_total`. See {ref}`ray-core-sandboxes-nitro-sandboxes-prepare`. |
| `... were still booting: they hold what they will take, and until they run the check may count it twice. Try again` | The node looked full only because other sandboxes were still booting, for 30 seconds or the sandbox's `timeout_seconds`, whichever is shorter. Create the sandbox again. |
| `The node's Nitro Enclaves memory pool has N MiB free` | Reserve a larger pool with `nitro_enclaves.mempool=` and reboot. |
| `No NUMA node of this instance fits a Nitro Sandbox` | Reserve pool memory on each NUMA node with `nitro_enclaves.mempool=<size>@<node>` and reboot, or make the sandbox smaller. |
| `network='public' routes sandbox traffic through the parent instance, which needs IPv4 forwarding` | Turn on `net.ipv4.ip_forward`. See {ref}`ray-core-sandboxes-nitro-sandboxes-prepare`. |
| `The Nitro Sandbox didn't boot` | The error ends with the last 20 lines of Firecracker's log, because the backend deletes the sandbox's directory when a create fails. To see the guest's own console in those lines, set `RAY_SANDBOX_NITRO_SANDBOXES_DEBUG=1`. A confidential-mode sandbox needs a guest kernel with DMB support. |
| `No Nitro Sandbox guest image` | The error names what's missing, such as a tool, the running kernel's `/boot/vmlinuz-$(uname -r)`, or a driver the kernel lacks. Install `dracut`, `kmod`, or `iproute`, or build an image elsewhere and set `RAY_SANDBOX_NITRO_SANDBOXES_KERNEL` and `RAY_SANDBOX_NITRO_SANDBOXES_INITRD`. |
