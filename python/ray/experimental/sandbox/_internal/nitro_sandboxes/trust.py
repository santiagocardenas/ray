"""What root on a Nitro Sandboxes parent runs and opens.

The backend runs as root, so a program it finds through the Ray worker's
``PATH``, or a file it boots that another local user can rewrite, would let
that user choose what root runs or what every sandbox boots. Programs are
looked up on a fixed system path, and every file is refused unless only root
or the backend's own user can change it or the directories above it.
"""

import os
import shutil
import stat
from typing import NamedTuple

# Where the backend looks programs up, whatever PATH the Ray worker has.
# /usr/local/bin is where the backend's documentation installs Firecracker
# and its jailer.
SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


class UntrustedFile(Exception):
    """A file that root would run or open, which another user could change."""


def _capitalized(what: str) -> str:
    return what[:1].upper() + what[1:]


def check_trusted_file(path: str, what: str) -> str:
    """Refuse a file that a user other than root or this one could change.

    Args:
        path: The file, as a setting or a lookup names it.
        what: What the file is, for the error, such as "the guest image".

    Returns:
        The file's real path, the one to run or open, so that a symbolic
        link can't be repointed between the check and the use.

    Raises:
        UntrustedFile: If the file is missing, or it or a directory above
            it belongs to another user or is writable by others. A
            directory with the sticky bit set may be writable by others.
    """
    owners = (0, os.geteuid())
    real = os.path.realpath(path)
    try:
        info = os.stat(real)
    except OSError as err:
        raise UntrustedFile(f"Can't read {what} {path}: {err}") from err
    if info.st_uid not in owners or info.st_mode & 0o022:
        raise UntrustedFile(
            f"{_capitalized(what)} {path} must belong to root or user "
            f"{os.geteuid()}, and only its owner may write to it"
        )
    parent = os.path.dirname(real)
    while True:
        info = os.stat(parent)
        if info.st_uid not in owners or (
            info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX
        ):
            raise UntrustedFile(
                f"{parent}, which holds {what} {path}, must belong to root or "
                f"user {os.geteuid()}, and only they may write to it unless "
                "its sticky bit is set"
            )
        if parent == os.path.dirname(parent):
            return real
        parent = os.path.dirname(parent)


class Program(NamedTuple):
    """A program that root runs, as ``trusted_program`` found it.

    Run ``path`` with ``name`` as argv[0]: ``subprocess.run([program.name,
    ...], executable=program.path)``. ``path`` is the file that was
    checked, so a symbolic link can't be repointed between the check and the
    run, and ``name`` keeps the name that multi-call programs read to choose
    what they do, such as kmod's ``modinfo`` or mke2fs's ``mkfs.ext4``.
    """

    name: str
    path: str


def trusted_program(name: str, what: str) -> Program:
    """Find ``name`` on ``SYSTEM_PATH`` and check it.

    Args:
        name: A program name, such as "nft", or a path, which is checked
            as it is.
        what: What the program is, for the error.

    Returns:
        The program as found, and its real path.

    Raises:
        UntrustedFile: If it isn't found, or another user could change it.
    """
    found = name if os.sep in name else shutil.which(name, path=SYSTEM_PATH)
    if not found:
        raise UntrustedFile(f"{_capitalized(what)} {name!r} isn't in {SYSTEM_PATH}")
    return Program(found, check_trusted_file(found, what))
