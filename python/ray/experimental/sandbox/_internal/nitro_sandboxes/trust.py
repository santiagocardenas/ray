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
from typing import Iterator, NamedTuple, Optional, Tuple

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


class Finding(NamedTuple):
    """A file or directory that root uses, which another user could change."""

    #: The file or directory with the problem.
    path: str
    #: Its owner's uid, or None if it couldn't be read.
    uid: Optional[int]
    #: What's wrong with it, such as "belongs to uid 1000".
    problem: str
    #: The path that root would use, when it doesn't exist and ``path`` is
    #: the directory where another user could create it.
    missing: Optional[str] = None

    def describe(self) -> str:
        """The finding as a clause, such as "/opt/bin belongs to uid 1000"."""
        if self.missing:
            return (
                f"{self.missing} doesn't exist, and another user could create "
                f"it, because {self.path} {self.problem}"
            )
        return f"{self.path} {self.problem}"


def _finding(path: str, sticky_is_fine: bool) -> Optional[Finding]:
    """The problem with ``path`` itself, as ``check_trusted_file`` judges it.

    A directory that others may write to is fine only if ``sticky_is_fine``
    and its sticky bit is set, because then they can't rename or remove what
    root put in it. They can still add files, so a directory that programs
    or modules are looked up in mustn't be writable by others at all.
    """
    try:
        info = os.stat(path)
    except OSError as err:
        return Finding(path, None, f"can't be read: {err.strerror}")
    if info.st_uid not in (0, os.geteuid()):
        return Finding(path, info.st_uid, f"belongs to uid {info.st_uid}")
    if info.st_mode & 0o022 and not (
        sticky_is_fine and stat.S_ISDIR(info.st_mode) and info.st_mode & stat.S_ISVTX
    ):
        return Finding(
            path,
            info.st_uid,
            f"is writable by users other than its owner, uid {info.st_uid}",
        )
    return None


def _directories_above(path: str) -> Iterator[str]:
    while path != os.path.dirname(path):
        path = os.path.dirname(path)
        yield path


def _above(path: str) -> Optional[Finding]:
    """The first problem with a directory above ``path``."""
    for directory in _directories_above(path):
        found = _finding(directory, sticky_is_fine=True)
        if found:
            return found
    return None


def file_finding(path: str) -> Optional[Finding]:
    """The first reason ``check_trusted_file`` would refuse ``path``, or None.

    Unlike ``check_trusted_file``, this never raises.
    """
    real = os.path.realpath(path)
    return _finding(real, sticky_is_fine=False) or _above(real)


def tree_finding(
    path: str,
    suffixes: Optional[Tuple[str, ...]] = None,
    skip: Tuple[str, ...] = (),
) -> Optional[Finding]:
    """The first file or directory under ``path``, or above it, that another
    user could change, or None.

    Every directory in the tree must be writable only by its owner, sticky
    bit or not, because a file added to one would be loaded too.

    Args:
        path: The directory.
        suffixes: Check only the files whose names end with one of these,
            the ones that are loaded, or every file if None.
        skip: The names of directories not to look in, whose files aren't
            loaded.

    Returns:
        The finding, or None if only the owners can change them, and the
        owners are root or this process's user.
    """
    real = os.path.realpath(path)
    for directory, subdirectories, files in os.walk(real):
        found = _finding(directory, sticky_is_fine=False)
        if found:
            return found
        subdirectories[:] = sorted(d for d in subdirectories if d not in skip)
        for name in sorted(files):
            if suffixes is not None and not name.endswith(suffixes):
                continue
            file = os.path.join(directory, name)
            if not os.path.exists(file):
                continue  # A dangling symbolic link loads nothing.
            found = _finding(file, sticky_is_fine=False)
            if found:
                return found
    return _above(real)


def lookup_directory_finding(path: str) -> Optional[Finding]:
    """The reason another user could put a file in ``path``, a directory that
    programs or modules are looked up in, or None.

    An empty or relative ``path`` names the working directory. A missing one
    is checked by its nearest existing parent, where another user who could
    write could create it.
    """
    if not path:
        return Finding(path, None, "names the working directory")
    if not os.path.isabs(path):
        return Finding(path, None, "is relative to the working directory")
    existing = path
    while not os.path.exists(existing):
        existing = os.path.dirname(existing)
    real = os.path.realpath(existing)
    found = _finding(real, sticky_is_fine=False) or _above(real)
    if found and existing != path:
        return found._replace(missing=path)
    return found
