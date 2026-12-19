"""Confined, durable local storage for evidence and immutable archives."""

import hashlib
import os
import re
import stat
import tempfile
from pathlib import Path

from bpim.archive_contract import MAX_BLOB
from bpim.workflow import WorkflowError


class ArchiveError(WorkflowError):
    def __init__(self, code, status=409):
        super().__init__(status, code)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def digest_value(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def directory(path, mode=0o700, create=False):
    path = Path(path)
    try:
        if create:
            path.mkdir(mode=mode, exist_ok=True)
        info = path.lstat()
    except OSError as exc:
        raise ArchiveError("storage-unavailable") from exc
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != mode:
        raise ArchiveError("storage-permissions")
    if mode == 0o700 and info.st_uid != os.geteuid():
        raise ArchiveError("storage-permissions")
    return path


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_file(path, limit, mode=None):
    """Bound reads before allocating, and refuse links, devices and insecure files."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise ArchiveError("invalid-file-type")
            if mode is not None and (
                stat.S_IMODE(info.st_mode) != mode or info.st_uid != os.geteuid()
            ):
                raise ArchiveError("storage-permissions")
            if info.st_size > limit:
                raise ArchiveError("archive-size-limit")
            data = stream.read(limit + 1)
            if len(data) > limit:
                raise ArchiveError("archive-size-limit")
            return data
    except FileNotFoundError as exc:
        raise ArchiveError("missing-member") from exc
    except OSError as exc:
        raise ArchiveError("storage-unavailable") from exc


def durable_write(path, data, mode=0o600, replace=False):
    """Write and fsync an isolated file before an atomic publication."""
    fd, name = tempfile.mkstemp(prefix=".stage-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        if replace:
            os.replace(temporary, path)
        else:
            os.link(temporary, path, follow_symlinks=False)
        sync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


class ArchiveStorage:
    def __init__(self, root):
        if root is None:
            raise ArchiveError("archive-storage-unconfigured", 503)
        self.root = directory(root, create=True)
        self.objects = directory(self.root / "objects", create=True)
        self.bundles = directory(self.root / "bundles", create=True)
        sync_directory(self.root)

    def blob_path(self, scope_id, digest, create=False):
        if not digest_value(digest):
            raise ArchiveError("invalid-digest", 400)
        scope_directory = self.objects / sha256(scope_id.encode())
        if create:
            directory(scope_directory, create=True)
            sync_directory(self.objects)
        elif scope_directory.exists():
            directory(scope_directory)
        return scope_directory / digest

    def put_blob(self, scope_id, digest, data):
        target = self.blob_path(scope_id, digest, create=True)
        try:
            durable_write(target, data)
        except FileExistsError:
            self.read_blob(scope_id, digest, len(data))
        except OSError as exc:
            raise ArchiveError("storage-unavailable") from exc

    def read_blob(self, scope_id, digest, length):
        target = self.blob_path(scope_id, digest)
        try:
            data = read_file(target, MAX_BLOB, 0o600)
        except ArchiveError as exc:
            if exc.code == "missing-member":
                raise ArchiveError("missing-blob") from exc
            raise
        if len(data) != length or sha256(data) != digest:
            raise ArchiveError("blob-mismatch")
        return data

    def repair_blob(self, scope_id, digest, length, data):
        if len(data) != length or length > MAX_BLOB or sha256(data) != digest:
            raise ArchiveError("blob-mismatch")
        target = self.blob_path(scope_id, digest, create=True)
        try:
            if self.read_blob(scope_id, digest, length) == data:
                return False
        except ArchiveError as exc:
            if exc.code not in ("missing-blob", "blob-mismatch", "archive-size-limit"):
                raise
        try:
            durable_write(target, data, replace=True)
        except OSError as exc:
            raise ArchiveError("storage-unavailable") from exc
        return True

    def bundle_path(self, locator):
        if not digest_value(locator):
            raise ArchiveError("invalid-locator", 400)
        return self.bundles / locator


def source_blobs(conn, case, storage):
    """Read and verify the immutable physical bytes, with no database fallback."""
    rows = conn.execute(
        "SELECT digest, length, bytes FROM bpim_scopes.blob WHERE scope_id = %s ORDER BY digest",
        (case["scope_id"],),
    ).fetchall()
    result = {}
    for row in rows:
        data = storage.read_blob(case["scope_id"], row["digest"], row["length"])
        if data != bytes(row["bytes"]):
            raise ArchiveError("blob-mismatch")
        result[row["digest"]] = data
    return result


def repair_registered_blob(
    dsn, root, case_id, scope_id, generation, cut, digest, length, backup
):
    import psycopg
    from psycopg.rows import DictRow, dict_row

    with psycopg.Connection[DictRow].connect(dsn, row_factory=dict_row) as conn:
        role = conn.execute("SELECT current_user AS principal").fetchone()
        if role is None or role["principal"] != "bpim_storage":
            raise ArchiveError("storage-operator-required", 403)
        row = conn.execute(
            """
            SELECT c.state, c.generation, c.cut, b.length FROM bpim_registry.casefile c
            JOIN bpim_scopes.blob b ON b.scope_id = c.scope_id
            WHERE c.id = %s AND c.scope_id = %s AND b.digest = %s
        """,
            (case_id, scope_id, digest),
        ).fetchone()
        if (
            row is None
            or row["state"] not in ("active", "closed", "sealed")
            or row["generation"] != generation
            or row["cut"] != cut
            or row["length"] != length
        ):
            raise ArchiveError("repair-identity-conflict")
        directory(Path(backup).parent)
        data = read_file(backup, MAX_BLOB, 0o600)
        storage = ArchiveStorage(root)
        changed = storage.repair_blob(scope_id, digest, length, data)
        # The operator log is separate from source data and stores no bytes or secrets.
        log = storage.root / "repair.log"
        fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "ab") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
                raise ArchiveError("storage-permissions")
            stream.write(
                f"{sha256(case_id.encode())} {generation} {cut} {digest} {length} {int(changed)}\n".encode()
            )
            stream.flush()
            os.fsync(stream.fileno())
        sync_directory(storage.root)
        return {
            "case_id": case_id,
            "scope_id": scope_id,
            "generation": generation,
            "cut": cut,
            "digest": digest,
            "length": length,
            "repaired": changed,
        }
