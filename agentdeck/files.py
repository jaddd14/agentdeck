"""Safe file explorer, line-range reader, recursive search, and atomic editor with POSIX checks."""

from __future__ import annotations

import hashlib
import os
import stat
import struct
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import Config
from .pam import SystemUser
from .security import SecretPathGuard

SKIP_SEARCH_DIRS = frozenset(
    {".git", "node_modules", "target", "__pycache__", ".venv", "venv", "dist", "build"}
)


class FileServiceError(Exception):
    """Domain error raised by file operations."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def check_posix_permission(
    st: os.stat_result,
    user: SystemUser,
    *,
    read: bool = False,
    write: bool = False,
    execute: bool = False,
) -> bool:
    """Evaluate standard Linux owner/group/other POSIX bits for a non-root SystemUser."""
    if user.uid == 0:
        return True
    mode = stat.S_IMODE(st.st_mode)
    if st.st_uid == user.uid:
        r_bit, w_bit, x_bit = stat.S_IRUSR, stat.S_IWUSR, stat.S_IXUSR
    elif st.st_gid in user.groups or st.st_gid == user.gid:
        r_bit, w_bit, x_bit = stat.S_IRGRP, stat.S_IWGRP, stat.S_IXGRP
    else:
        r_bit, w_bit, x_bit = stat.S_IROTH, stat.S_IWOTH, stat.S_IXOTH

    if read and not (mode & r_bit):
        return False
    if write and not (mode & w_bit):
        return False
    if execute and not (mode & x_bit):
        return False
    return True


def check_posix_acl(
    path: str | Path,
    st: os.stat_result,
    user: SystemUser,
    *,
    read: bool = False,
    write: bool = False,
    execute: bool = False,
) -> bool | None:
    """Evaluate Linux POSIX.1e extended ACL (system.posix_acl_access) if present.

    Returns True/False if an extended ACL entry applies to the user, or None if no
    extended ACL is set (caller falls back to standard POSIX mode bits).
    """
    if user.uid == 0 or not hasattr(os, "getxattr"):
        return None
    try:
        raw = os.getxattr(str(path), "system.posix_acl_access")
    except OSError:
        return None
    if len(raw) < 4:
        return None
    (version,) = struct.unpack_from("<I", raw, 0)
    if version != 2:
        return None

    needed = (4 if read else 0) | (2 if write else 0) | (1 if execute else 0)
    if needed == 0:
        return True

    acl_mask: int | None = None
    named_user_perm: int | None = None
    group_perms: list[int] = []
    other_perm: int | None = None
    user_obj_perm: int | None = None

    offset = 4
    while offset + 8 <= len(raw):
        tag, perm, eid = struct.unpack_from("<HHI", raw, offset)
        offset += 8
        if tag == 0x0001:  # ACL_USER_OBJ
            user_obj_perm = perm
        elif tag == 0x0002 and eid == user.uid:  # ACL_USER
            named_user_perm = perm
        elif tag == 0x0004 and (st.st_gid == user.gid or st.st_gid in user.groups):  # ACL_GROUP_OBJ
            group_perms.append(perm)
        elif tag == 0x0008 and (eid == user.gid or eid in user.groups):  # ACL_GROUP
            group_perms.append(perm)
        elif tag == 0x0010:  # ACL_MASK
            acl_mask = perm
        elif tag == 0x0020:  # ACL_OTHER
            other_perm = perm

    if st.st_uid == user.uid and user_obj_perm is not None:
        return (user_obj_perm & needed) == needed
    if named_user_perm is not None:
        eff = named_user_perm if acl_mask is None else (named_user_perm & acl_mask)
        return (eff & needed) == needed
    if group_perms:
        mask = 0x7 if acl_mask is None else acl_mask
        return any(((gp & mask) & needed) == needed for gp in group_perms)
    if other_perm is not None:
        return (other_perm & needed) == needed
    return None


def _has_user_access(
    path: str | Path,
    st: os.stat_result,
    user: SystemUser,
    *,
    read: bool = False,
    write: bool = False,
    execute: bool = False,
) -> bool:
    acl_res = check_posix_acl(path, st, user, read=read, write=write, execute=execute)
    if acl_res is not None:
        return acl_res
    return check_posix_permission(st, user, read=read, write=write, execute=execute)


class FileService:
    """Provides safe, secret-aware, POSIX-checked filesystem browsing, reading, searching, and editing."""

    def __init__(self, config: Config, secret_guard: SecretPathGuard) -> None:
        self._config = config
        self._secret_guard = secret_guard

    def _enforce_user_access(
        self,
        resolved_path: str,
        system_user: SystemUser | None,
        *,
        read: bool = False,
        write: bool = False,
        execute: bool = False,
        target_must_exist: bool = True,
    ) -> None:
        """When running with elevated privileges (PAM), enforce target user's POSIX permissions."""
        if system_user is None or system_user.uid == 0:
            return
        # Check traversal (+x) on every ancestor directory from /
        path_obj = Path(resolved_path)
        ancestors = list(reversed(path_obj.parents))
        for anc in ancestors:
            try:
                anc_st = os.stat(anc)
            except OSError as exc:
                raise FileServiceError(f"Permission denied: {resolved_path}", 403) from exc
            if not _has_user_access(anc, anc_st, system_user, execute=True):
                raise FileServiceError(f"Permission denied: {resolved_path}", 403)

        if os.path.exists(resolved_path):
            try:
                st = os.stat(resolved_path)
            except OSError as exc:
                raise FileServiceError(f"Permission denied: {resolved_path}", 403) from exc
            if not _has_user_access(resolved_path, st, system_user, read=read, write=write, execute=execute):
                raise FileServiceError(f"Permission denied: {resolved_path}", 403)
        elif target_must_exist:
            raise FileServiceError(f"Path not found: {resolved_path}", 404)
        else:
            # Creating a new file requires write+execute on parent directory
            parent = path_obj.parent
            try:
                p_st = os.stat(parent)
            except OSError as exc:
                raise FileServiceError(f"Permission denied: {parent}", 403) from exc
            if not _has_user_access(parent, p_st, system_user, write=True, execute=True):
                raise FileServiceError(f"Permission denied: {parent}", 403)

    def resolve(self, raw_path: str | None, *, system_user: SystemUser | None = None) -> str:
        default_dir = (
            system_user.home
            if system_user and system_user.home and os.path.isdir(system_user.home)
            else self._config.default_cwd
        )
        target = raw_path.strip() if raw_path else default_dir
        if not target:
            target = default_dir
        if target.startswith("~") and system_user and system_user.home:
            target = system_user.home + target[1:]
        resolved = os.path.realpath(os.path.expanduser(target))
        if self._config.allowed_roots:
            allowed = any(
                resolved == root or resolved.startswith(root.rstrip(os.sep) + os.sep)
                for root in self._config.allowed_roots
            )
            if not allowed:
                raise FileServiceError("Path is outside allowed_roots", 403)
        return resolved

    def list_dir(
        self,
        raw_path: str | None,
        *,
        show_hidden: bool = True,
        system_user: SystemUser | None = None,
    ) -> dict[str, Any]:
        resolved = self.resolve(raw_path, system_user=system_user)
        if not os.path.exists(resolved):
            raise FileServiceError(f"Path not found: {resolved}", 404)
        if not os.path.isdir(resolved):
            raise FileServiceError(f"Not a directory: {resolved}", 400)
        self._enforce_user_access(resolved, system_user, read=True, execute=True)

        entries: list[dict[str, Any]] = []
        try:
            with os.scandir(resolved) as it:
                for entry in it:
                    if not show_hidden and entry.name.startswith("."):
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                        is_link = stat.S_ISLNK(st.st_mode)
                        is_dir = entry.is_dir(follow_symlinks=True)
                        size = st.st_size if not is_dir else 0
                        mode_str = stat.filemode(st.st_mode)
                        mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(
                            timespec="seconds"
                        )
                    except OSError:
                        is_link = False
                        is_dir = False
                        size = 0
                        mode_str = "??????????"
                        mtime = ""

                    full_path = os.path.join(resolved, entry.name)
                    is_secret = (not is_dir) and self._secret_guard.is_blocked(full_path)
                    entries.append(
                        {
                            "name": entry.name,
                            "path": full_path,
                            "is_dir": is_dir,
                            "is_symlink": is_link,
                            "is_secret": is_secret,
                            "size": size,
                            "mode": mode_str,
                            "mtime": mtime,
                        }
                    )
        except PermissionError as exc:
            raise FileServiceError(f"Permission denied: {resolved}", 403) from exc

        entries.sort(key=lambda item: (not item["is_dir"], item["name"].lower()))
        parent = os.path.dirname(resolved) if resolved != "/" else None
        if parent and self._config.allowed_roots:
            try:
                self.resolve(parent, system_user=system_user)
            except FileServiceError:
                parent = None

        return {
            "path": resolved,
            "parent": parent,
            "entries": entries,
            "count": len(entries),
        }

    def read_file(
        self,
        raw_path: str,
        *,
        start_line: int = 1,
        end_line: int | None = None,
        max_lines: int = 300,
        system_user: SystemUser | None = None,
    ) -> dict[str, Any]:
        resolved = self.resolve(raw_path, system_user=system_user)
        if self._secret_guard.is_blocked(resolved):
            raise FileServiceError(
                "Access blocked by SecretPathGuard (sensitive credential/key file)", 403
            )
        if not os.path.exists(resolved):
            raise FileServiceError(f"File not found: {resolved}", 404)
        if not os.path.isfile(resolved):
            raise FileServiceError(f"Not a regular file: {resolved}", 400)
        self._enforce_user_access(resolved, system_user, read=True)

        try:
            size = os.path.getsize(resolved)
        except OSError as exc:
            raise FileServiceError(f"Cannot stat file: {exc}", 403) from exc

        if size > self._config.max_file_read_bytes:
            raise FileServiceError(
                f"File exceeds max_file_read_bytes ({self._config.max_file_read_bytes} bytes)",
                413,
            )

        try:
            raw = Path(resolved).read_bytes()
        except PermissionError as exc:
            raise FileServiceError(f"Permission denied: {resolved}", 403) from exc
        except OSError as exc:
            raise FileServiceError(f"Failed to read file: {exc}", 500) from exc

        if b"\x00" in raw[:8192]:
            raise FileServiceError("Binary file preview is not supported", 415)

        sha256 = hashlib.sha256(raw).hexdigest()
        text = raw.decode("utf-8", errors="replace")
        lines = text.splitlines()
        total_lines = len(lines)

        s = max(1, start_line)
        cap = max(1, min(max_lines, 1000))
        e = min(total_lines, s + cap - 1) if end_line is None else min(total_lines, max(s, end_line))
        if (e - s + 1) > cap:
            e = s + cap - 1

        sliced = lines[s - 1 : e] if total_lines > 0 and s <= total_lines else []
        return {
            "path": resolved,
            "size": size,
            "sha256": sha256,
            "total_lines": total_lines,
            "start_line": s,
            "end_line": s + len(sliced) - 1 if sliced else 0,
            "has_more": e < total_lines,
            "content": "\n".join(sliced),
            "full_editable": total_lines <= 1000,
        }

    def write_file(
        self,
        raw_path: str,
        content: str,
        *,
        read_only: bool,
        expected_sha256: str | None = None,
        system_user: SystemUser | None = None,
    ) -> dict[str, Any]:
        if read_only:
            raise FileServiceError("File writing is disabled in Read-Only mode", 403)
        resolved = self.resolve(raw_path, system_user=system_user)
        if self._secret_guard.is_blocked(resolved):
            raise FileServiceError(
                "Writing blocked by SecretPathGuard (sensitive credential/key file)", 403
            )
        encoded = content.encode("utf-8")
        if len(encoded) > self._config.max_file_read_bytes:
            raise FileServiceError("Content exceeds max file size limit", 413)

        parent_dir = os.path.dirname(resolved)
        if not os.path.isdir(parent_dir):
            raise FileServiceError(f"Parent directory does not exist: {parent_dir}", 400)

        self._enforce_user_access(resolved, system_user, write=True, target_must_exist=False)

        existing_mode: int | None = None
        existing_uid: int | None = None
        existing_gid: int | None = None
        if os.path.exists(resolved):
            if not os.path.isfile(resolved):
                raise FileServiceError(f"Target is not a regular file: {resolved}", 400)
            try:
                st = os.stat(resolved)
                existing_mode = stat.S_IMODE(st.st_mode)
                existing_uid = st.st_uid
                existing_gid = st.st_gid
                if expected_sha256:
                    current_sha = hashlib.sha256(Path(resolved).read_bytes()).hexdigest()
                    if current_sha != expected_sha256:
                        raise FileServiceError(
                            "File changed on disk since last read (SHA-256 mismatch)", 409
                        )
            except FileServiceError:
                raise
            except OSError as exc:
                raise FileServiceError(f"Cannot access existing file: {exc}", 403) from exc

        tmp_path: str | None = None
        try:
            fd, tmp_path = tempfile.mkstemp(prefix=".agentdeck_tmp_", dir=parent_dir)
            try:
                os.write(fd, encoded)
                os.fsync(fd)
            finally:
                os.close(fd)
            if existing_mode is not None:
                os.chmod(tmp_path, existing_mode)
            if os.geteuid() == 0:
                target_uid = existing_uid if existing_uid is not None else (
                    system_user.uid if system_user is not None else None
                )
                target_gid = existing_gid if existing_gid is not None else (
                    system_user.gid if system_user is not None else None
                )
                if target_uid is not None and target_gid is not None:
                    try:
                        os.chown(tmp_path, target_uid, target_gid)
                    except OSError:
                        pass
            os.replace(tmp_path, resolved)
            tmp_path = None
        except PermissionError as exc:
            raise FileServiceError(f"Permission denied writing: {resolved}", 403) from exc
        except OSError as exc:
            raise FileServiceError(f"Failed to write file: {exc}", 500) from exc
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

        new_sha = hashlib.sha256(encoded).hexdigest()
        return {
            "path": resolved,
            "size": len(encoded),
            "sha256": new_sha,
            "saved": True,
        }

    def write_binary_file(
        self,
        raw_dir: str | None,
        filename: str,
        data: bytes,
        *,
        read_only: bool,
        overwrite: bool = True,
        system_user: SystemUser | None = None,
    ) -> dict[str, Any]:
        """Atomically upload a binary file into raw_dir with POSIX/ACL & secret checks."""
        if read_only:
            raise FileServiceError("File upload is disabled in Read-Only mode", 403)
        clean_name = filename.strip()
        if (
            not clean_name
            or clean_name in {".", ".."}
            or "/" in clean_name
            or "\\" in clean_name
            or "\x00" in clean_name
        ):
            raise FileServiceError("Invalid upload filename", 400)
        if len(data) > self._config.max_upload_bytes:
            raise FileServiceError("Upload exceeds max_upload_bytes limit", 413)

        resolved_dir = self.resolve(raw_dir, system_user=system_user)
        if not os.path.exists(resolved_dir):
            raise FileServiceError(f"Target directory not found: {resolved_dir}", 404)
        if not os.path.isdir(resolved_dir):
            raise FileServiceError(f"Target path is not a directory: {resolved_dir}", 400)

        candidate = os.path.join(resolved_dir, clean_name)
        resolved = self.resolve(candidate, system_user=system_user)
        if os.path.dirname(resolved) != resolved_dir:
            raise FileServiceError("Upload target escapes destination directory", 403)
        if self._secret_guard.is_blocked(resolved):
            raise FileServiceError(
                "Upload blocked by SecretPathGuard (sensitive credential/key file)", 403
            )

        self._enforce_user_access(resolved, system_user, write=True, target_must_exist=False)

        existing_mode: int | None = None
        existing_uid: int | None = None
        existing_gid: int | None = None
        if os.path.exists(resolved):
            if not overwrite:
                raise FileServiceError(f"File already exists: {clean_name}", 409)
            if not os.path.isfile(resolved):
                raise FileServiceError(f"Target is not a regular file: {resolved}", 400)
            try:
                st = os.stat(resolved)
                existing_mode = stat.S_IMODE(st.st_mode)
                existing_uid = st.st_uid
                existing_gid = st.st_gid
            except OSError as exc:
                raise FileServiceError(f"Cannot access existing file: {exc}", 403) from exc

        tmp_path: str | None = None
        try:
            fd, tmp_path = tempfile.mkstemp(prefix=".agentdeck_up_", dir=resolved_dir)
            try:
                view = memoryview(data)
                written = 0
                while written < len(view):
                    written += os.write(fd, view[written:])
                os.fsync(fd)
            finally:
                os.close(fd)
            os.chmod(tmp_path, existing_mode if existing_mode is not None else 0o644)
            if os.geteuid() == 0:
                target_uid = existing_uid if existing_uid is not None else (
                    system_user.uid if system_user is not None else None
                )
                target_gid = existing_gid if existing_gid is not None else (
                    system_user.gid if system_user is not None else None
                )
                if target_uid is not None and target_gid is not None:
                    try:
                        os.chown(tmp_path, target_uid, target_gid)
                    except OSError:
                        pass
            os.replace(tmp_path, resolved)
            tmp_path = None
        except PermissionError as exc:
            raise FileServiceError(f"Permission denied uploading: {resolved}", 403) from exc
        except OSError as exc:
            raise FileServiceError(f"Failed to upload file: {exc}", 500) from exc
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

        return {
            "path": resolved,
            "filename": clean_name,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "uploaded": True,
        }

    def search(
        self,
        raw_root: str | None,
        query: str,
        *,
        case_sensitive: bool = False,
        max_results: int = 80,
        system_user: SystemUser | None = None,
    ) -> dict[str, Any]:
        needle = query.strip()
        if not needle:
            raise FileServiceError("Search query must not be empty", 400)
        root = self.resolve(raw_root, system_user=system_user)
        if not os.path.isdir(root):
            raise FileServiceError(f"Search root is not a directory: {root}", 400)
        self._enforce_user_access(root, system_user, read=True, execute=True)

        cap = max(1, min(max_results, 200))
        needle_cmp = needle if case_sensitive else needle.lower()
        matches: list[dict[str, Any]] = []
        files_scanned = 0
        truncated = False

        for dirpath, dirnames, filenames in os.walk(root):
            if system_user is not None and system_user.uid != 0:
                try:
                    dst = os.stat(dirpath)
                    if not check_posix_permission(dst, system_user, read=True, execute=True):
                        dirnames[:] = []
                        continue
                except OSError:
                    dirnames[:] = []
                    continue

            dirnames[:] = [
                d for d in sorted(dirnames) if d not in SKIP_SEARCH_DIRS and not d.startswith(".git")
            ]
            for fname in sorted(filenames):
                if len(matches) >= cap:
                    truncated = True
                    break
                fpath = os.path.join(dirpath, fname)
                if self._secret_guard.is_blocked(fpath):
                    continue
                try:
                    st = os.stat(fpath)
                    if not stat.S_ISREG(st.st_mode) or st.st_size > 512 * 1024:
                        continue
                    if system_user is not None and not check_posix_permission(st, system_user, read=True):
                        continue
                    raw = Path(fpath).read_bytes()
                except OSError:
                    continue
                if b"\x00" in raw[:4096]:
                    continue
                files_scanned += 1
                text = raw.decode("utf-8", errors="replace")
                for lineno, line in enumerate(text.splitlines(), start=1):
                    hay = line if case_sensitive else line.lower()
                    if needle_cmp in hay:
                        matches.append(
                            {
                                "path": fpath,
                                "line": lineno,
                                "text": line[:240],
                            }
                        )
                        if len(matches) >= cap:
                            truncated = True
                            break
            if truncated:
                break

        return {
            "root": root,
            "query": needle,
            "files_scanned": files_scanned,
            "count": len(matches),
            "truncated": truncated,
            "matches": matches,
        }
