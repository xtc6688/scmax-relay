#!/usr/bin/env python3
"""修正 fnpack 产物的 tar 权限：脚本/二进制 0755，其它 0644。

fnpack 在 Windows 上会把所有文件打成 0666，Linux 下需要可执行位。
manifest 里的 checksum 是 app.tgz 的 MD5，本脚本不改 app.tgz 内容，因此校验和仍有效。
"""
import os
import sys
import tarfile

SCRIPTS = {
    "main", "install_init", "install_callback", "upgrade_init",
    "upgrade_callback", "uninstall_init", "uninstall_callback",
    "config_init", "config_callback",
}


def fix(src: str, dst: str) -> None:
    with tarfile.open(src, "r:gz") as tin, \
            tarfile.open(dst, "w:gz", format=tarfile.GNU_FORMAT) as tout:
        for member in tin.getmembers():
            if member.isdir():
                mode = 0o755
            elif member.name.startswith("cmd/bin/"):
                mode = 0o755
            elif member.name.startswith("cmd/") and os.path.basename(member.name) in SCRIPTS:
                mode = 0o755
            else:
                mode = 0o644
            member.mode = mode
            member.uid = 0
            member.gid = 0
            member.uname = "root"
            member.gname = "root"
            tout.addfile(member, tin.extractfile(member) if member.isfile() else None)
    print("fixed", dst)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: fix-modes.py <in.fpk> <out.fpk>")
    fix(sys.argv[1], sys.argv[2])
