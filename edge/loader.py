"""XDP loader helpers — command generation only, no privileged attach
happens unless the caller explicitly runs the returned commands.

Requires on the target host: clang, libbpf-dev, bpftool, root, kernel
>= 5.15 with BTF, and a signed charter for the host/interface.
"""
from __future__ import annotations
import shutil

def check_prereqs() -> dict:
    tools = {t: shutil.which(t) is not None for t in ("clang", "bpftool", "ip")}
    return {"tools_present": tools, "ready": all(tools.values()),
            "needs": [t for t, ok in tools.items() if not ok]}

def build_object_cmd(c_path: str = "edge/bpf/xdp_osprey.c") -> str:
    return f"clang -O2 -g -target bpf -c {c_path} -o xdp_osprey.o"

def attach_cmd(iface: str, obj: str = "xdp_osprey.o", mode: str = "generic") -> str:
    if mode not in ("generic", "native", "offload"):
        raise ValueError("mode must be generic, native, or offload")
    return (f"bpftool net attach xdp pinned /sys/fs/bpf/osprey/xdp_osprey "
            f"dev {iface} {mode}  # after: bpftool prog load {obj} /sys/fs/bpf/osprey/xdp_osprey type xdp")

def detach_cmd(iface: str) -> str:
    return f"bpftool net detach xdp dev {iface}"
