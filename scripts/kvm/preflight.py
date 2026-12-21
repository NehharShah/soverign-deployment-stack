#!/usr/bin/env python3
"""Fail explicitly unless this Linux host can create a real KVM VM."""

import fcntl
import json
import os
import platform
from pathlib import Path


def main():
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise RuntimeError("This experiment requires Linux x86_64")
    if os.geteuid() != 0:
        raise RuntimeError("The jailer experiment requires root on an isolated test host")
    with open("/dev/kvm", "rb+", buffering=0) as kvm:
        version = fcntl.ioctl(kvm, 0xAE00, 0)  # KVM_GET_API_VERSION
        if version != 12:
            raise RuntimeError(f"Unsupported KVM API version: {version}")
        vm = fcntl.ioctl(kvm, 0xAE01, 0)  # KVM_CREATE_VM
        os.close(vm)
    if not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
        raise RuntimeError("The experiment requires cgroup v2")
    print(json.dumps({"kernel": platform.release(), "architecture": platform.machine(),
                      "kvm_api": version, "kvm_create_vm": "passed",
                      "cgroup_controllers": Path("/sys/fs/cgroup/cgroup.controllers").read_text().split()}))


if __name__ == "__main__":
    main()
