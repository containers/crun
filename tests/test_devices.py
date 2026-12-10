#!/bin/env python3
# crun - OCI runtime written in C
#
# Copyright (C) 2017, 2018, 2019 Giuseppe Scrivano <giuseppe@scrivano.org>
# crun is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# crun is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with crun.  If not, see <http://www.gnu.org/licenses/>.

import os
import stat
import subprocess
import shutil
import json
from tests_utils import *

def test_mode_device():
    if is_rootless():
        return (77, "requires root privileges")

    # verify the umask doesn't affect the result
    os.umask(0o22)

    for have_userns in [True, False]:
        conf = base_config()
        add_all_namespaces(conf, userns=have_userns)
        if have_userns:
            fullMapping = [
                {
                    "containerID": 0,
                    "hostID": 0,
                    "size": 4294967295
                }
            ]
            conf['linux']['uidMappings'] = fullMapping
            conf['linux']['gidMappings'] = fullMapping

        conf['process']['args'] = ['/init', 'mode', '/dev/foo']
        conf['linux']['devices'] = [{"path": "/dev/foo", "type": "b", "major": 1, "minor": 5, "uid": 10, "gid": 11, "fileMode": 0o157},]
        try:
            expected = "157"
            out = run_and_get_output(conf, hide_stderr=True)
            if expected not in out[0]:
                logger.info("device mode test failed with userns=%s: expected '%s' in output", have_userns, expected)
                logger.info("actual output: %s", out[0])
                logger.info("device config: %s", conf['linux']['devices'])
                return -1
        except Exception as e:
            logger.info("device mode test failed with userns=%s: %s", have_userns, e)
            return -1
    return 0

def test_owner_device():
    if is_rootless():
        return (77, "requires root privileges")

    for have_userns in [True, False]:
        conf = base_config()
        add_all_namespaces(conf, userns=have_userns)
        if have_userns:
            fullMapping = [
                {
                    "containerID": 0,
                    "hostID": 0,
                    "size": 4294967295
                }
            ]
            conf['linux']['uidMappings'] = fullMapping
            conf['linux']['gidMappings'] = fullMapping

        conf['process']['args'] = ['/init', 'owner', '/dev/foo']
        conf['linux']['devices'] = [{"path": "/dev/foo", "type": "b", "major": 1, "minor": 5, "uid": 10, "gid": 11},]
        try:
            expected = "10:11"
            out = run_and_get_output(conf, hide_stderr=True)
            if expected not in out[0]:
                logger.info("device owner test failed with userns=%s: expected '%s' in output", have_userns, expected)
                logger.info("actual output: %s", out)
                logger.info("device config: %s", conf["linux"]["devices"])
                return -1
        except Exception as e:
            logger.info("device owner test failed with userns=%s: %s", have_userns, e)
            return -1
    return 0

def test_configured_default_device():
    if is_rootless():
        return (77, "requires root privileges")

    for have_userns in [True, False]:
        conf = base_config()
        add_all_namespaces(conf, userns=have_userns)
        if have_userns:
            fullMapping = [
                {
                    "containerID": 0,
                    "hostID": 0,
                    "size": 4294967295
                }
            ]
            conf['linux']['uidMappings'] = fullMapping
            conf['linux']['gidMappings'] = fullMapping

        conf['linux']['devices'] = [{"path": "/dev/null", "type": "c", "major": 1, "minor": 3, "uid": 10, "gid": 11, "fileMode": 0o600},]
        for what, expected in [("owner", "10:11"), ("mode", "600")]:
            conf['process']['args'] = ['/init', what, '/dev/null']
            try:
                out = run_and_get_output(conf, hide_stderr=True)
                if expected not in out[0]:
                    logger.info("configured /dev/null %s test failed with userns=%s: expected '%s' in output", what, have_userns, expected)
                    logger.info("actual output: %s", out[0])
                    return -1
            except Exception as e:
                logger.info("configured /dev/null %s test failed with userns=%s: %s", what, have_userns, e)
                return -1
    return 0

def test_deny_devices():
    if is_rootless():
        return (77, "requires root privileges")

    try:
        os.stat("/dev/fuse")
    except OSError:
        return (77, "/dev/fuse device not available")

    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'open', '/dev/fuse']
    conf['linux']['resources'] = {"devices": [{"allow": False, "access": "rwm"}]}
    dev = {
	"destination": "/dev",
	"type": "bind",
	"source": "/dev",
	"options": [
            "rbind",
	    "rw"
	]
    }
    conf['mounts'].append(dev)
    try:
        run_and_get_output(conf)
    except Exception as e:
        if "Operation not permitted" in e.output.decode():
            return 0
    return -1

def test_create_or_bind_mount_device():
    try:
        os.stat("/dev/fuse")
    except OSError:
        return (77, "/dev/fuse device not available")

    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'access', '/dev/fuse']
    conf['linux']['devices'] = [{ "path": "/dev/fuse",
                                 "type": "c",
                                 "major": 10,
                                 "minor": 229,
                                 "fileMode": 0o775,
                                 "uid": 0,
                                 "gid": 0
                                }]
    try:
        run_and_get_output(conf, hide_stderr=True)
    except Exception as e:
        logger.info("# %s", str(e))
        return -1
    return 0


def test_allow_device():
    if is_rootless():
        return (77, "requires root privileges")

    try:
        os.stat("/dev/fuse")
    except OSError:
        return (77, "/dev/fuse device not available")

    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'open', '/dev/fuse']
    conf['linux']['resources'] = {"devices": [{"allow": False, "access": "rwm"},
                                              {"allow": True, "type": "c", "major": 10, "minor": 229, "access": "r"}]}
    dev = {
	"destination": "/dev",
	"type": "bind",
	"source": "/dev",
	"options": [
            "rbind",
	    "rw"
	]
    }
    conf['mounts'].append(dev)
    try:
        run_and_get_output(conf, hide_stderr=True)
    except Exception as e:
        return -1
    return 0

def test_allow_access():
    if is_rootless():
        return (77, "requires root privileges")

    try:
        os.stat("/dev/fuse")
    except OSError:
        return (77, "/dev/fuse device not available")

    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'access', '/dev/fuse']
    conf['linux']['resources'] = {"devices": [{"allow": False, "access": "rwm"},
                                              {"allow": True, "type": "c", "major": 10, "minor": 229, "access": "rw"}]}
    dev = {
	"destination": "/dev",
	"type": "bind",
	"source": "/dev",
	"options": [
            "rbind",
	    "rw"
	]
    }
    conf['mounts'].append(dev)
    try:
        run_and_get_output(conf, hide_stderr=True)
    except Exception as e:
        return -1
    return 0

def test_mknod_device():
    if is_rootless():
        return (77, "requires root privileges")

    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'true']
    conf['linux']['devices'] = [{"path": "/foo-dev", "type": "b", "major": 10, "minor": 229},
                                {"path": "/subdir/foo-dev", "type": "b", "major": 10, "minor": 229},]
    try:
        run_and_get_output(conf, hide_stderr=True)
    except Exception as e:
        return -1
    return 0

def test_trailing_slash_mknod_device():
    if is_rootless():
        return (77, "requires root privileges")

    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'true']
    conf['linux']['devices'] = [{"path": "/mnt/", "type": "b", "major": 10, "minor": 229}]
    try:
        run_and_get_output(conf, hide_stderr=True)
    except Exception as e:
        return -1
    return 0

def test_net_devices():
    if is_rootless():
        return (77, "requires root privileges")

    ip_path = shutil.which("ip")
    if ip_path is None:
        logger.info("ip command not found")
        return (77, "ip command not found")

    if not hasattr(os, 'unshare'):
        return (77, "requires os.unshare (Python 3.12)")

    current_netns = os.open("/proc/self/ns/net", os.O_RDONLY)
    try:
        os.unshare(os.CLONE_NEWNET)

        for specify_broadcast in [True, False]:
            for specify_name in [True, False]:
                logger.info("test_net_devices: creating testdevice with specify_broadcast=%s, specify_name=%s", specify_broadcast, specify_name)
                result = subprocess.run(["ip", "link", "add", "testdevice", "type", "dummy"], capture_output=True, text=True)
                if result.returncode != 0:
                    logger.info("ip link add failed: %s", result.stderr)
                    return -1
                if specify_broadcast:
                    result = subprocess.run(["ip", "addr", "add", "10.1.2.3/24", "brd", "10.1.2.254", "dev", "testdevice"], capture_output=True, text=True)
                    if result.returncode != 0:
                        logger.info("ip addr add with broadcast failed: %s", result.stderr)
                        return -1
                else:
                    result = subprocess.run(["ip", "addr", "add", "10.1.2.3/24", "dev", "testdevice"], capture_output=True, text=True)
                    if result.returncode != 0:
                        logger.info("ip addr add without broadcast failed: %s", result.stderr)
                        return -1

                conf = base_config()
                add_all_namespaces(conf)

                # Add network capabilities needed for network device operations
                conf['process']['capabilities'] = {
                    "bounding": [
                        "CAP_NET_ADMIN",
                        "CAP_NET_RAW",
                        "CAP_SYS_ADMIN"
                    ],
                    "effective": [
                        "CAP_NET_ADMIN",
                        "CAP_NET_RAW",
                        "CAP_SYS_ADMIN"
                    ],
                    "inheritable": [
                        "CAP_NET_ADMIN",
                        "CAP_NET_RAW",
                        "CAP_SYS_ADMIN"
                    ],
                    "permitted": [
                        "CAP_NET_ADMIN",
                        "CAP_NET_RAW",
                        "CAP_SYS_ADMIN"
                    ]
                }
                if specify_name:
                    conf['process']['args'] = ['/init', 'ip', 'newtestdevice']
                    conf['linux']['netDevices'] = {
                        "testdevice": {
                            "name": "newtestdevice"
                        }
                    }
                else:
                    conf['process']['args'] = ['/init', 'ip', 'testdevice']
                    conf['linux']['netDevices'] = {
                        "testdevice": {
                        }
                    }

                try:
                    out = run_and_get_output(conf, hide_stderr=True)
                    logger.info("test_net_devices: specify_broadcast=%s, specify_name=%s", specify_broadcast, specify_name)
                    logger.info("test_net_devices: output: %s", out[0])
                    if "address: 10.1.2.3" not in out[0]:
                        logger.info("address not found in output")
                        logger.info("full output: %s", out[0])
                        return -1
                    if specify_broadcast:
                        if "broadcast: 10.1.2.254" not in out[0]:
                            logger.info("broadcast address not found in output")
                            logger.info("full output: %s", out[0])
                            return -1
                    else:
                        if "broadcast" in out[0]:
                            logger.info("broadcast address found in output when it shouldn't be")
                            logger.info("full output: %s", out[0])
                            return -1
                except Exception as e:
                    logger.info("test_net_devices exception: %s", e)
                    return -1
                finally:
                    # Clean up the test device
                    subprocess.run(["ip", "link", "del", "testdevice"], capture_output=True)
    finally:
        os.setns(current_netns, os.CLONE_NEWNET)
        os.close(current_netns)

    return 0

def test_mknod_fifo_device():
    if is_rootless():
        return (77, "requires root privileges")

    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'isfifo', '/dev/testfifo']
    conf['linux']['devices'] = [
        {"path": "/dev/testfifo", "type": "p", "fileMode": 0o0660, "uid": 1, "gid": 2}
    ]
    try:
        run_and_get_output(conf, hide_stderr=True)
    except Exception as e:
        logger.info("test_mknod_fifo_device failed: %s", e)
        return -1
    return 0

def test_mknod_char_device():
    if is_rootless():
        return (77, "requires root privileges")

    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'ischar', '/dev/testchar']
    conf['linux']['devices'] = [
        {"path": "/dev/testchar", "type": "c", "major": 251, "minor": 1, "fileMode": 0o0640, "uid": 3, "gid": 4}
    ]
    try:
        run_and_get_output(conf, hide_stderr=True)
    except Exception as e:
        logger.info("test_mknod_char_device failed: {e}")
        return -1
    return 0

def test_mknod_existing_device():
    if is_rootless():
        return (77, "requires root privileges")

    def prepare_rootfs(rootfs):
        os.makedirs(os.path.join(rootfs, "data"))
        os.mknod(os.path.join(rootfs, "data", "null"), 0o666 | stat.S_IFCHR, os.makedev(1, 3))

    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'ischar', '/data/null']
    conf['linux']['devices'] = [{"path": "/data/null", "type": "c", "major": 1, "minor": 3}]
    try:
        run_and_get_output(conf, hide_stderr=True, callback_prepare_rootfs=prepare_rootfs)
    except Exception as e:
        logger.info("test_mknod_existing_device failed: %s", e)
        return -1
    return 0

def test_mknod_conflicting_device():
    if is_rootless():
        return (77, "requires root privileges")

    def prepare_regular_file(rootfs):
        os.makedirs(os.path.join(rootfs, "data"))
        open(os.path.join(rootfs, "data", "conflict"), "w").close()

    def prepare_other_device(rootfs):
        os.makedirs(os.path.join(rootfs, "data"))
        os.mknod(os.path.join(rootfs, "data", "conflict"), 0o666 | stat.S_IFCHR, os.makedev(1, 5))

    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'true']
    conf['linux']['devices'] = [{"path": "/data/conflict", "type": "c", "major": 1, "minor": 3}]

    for prepare, expected in [(prepare_regular_file, "has incorrect file type"),
                              (prepare_other_device, "has incorrect major:minor 1:5, expected 1:3")]:
        try:
            run_and_get_output(conf, callback_prepare_rootfs=prepare)
            logger.info("test_mknod_conflicting_device: %s: container unexpectedly started", prepare.__name__)
            return -1
        except subprocess.CalledProcessError as e:
            output = e.output.decode(errors='ignore')
            if expected not in output:
                logger.info("test_mknod_conflicting_device: %s: unexpected error: %s", prepare.__name__, output)
                return -1
    return 0

def test_userns_precreated_devices_flags():
    conf = base_config()
    add_all_namespaces(conf, userns=True)
    if not is_rootless():
        fullMapping = [{"containerID": 0, "hostID": 0, "size": 4294967295}]
        conf['linux']['uidMappings'] = fullMapping
        conf['linux']['gidMappings'] = fullMapping

    conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']

    devices = ["/dev/null", "/dev/zero", "/dev/full", "/dev/tty",
               "/dev/random", "/dev/urandom"]

    out, _ = run_and_get_output(conf, hide_stderr=True)

    found = set()
    for line in out.split("\n"):
        fields = line.split(" ")
        if len(fields) < 6 or fields[4] not in devices:
            continue
        found.add(fields[4])
        opts = fields[5].split(",")
        if "nosuid" not in opts or "noexec" not in opts:
            logger.error("device %s missing nosuid,noexec: %s", fields[4], fields[5])
            return -1

    if not found:
        return (77, "no precreated device mounts (mknod path taken)")
    return 0

def test_dev_null_symlink_not_reopened():
    host_file = os.path.join(get_tests_root(), "host-file")
    with open(host_file, "w") as f:
        f.write("host content")

    fake_dev = os.path.join(get_tests_root(), "fake-dev")
    os.makedirs(fake_dev)
    os.symlink("/host-file", os.path.join(fake_dev, "null"))

    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'echo', 'breakout']
    conf['mounts'] = [i for i in conf['mounts'] if not i['destination'].startswith("/dev")]
    conf['mounts'].append({"destination": "/host-file", "type": "bind",
                           "source": host_file, "options": ["bind", "rw"]})
    conf['mounts'].append({"destination": "/dev", "type": "bind",
                           "source": fake_dev, "options": ["bind", "rw"]})

    output = None
    try:
        run_and_get_output(conf)
    except Exception as e:
        output = e.output.decode()

    with open(host_file) as f:
        content = f.read()
    if content != "host content":
        logger.error("the host file was written through `/dev/null`: %s", content)
        return -1

    if output is None:
        logger.error("the container was not refused")
        return -1

    if "open `/dev/null`" not in output:
        logger.error("the container failed for a different reason: %s", output)
        return -1

    return 0

def test_dev_console_symlink_does_not_escape_rootfs():
    escaped = os.path.join(get_tests_root(), "escaped-console")

    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['terminal'] = True
    conf['process']['args'] = ['/init', 'true']
    conf['mounts'] = [i for i in conf['mounts'] if not i['destination'].startswith("/dev")]
    # a hook forces the deferred pivot_root, so the rootfs is still reached
    # through the host file system when the devices are created.
    conf['hooks'] = {"createRuntime": [{"path": "/bin/true"}]}

    def prepare_rootfs(rootfs):
        os.symlink(escaped, os.path.join(rootfs, "dev", "console"))

    output = None
    try:
        run_and_get_output(conf, callback_prepare_rootfs=prepare_rootfs)
    except Exception as e:
        output = e.output.decode()

    if os.path.lexists(escaped):
        logger.error("`%s` was created outside the rootfs", escaped)
        return -1

    if output is None:
        logger.error("the container was not refused")
        return -1

    if "create file `console`" not in output:
        logger.error("the container failed for a different reason: %s", output)
        return -1

    return 0

def test_dev_symlink_does_not_populate_outside_rootfs():
    if is_rootless():
        return (77, "requires root privileges")

    workdir = os.path.join(get_tests_root(), "dev-symlink")
    bundle = os.path.join(workdir, "bundle")
    rootfs = os.path.join(bundle, "rootfs")
    outside_dev = os.path.join(workdir, "outside-dev")
    runtime_root = os.path.join(workdir, "run")
    shutil.rmtree(workdir, ignore_errors=True)
    try:
        os.makedirs(rootfs)
        os.makedirs(outside_dev)
        os.makedirs(runtime_root)
        ptmx_marker = os.path.join(outside_dev, "ptmx")
        with open(ptmx_marker, "w") as f:
            f.write("outside marker\n")

        os.symlink(outside_dev, os.path.join(rootfs, "dev"))
        shutil.copy2(get_init_path(), os.path.join(rootfs, "init"))
        os.chmod(os.path.join(rootfs, "init"), 0o755)

        conf = {
            "ociVersion": "1.0.2",
            "process": {
                "terminal": False,
                "user": {"uid": 0, "gid": 0},
                "args": ["/init", "true"],
                "env": ["PATH=/bin"],
                "cwd": "/",
            },
            "root": {
                "path": "rootfs",
                "readonly": True,
            },
            "mounts": [
                {"destination": "/proc", "type": "proc", "source": "proc"},
            ],
            "linux": {
                "namespaces": [
                    {"type": "mount"},
                    {"type": "pid"},
                    {"type": "ipc"},
                    {"type": "uts"},
                ],
            },
        }
        with open(os.path.join(bundle, "config.json"), "w") as f:
            f.write(json.dumps(conf))

        container_id = "test-dev-symlink"
        crun = get_crun_path()

        try:
            subprocess.check_output([crun, "--root", runtime_root, "run", "-b", bundle, container_id],
                                    stderr=subprocess.STDOUT)
            logger.info("container unexpectedly started with rootfs /dev symlink")
            return -1
        except subprocess.CalledProcessError:
            pass
        finally:
            subprocess.run([crun, "--root", runtime_root, "delete", "-f", container_id],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        outside_entries = sorted(os.listdir(outside_dev))
        if outside_entries != ["ptmx"]:
            logger.info("rootfs /dev symlink target was populated outside rootfs: %s", outside_entries)
            return -1

        if os.path.islink(ptmx_marker):
            logger.info("rootfs /dev symlink target ptmx marker was replaced with a symlink")
            return -1

        with open(ptmx_marker) as f:
            if f.read() != "outside marker\n":
                logger.info("rootfs /dev symlink target ptmx marker content changed")
                return -1

        return 0
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

def test_dev_symlink_to_bind_mount():
    if is_rootless():
        return (77, "requires root privileges")

    workdir = os.path.join(get_tests_root(), "dev-symlink-bind")
    bundle = os.path.join(workdir, "bundle")
    rootfs = os.path.join(bundle, "rootfs")
    volume = os.path.join(workdir, "volume")
    runtime_root = os.path.join(workdir, "run")
    shutil.rmtree(workdir, ignore_errors=True)
    try:
        os.makedirs(os.path.join(rootfs, "mnt"))
        os.makedirs(volume)
        os.makedirs(runtime_root)
        ptmx_marker = os.path.join(volume, "ptmx")
        with open(ptmx_marker, "w") as f:
            f.write("volume marker\n")

        os.symlink("/mnt", os.path.join(rootfs, "dev"))
        shutil.copy2(get_init_path(), os.path.join(rootfs, "init"))
        os.chmod(os.path.join(rootfs, "init"), 0o755)

        conf = {
            "ociVersion": "1.0.2",
            "process": {
                "terminal": False,
                "user": {"uid": 0, "gid": 0},
                "args": ["/init", "true"],
                "env": ["PATH=/bin"],
                "cwd": "/",
            },
            "root": {
                "path": "rootfs",
            },
            "mounts": [
                {"destination": "/proc", "type": "proc", "source": "proc"},
                {"destination": "/dev", "type": "tmpfs", "source": "tmpfs",
                 "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]},
                {"destination": "/dev/pts", "type": "devpts", "source": "devpts",
                 "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"]},
                {"destination": "/mnt", "type": "bind", "source": volume,
                 "options": ["rbind", "rw"]},
            ],
            "linux": {
                "namespaces": [
                    {"type": "mount"},
                    {"type": "pid"},
                    {"type": "ipc"},
                    {"type": "uts"},
                ],
            },
        }
        with open(os.path.join(bundle, "config.json"), "w") as f:
            f.write(json.dumps(conf))

        container_id = "test-dev-symlink-bind"
        crun = get_crun_path()

        subprocess.run([crun, "--root", runtime_root, "run", "-b", bundle, container_id],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run([crun, "--root", runtime_root, "delete", "-f", container_id],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        volume_entries = sorted(os.listdir(volume))
        if volume_entries != ["ptmx"]:
            logger.info("bind mount reached through rootfs /dev symlink was populated: %s", volume_entries)
            return -1

        if os.path.islink(ptmx_marker):
            logger.info("bind mount reached through rootfs /dev symlink: ptmx was replaced with a symlink")
            return -1

        with open(ptmx_marker) as f:
            if f.read() != "volume marker\n":
                logger.info("bind mount reached through rootfs /dev symlink: ptmx content changed")
                return -1

        return 0
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

def test_allow_device_read_only():
    if is_rootless():
        return (77, "requires root privileges")

    try:
        # Best effort load
        subprocess.run(["modprobe", "null_blk", "nr_devices=1"])
    except OSError:
        pass
    try:
        st = os.stat("/dev/nullb0")
        major, minor = os.major(st.st_rdev), os.minor(st.st_rdev)
    except OSError:
        return (77, "/dev/nullb0 device not available")

    conf = base_config()
    add_all_namespaces(conf)

    conf['linux']['devices'] = [{
        "path": "/dev/controlledchar",
        "type": "b",
        "major": major,
        "minor": minor,
        "fileMode": 0o0666
    }]
    conf['linux']['resources'] = {
        "devices": [
            {"allow": False, "access": "rwm"},
            {"allow": True, "type": "b", "major": major, "minor": minor, "access": "r"},
        ]
    }

    conf['process']['args'] = ['/init', 'open', '/dev/controlledchar']
    try:
        run_and_get_output(conf)
    except Exception as e:
        logger.info("test_allow_device_read_only failed: %s", e)
        return -1

    conf['process']['args'] = ['/init', 'openwronly', '/dev/controlledchar']
    try:
        run_and_get_output(conf)
        logger.info("test_allow_device_read_only: write access was unexpectedly allowed.")
        return -1
    except Exception as e:
        output_str = getattr(e, 'output', b'').decode(errors='ignore')
        if "Operation not permitted" in output_str or "Permission denied" in output_str:
            return 0
        else:
            logger.info("test_allow_device_read_only (write attempt) failed with: %s, output: %s", e, output_str)
            return -1

    return -1

def test_deny_device_write():
    if is_rootless():
        return (77, "requires root privileges")

    try:
        os.stat("/dev/fuse")
    except OSError:
        return (77, "/dev/fuse device not available")

    conf = base_config()
    add_all_namespaces(conf)

    conf['linux']['devices'] = [{
        "path": "/dev/controlledchar",
        "type": "c",
        "major": 10,
        "minor": 229,
        "fileMode": 0o0666
    }]
    conf['linux']['resources'] = {
        "devices": [
            {"allow": False, "access": "rwm"},
            {"allow": True, "type": "c", "major": 10, "minor": 229, "access": "rwm"},
            {"allow": False, "type": "c", "major": 10, "minor": 229, "access": "w"},
        ]
    }

    conf['process']['args'] = ['/init', 'open', '/dev/controlledchar']
    try:
        run_and_get_output(conf)
    except Exception as e:
        output_str = getattr(e, 'output', b'').decode(errors='ignore')
        if "systemd does not support deny rules" in output_str:
            return (77, "deny rules not supported by the cgroup manager")
        logger.info("test_deny_device_write failed: %s", e)
        return -1

    # A deny rule must apply also when other access bits are requested with it.
    for mode in ['openwronly', 'openrdwr']:
        conf['process']['args'] = ['/init', mode, '/dev/controlledchar']
        try:
            run_and_get_output(conf)
            logger.info("test_deny_device_write: %s was unexpectedly allowed.", mode)
            return -1
        except Exception as e:
            output_str = getattr(e, 'output', b'').decode(errors='ignore')
            if "Operation not permitted" not in output_str:
                logger.info("test_deny_device_write (%s) failed with: %s, output: %s", mode, e, output_str)
                return -1

    return 0

all_tests = {
    "mknod-fifo-device": test_mknod_fifo_device,
    "mknod-char-device": test_mknod_char_device,
    "mknod-existing-device": test_mknod_existing_device,
    "mknod-conflicting-device": test_mknod_conflicting_device,
    "dev-null-symlink-not-reopened": test_dev_null_symlink_not_reopened,
    "dev-console-symlink-does-not-escape-rootfs": test_dev_console_symlink_does_not_escape_rootfs,
    "dev-symlink-does-not-populate-outside-rootfs": test_dev_symlink_does_not_populate_outside_rootfs,
    "dev-symlink-to-bind-mount": test_dev_symlink_to_bind_mount,
    "userns-precreated-devices-flags": test_userns_precreated_devices_flags,
    "allow-device-read-only": test_allow_device_read_only,
    "deny-device-write": test_deny_device_write,
    "owner-device" : test_owner_device,
    "configured-default-device" : test_configured_default_device,
    "deny-devices" : test_deny_devices,
    "allow-device" : test_allow_device,
    "allow-access" : test_allow_access,
    "mknod-device" : test_mknod_device,
    "mode-device"  : test_mode_device,
    "create-or-bind-mount-device" : test_create_or_bind_mount_device,
    "handle-device-trailing-slash" : test_trailing_slash_mknod_device,
    "net-devices" : test_net_devices,
}

if __name__ == "__main__":
    tests_main(all_tests)
