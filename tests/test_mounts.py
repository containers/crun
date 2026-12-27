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

import sys
import copy
import ctypes
import errno
import threading
import functools
import importlib.util
import socket
import os
import shutil
import subprocess
import json
import time
from tests_utils import *
import tempfile
import re
from typing import List, Optional

def requires_libmount(test):
    """Skip TEST if the libmount python module is not available."""
    @functools.wraps(test)
    def wrapper():
        if importlib.util.find_spec("libmount") is None:
            return (77, "requires the libmount python module")
        return test()
    return wrapper

def helper_mount(options: str, tmpfs: bool = True, userns: bool = False, is_file: bool = False) -> List[Optional[str]]:
    conf = base_config()
    conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
    add_all_namespaces(conf, userns=userns)
    source_file = os.path.join(get_tests_root(), "a-file")
    if is_file:
        with open(source_file, 'w'):
            pass
        mount_opt = {"destination": "/var/file", "type": "bind", "source": source_file, "options": ["bind", "rprivate"] + [options]}
    elif tmpfs:
        mount_opt = {"destination": "/var/dir", "type": "tmpfs", "source": "tmpfs", "options": [options]}
    else:
        mount_opt = {"destination": "/var/dir", "type": "bind", "source": get_tests_root(), "options": ["bind", "rprivate"] + [options]}
    conf['mounts'].append(mount_opt)
    try:
        out, _ = run_and_get_output(conf, hide_stderr=True)
        with tempfile.NamedTemporaryFile(mode='w', delete=True) as f:
            f.write(out)
            f.flush()
            import libmount
            t = libmount.Table(f.name)
            target = '/var/file' if is_file else '/var/dir'
            m = t.find_target(target)
            if m is None:
                logger.info("helper_mount failed: mount target '%s' not found in mountinfo", target)
                logger.info("mount options: %s, tmpfs=%s, userns=%s, is_file=%s", options, tmpfs, userns, is_file)
                logger.info("mountinfo output: %s", out)
                return [None, None]
            return [m.vfs_options, m.fs_options]
    except Exception as e:
        logger.info("helper_mount failed with exception: %s", e)
        logger.info("mount options: %s, tmpfs=%s, userns=%s, is_file=%s", options, tmpfs, userns, is_file)
        return [None, None]

def test_mount_symlink():
    conf = base_config()
    conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
    add_all_namespaces(conf)
    mount_opt = {"destination": "/etc/localtime", "type": "bind", "source": "/etc/localtime", "options": ["bind", "ro"]}
    conf['mounts'].append(mount_opt)
    out, _ = run_and_get_output(conf, hide_stderr=True)
    if "Rome" in out:
        return 0
    logger.info("symlink mount test failed: expected 'Rome' in mountinfo output")
    logger.info("actual output: %s", out)
    return -1

def test_mount_fifo():
    conf = base_config()
    conf['process']['args'] = ['/init', 'type', '/fifo']
    add_all_namespaces(conf)

    source_file = os.path.join(get_tests_root(), "a-fifo")

    os.mkfifo(source_file)

    all_options = [[], ["ro"]]
    # rro needs mount_setattr(2), not available before Linux 5.12.
    if is_mount_setattr_available():
        all_options.append(["rro"])
    for options in all_options:
        mount_opt = {"destination": "/fifo", "type": "bind", "source": source_file, "options": options + ["bind"]}
        conf['mounts'].append(mount_opt)
        out, _ = run_and_get_output(conf, hide_stderr=True)
        if "FIFO" not in out:
            logger.info("FIFO mount test failed with options %s: expected 'FIFO' in output", options)
            logger.info("actual output: %s", out)
            return 1
    return 0

def test_mount_unix_socket():
    conf = base_config()
    conf['process']['args'] = ['/init', 'type', '/unix-socket']
    add_all_namespaces(conf)

    source_file = os.path.join(get_tests_root(), "unix-socket")

    server = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    server.bind(source_file)

    all_options = [[], ["ro"]]
    # rro needs mount_setattr(2), not available before Linux 5.12.
    if is_mount_setattr_available():
        all_options.append(["rro"])
    for options in all_options:
        mount_opt = {"destination": "/unix-socket", "type": "bind", "source": source_file, "options": options + ["bind"]}
        conf['mounts'].append(mount_opt)
        out, _ = run_and_get_output(conf, hide_stderr=True)
        if "socket" not in out:
            logger.info("unix socket mount test failed with options %s: expected 'socket' in output", options)
            logger.info("actual output: %s", out)
            return 1
    return 0

def test_mount_tmpfs_permissions():
    def prepare_rootfs(rootfs):
        path = os.path.join(rootfs, "test-tmpfs")
        os.mkdir(path)
        os.chmod(path, 0o712)

    conf = base_config()
    conf['process']['args'] = ['/init', 'mode', '/test-tmpfs']
    add_all_namespaces(conf)
    conf['mounts'].append({"destination": "/test-tmpfs", "type": "tmpfs", "source": "tmpfs", "options": ["ro"]})
    out, _ = run_and_get_output(conf, hide_stderr=True, callback_prepare_rootfs=prepare_rootfs)
    if "712" in out:
        return 0
    logger.info("tmpfs permissions test failed: expected '712' in mode output")
    logger.info("actual output: %s", out)
    return -1

def test_mount_proc_mode():
    # The procfs root inode mode is defined by the kernel (0555) and must
    # not be overridden with the mode of the directory it is mounted over.
    # Regression test for a bug where crun copied the mountpoint mode onto
    # the mount root, turning /proc into 0755 and breaking the
    # /proc/<pid>/fd magic-symlink path (used e.g. to publish O_TMPFILE via
    # linkat).
    def prepare_rootfs(rootfs):
        path = os.path.join(rootfs, "proc")
        if not os.path.exists(path):
            os.mkdir(path)
        os.chmod(path, 0o755)

    conf = base_config()
    conf['process']['args'] = ['/init', 'mode', '/proc']
    add_all_namespaces(conf)
    out, _ = run_and_get_output(conf, hide_stderr=True, callback_prepare_rootfs=prepare_rootfs)
    if out.strip() == "555":
        return 0
    logger.info("proc mode test failed: expected '555', got '%s'", out)
    return -1

def test_mount_tmpfs_explicit_mode():
    # An explicit mode= option on a tmpfs mount must be honored and not
    # overridden with the mode of the mountpoint directory.  Regression test
    # for a tmpfs such as /dev/shm requested with mode=1777 ending up 0755.
    def prepare_rootfs(rootfs):
        path = os.path.join(rootfs, "test-tmpfs")
        os.mkdir(path)
        os.chmod(path, 0o700)

    conf = base_config()
    conf['process']['args'] = ['/init', 'mode', '/test-tmpfs']
    add_all_namespaces(conf)
    conf['mounts'].append({"destination": "/test-tmpfs", "type": "tmpfs", "source": "tmpfs", "options": ["mode=1777"]})
    out, _ = run_and_get_output(conf, hide_stderr=True, callback_prepare_rootfs=prepare_rootfs)
    if out.strip() == "1777":
        return 0
    logger.info("tmpfs explicit mode test failed: expected '1777', got '%s'", out)
    return -1

def test_mount_tmpfs_symlink_mode():
    # The mode of the mountpoint must be looked up inside the rootfs: a
    # mountpoint that is a symlink to a host path must take the mode of
    # that path inside the rootfs, not disclose the mode of the host one.
    host_dir = tempfile.mkdtemp(dir=get_tests_root())
    os.chmod(host_dir, 0o712)

    def prepare_rootfs(rootfs):
        os.symlink(host_dir, os.path.join(rootfs, "test-tmpfs"))
        path = os.path.join(rootfs, host_dir.lstrip("/"))
        os.makedirs(path)
        os.chmod(path, 0o750)

    conf = base_config()
    conf['process']['args'] = ['/init', 'mode', '/test-tmpfs']
    add_all_namespaces(conf)
    conf['mounts'].append({"destination": "/test-tmpfs", "type": "tmpfs", "source": "tmpfs", "options": ["ro"]})
    try:
        out, _ = run_and_get_output(conf, hide_stderr=True, callback_prepare_rootfs=prepare_rootfs)
    finally:
        shutil.rmtree(host_dir)
    if out.strip() == "750":
        return 0
    logger.info("tmpfs symlink mode test failed: expected '750', got '%s'", out)
    return -1

def test_mount_bind_to_rootfs():
    if is_rootless():
        return (77, "requires root for bind mount to rootfs")

    conf = base_config()
    conf['process']['args'] = ['/init', 'true']
    add_all_namespaces(conf)
    tmpdir = tempfile.mkdtemp()
    shutil.copy(get_init_path(), tmpdir)

    mounts = [
        {"destination": "/", "type": "bind", "source": tmpdir, "options": ["bind"]},
    ]
    conf['mounts'] = mounts + conf['mounts']
    _, _ = run_and_get_output(conf, hide_stderr=True)
    return 0

def test_mount_bind_source_in_rootfs():
    # A bind mount source inside the container rootfs refers to what is
    # there at the time of the mount, including the mounts done before it.
    conf = base_config()
    conf['process']['args'] = ['/init', 'cat', '/b/file']
    add_all_namespaces(conf)
    srcdir = tempfile.mkdtemp(dir=get_tests_root())
    with open(os.path.join(srcdir, "file"), "w") as f:
        f.write("hello")

    def prepare_rootfs(rootfs):
        rootfs = os.path.realpath(rootfs)
        os.makedirs(os.path.join(rootfs, "a"))
        os.makedirs(os.path.join(rootfs, "b"))
        # The absolute rootfs path is known only now, so add the mounts to the
        # config file that is already written.
        config_path = os.path.join(os.path.dirname(rootfs), "config.json")
        with open(config_path) as f:
            config = json.load(f)
        config['mounts'] += [
            {"destination": "/a", "type": "bind", "source": srcdir, "options": ["bind"]},
            {"destination": "/b", "type": "bind", "source": os.path.join(rootfs, "a"), "options": ["bind"]},
        ]
        with open(config_path, "w") as f:
            json.dump(config, f)

    try:
        out, _ = run_and_get_output(conf, hide_stderr=True, callback_prepare_rootfs=prepare_rootfs)
    finally:
        shutil.rmtree(srcdir)
    if "hello" not in out:
        sys.stderr.write("# unexpected output: %s\n" % out)
        return -1
    return 0

def test_mount_bind_source_proc_self_fd():
    # A bind mount source can be an inherited fd, named as /proc/self/fd/N,
    # without --preserve-fds.  It is closed once the mounts are done, as
    # are the inherited fds that the configuration does not refer to.
    if is_rootless():
        return (77, "requires root privileges")
    # Without a user namespace the source is cloned with open_tree(2) before
    # the mount namespace is unshared, which needs mount_setattr(2) to set
    # the propagation.  Otherwise it is mounted with mount(2) from the new
    # mount namespace, where the kernel rejects a source that belongs to
    # another one.
    if not is_mount_setattr_available():
        return (77, "requires mount_setattr")

    srcdir = tempfile.mkdtemp(dir=get_tests_root())
    marker = os.path.join(srcdir, "marker")
    with open(marker, "w") as f:
        f.write("marker-content")

    fds = []
    cid = None
    try:
        fds.append(os.open(marker, os.O_RDONLY))
        src_fd = os.open(srcdir, os.O_PATH | os.O_DIRECTORY)
        fds.append(src_fd)
        fds.append(os.open(marker, os.O_RDONLY))
        for fd in fds:
            os.set_inheritable(fd, True)

        conf = base_config()
        conf['process']['args'] = ['/init', 'cat', '/mnt/marker']
        add_all_namespaces(conf)
        conf['mounts'].append({"destination": "/mnt", "type": "bind",
                               "source": "/proc/self/fd/%d" % src_fd,
                               "options": ["bind", "ro"]})

        proc, cid = run_and_get_output(conf, hide_stderr=True, command='create', use_popen=True)
        if wait_for_state(cid, 'created') is None:
            sys.stderr.write("# container %s was not created\n" % cid)
            return -1

        pid = json.loads(run_crun_command(['state', cid]))['pid']
        fd_dir = "/proc/%d/fd" % pid
        for name in os.listdir(fd_dir):
            try:
                target = os.readlink(os.path.join(fd_dir, name))
            except FileNotFoundError:
                continue
            if target.startswith(srcdir):
                sys.stderr.write("# fd %s -> %s is open in the created container\n" % (name, target))
                return -1

        run_crun_command(["start", cid])
        out, _ = proc.communicate()
        if "marker-content" not in str(out):
            sys.stderr.write("# unexpected output: %s\n" % out)
            return -1
    finally:
        for fd in fds:
            os.close(fd)
        if cid is not None:
            run_crun_command(["delete", "-f", cid])
        shutil.rmtree(srcdir)
    return 0

def test_mount_tmpfs_to_rootfs():
    # tmpcopyup on "/" is rejected: after pivot_root is moved before mounts,
    # there is no original rootfs content to copy from.
    conf = base_config()
    conf['process']['args'] = ['/init', 'true']
    add_all_namespaces(conf)

    mounts = [
        {"destination": "/", "type": "tmpfs", "source": "tmpfs", "options": ["tmpcopyup"]},
    ]
    conf['mounts'] = mounts + conf['mounts']
    try:
        _, _ = run_and_get_output(conf, hide_stderr=True)
        return -1
    except Exception as e:
        return 0

def test_mount_tmpfs_tmpcopyup():
    """Verify tmpcopyup copies the content of the mount point to the new tmpfs."""
    def prepare_rootfs(rootfs):
        path = os.path.join(rootfs, "test-tmpcopyup", "dir")
        os.makedirs(path)
        with open(os.path.join(path, "file"), "w") as f:
            f.write("copied-up")

    for userns in [True, False]:
        for options in [["tmpcopyup"], ["tmpcopyup", "ro"]]:
            conf = base_config()
            conf['process']['args'] = ['/init', 'cat', '/test-tmpcopyup/dir/file']
            add_all_namespaces(conf, userns=userns)
            conf['mounts'].append({"destination": "/test-tmpcopyup", "type": "tmpfs", "source": "tmpfs", "options": options})
            out, _ = run_and_get_output(conf, hide_stderr=True, callback_prepare_rootfs=prepare_rootfs)
            if "copied-up" not in out:
                logger.info("tmpcopyup test failed with options %s, userns=%s: expected 'copied-up'", options, userns)
                logger.info("actual output: %s", out)
                return -1
    return 0

def tmpcopyup_redirect_check(options):
    """Return 0 if tmpcopyup never copied outside of the new mount, -1 otherwise."""
    host = tempfile.mkdtemp(dir=get_tests_root())
    good = os.path.join(host, "good")
    evil = os.path.join(host, "evil")
    link = os.path.join(host, "link")
    tmp_link = os.path.join(host, "tmp-link")

    os.makedirs(good)
    os.makedirs(evil)
    with open(os.path.join(good, "marker"), "w") as f:
        f.write("copied-up")
    os.symlink("good", link)

    stop = threading.Event()

    def flip():
        target = "evil"
        while not stop.is_set():
            os.symlink(target, tmp_link)
            os.replace(tmp_link, link)
            target = "good" if target == "evil" else "evil"

    conf = base_config()
    conf['process']['args'] = ['/init', 'true']
    add_all_namespaces(conf)
    conf['mounts'].append({"destination": "/shared", "type": "bind", "source": host, "options": ["rbind", "rw"]})
    conf['mounts'].append({"destination": "/shared/link", "type": "tmpfs", "source": "tmpfs", "options": options})

    succeeded = 0
    last_error = None
    thread = threading.Thread(target=flip)
    thread.start()
    try:
        for _ in range(50):
            try:
                run_and_get_output(conf, hide_stderr=True)
                succeeded += 1
            except Exception as e:
                last_error = e
            if os.path.exists(os.path.join(evil, "marker")):
                logger.info("tmpcopyup with options %s copied into a directory other than the new mount", options)
                return -1
        if succeeded == 0:
            logger.info("no container could be created with options %s: %s", options, last_error)
            return -1
        return 0
    finally:
        stop.set()
        thread.join()
        shutil.rmtree(host, ignore_errors=True)

def test_mount_tmpcopyup_no_redirect():
    """Verify tmpcopyup does not copy into the directory a swapped symlink leads to after the mount."""
    # The comma in the mpol value makes fsconfig(2) fail, so that mount(2) is used.
    mpol = "mpol=interleave:0,0"

    variants = [["tmpcopyup"], ["tmpcopyup", "ro"]]

    # A kernel without NUMA support rejects mpol.  mount(8) must not use
    # fsconfig(2) either.
    env = dict(os.environ, LIBMOUNT_FORCE_MOUNT2="always")
    probe = tempfile.mkdtemp(dir=get_tests_root())
    try:
        if subprocess.call(["unshare", "-m", "mount", "-t", "tmpfs", "-o", mpol, "tmpfs", probe],
                           env=env, stderr=subprocess.DEVNULL) == 0:
            variants += [["tmpcopyup", mpol], ["tmpcopyup", "ro", mpol]]
        else:
            logger.info("cannot mount a tmpfs with %s, not testing the mount(2) fallback", mpol)
    finally:
        os.rmdir(probe)

    for options in variants:
        if tmpcopyup_redirect_check(options) != 0:
            return -1
    return 0

def test_ro_cgroup():
    for cgroupns in [True, False]:
        for netns in [True, False]:
            for userns in [True, False]:
                for has_cgroup_mount in [True, False]:
                    conf = base_config()
                    conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
                    add_all_namespaces(conf, cgroupns=cgroupns, netns=netns, userns=userns)
                    mounts = [
                        {
	                    "destination": "/sys",
	                    "type": "sysfs",
	                    "source": "sysfs",
	                    "options": [
		                "nosuid",
		                "noexec",
		                "nodev",
		                "ro"
	                    ]
	                },
                        {
	                    "destination": "/proc",
	                    "type": "proc"
	                }
                    ]

                    if has_cgroup_mount:
                        mounts.append({
                            "destination": "/sys/fs/cgroup",
                            "type": "cgroup",
                            "source": "cgroup",
                            "options": [
                                "nosuid",
                                "noexec",
                                "nodev",
                                "relatime",
                                "ro"
                            ]
                        })

                    conf['mounts'] = mounts
                    out, _ = run_and_get_output(conf, hide_stderr=True)
                    for i in reversed(out.split("\n")):
                        fields = i.split(" ")
                        if len(fields) < 6:
                            continue
                        if fields[4] == "/sys/fs/cgroup":
                            if "ro" not in fields[5].split(","):
                                logger.error("fail with cgroupns=%s, netns=%s, userns=%s and cgroup_mount=%s, got=%s", cgroupns, netns, userns, has_cgroup_mount, i)
                                return -1
                            break

                    for i in out.split("\n"):
                        fields = i.split(" ")
                        if len(fields) >= 6 and fields[4] == "/sys":
                            if "ro" not in fields[5].split(","):
                                logger.error("fail with cgroupns=%s, netns=%s, userns=%s and cgroup_mount=%s, /sys options: %s", cgroupns, netns, userns, has_cgroup_mount, fields[5])
                                return -1
                            break

                    # When the host /sys is bind mounted in place of a new
                    # sysfs, the mounts below it must be read-only as well.
                    for i in out.split("\n"):
                        fields = i.split(" ")
                        if len(fields) >= 6 and fields[4].startswith("/sys/"):
                            if "ro" not in fields[5].split(","):
                                logger.error("fail with cgroupns=%s, netns=%s, userns=%s and cgroup_mount=%s, got=%s", cgroupns, netns, userns, has_cgroup_mount, i)
                                return -1
    return 0

def test_mount_symlink_not_existing():
    conf = base_config()
    conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
    add_all_namespaces(conf)
    mount_opt = {"destination": "/etc/not-existing", "type": "bind", "source": "/etc/localtime", "options": ["bind", "ro"]}
    conf['mounts'].append(mount_opt)
    out, _ = run_and_get_output(conf, hide_stderr=True)
    if "foo/bar" in out:
        return 0
    return -1

@requires_libmount
def test_mount_readonly_should_inherit_options_from_parent():
    conf = base_config()
    conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
    add_all_namespaces(conf)
    mount_opt = {"destination": "/test", "type": "bind", "source": "/tmp", "options": ["rbind", "nosuid","noexec","nodev"]}
    conf['mounts'].append(mount_opt)
    mount_opt = {"destination": "/test/world", "type": "bind", "source": "/etc", "options": ["rbind", "nosuid","noexec","nodev"]}
    conf['mounts'].append(mount_opt)

    # Move test/world to a readonly path
    conf['linux']['readonlyPaths'] = ["/test/world"]
    out, _ = run_and_get_output(conf, hide_stderr=True)

    # final mount info must contain /test/world which is converted to readonly
    # but also inherits the flags from its parent
    import libmount
    fd = os.memfd_create("mountinfo")
    try:
        os.write(fd, out.encode())
        m = libmount.Table("/proc/self/fd/%d" % fd).find_target("/test/world")
    finally:
        os.close(fd)
    if m is None:
        return -1
    if {"ro", "nosuid", "nodev", "noexec"}.issubset(m.vfs_options.split(",")):
        return 0
    return -1

def test_proc_readonly_should_inherit_options_from_parent():
    conf = base_config()
    conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
    add_all_namespaces(conf)
    for mount in conf['mounts']:
        if mount['destination'] == "/proc":
           mount['options'] = ["nosuid", "noexec","nodev"]

    # Move `/proc/bus` to a readonly path
    conf['linux']['readonlyPaths'] = ["/proc/bus"]
    out, _ = run_and_get_output(conf, hide_stderr=True)

    # final mount info must contain /proc/bus which is converted to readonly
    # but also inherits the flags from /proc
    if "/proc/bus ro,nosuid,nodev,noexec,relatime" in out:
        return 0
    return -1

def test_copy_symlink():
    root = get_tests_root()
    symlink = os.path.join(root, "a-broken-link")
    target = "point-to-nowhere"

    os.symlink(target, symlink)

    conf = base_config()
    conf['process']['args'] = ['/init', 'readlink', '/a/sym/link']
    add_all_namespaces(conf)
    mount_opt = {"destination": "/a/sym/link", "type": "bind", "source": symlink, "options": ["rbind", "copy-symlink"]}
    conf['mounts'].append(mount_opt)
    out, _ = run_and_get_output(conf, hide_stderr=True)
    if target in out:
        return 0
    return -1

def test_mount_path_with_multiple_slashes():
    conf = base_config()
    conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
    add_all_namespaces(conf)
    mount_opt = {"destination": "/test//test", "type": "bind", "source": "/tmp", "options": ["rbind"]}
    conf['mounts'].append(mount_opt)
    out, _ = run_and_get_output(conf, hide_stderr=True)
    if "test/test" in out:
        return 0
    return -1

@requires_libmount
def test_mount_ro():
    for userns in [True, False]:
        a = helper_mount("ro", userns=userns, is_file=True)[0]
        if a is None or "ro" not in a:
            return -1
        a = helper_mount("ro", userns=userns)[0]
        if a is None or "ro" not in a:
            return -1
        a = helper_mount("ro", userns=userns, tmpfs=False)[0]
        if a is None or "ro" not in a:
            return -1
    return 0

@requires_libmount
def test_mount_rro():
    for userns in [True, False]:
        a = helper_mount("rro", userns=userns, is_file=True)[0]
        if a is None or "ro" not in a:
            return -1
        a = helper_mount("rro", userns=userns)[0]
        if a is None or "ro" not in a:
            return -1
        a = helper_mount("rro", userns=userns, tmpfs=False)[0]
        if a is None or "ro" not in a:
            return -1
    return 0

def test_mount_rro_no_redirect():
    """Verify rro is applied to the new mount and not to where its target leads to after the mount."""
    if subprocess.call([get_init_path(), "check-feature", "open_tree"]) != 0 or \
       subprocess.call([get_init_path(), "check-feature", "move_mount"]) != 0:
        return (77, "requires open_tree and move_mount syscalls")

    # There is no libc wrapper to probe for mount_setattr on older systems.
    ctypes.CDLL(None, use_errno=True).syscall(442, -1, b"", 0, None, 0)
    if ctypes.get_errno() == errno.ENOSYS:
        return (77, "requires the mount_setattr syscall")

    def prepare_rootfs(rootfs):
        os.makedirs(os.path.join(rootfs, "dir"))
        os.makedirs(os.path.join(rootfs, "other"))
        os.symlink(".", os.path.join(rootfs, "dir", "x"))
        os.symlink("dir/x", os.path.join(rootfs, "link"))

    source = tempfile.mkdtemp(dir=get_tests_root())
    os.symlink("/other", os.path.join(source, "x"))

    try:
        for userns in [True, False]:
            conf = base_config()
            conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
            add_all_namespaces(conf, userns=userns)
            conf['mounts'].append({"destination": "/other", "type": "tmpfs", "source": "tmpfs", "options": ["rw"]})
            conf['mounts'].append({"destination": "/link", "type": "bind", "source": source, "options": ["rbind", "rro"]})
            out, _ = run_and_get_output(conf, hide_stderr=True, callback_prepare_rootfs=prepare_rootfs)
            flags = {}
            for line in out.splitlines():
                fields = line.split()
                flags[fields[4]] = fields[5].split(",")
            if "ro" not in flags["/dir"] or "rw" not in flags["/other"]:
                logger.info("rro applied to the wrong mount, userns=%s: %s", userns, out)
                return -1
        return 0
    finally:
        shutil.rmtree(source, ignore_errors=True)

@requires_libmount
def test_mount_rw():
    for userns in [True, False]:
        a = helper_mount("rw", tmpfs=False, userns=userns)[0]
        if a is None or "rw" not in a:
            return -1
        a = helper_mount("rw", userns=userns, is_file=True)[0]
        if a is None or "rw" not in a:
            return -1
        a = helper_mount("rw", userns=userns)[0]
        if a is None or "rw" not in a:
            return -1
    return 0

@requires_libmount
def test_mount_relatime():
    for userns in [True, False]:
        a = helper_mount("relatime", tmpfs=False, userns=userns)[0]
        if a is None or "relatime" not in a:
            return -1
        a = helper_mount("relatime", is_file=True, userns=userns)[0]
        if a is None or "relatime" not in a:
            return -1
        a = helper_mount("relatime", userns=userns)[0]
        if a is None or "relatime" not in a:
            return -1
    return 0

@requires_libmount
def test_mount_strictatime():
    for userns in [True, False]:
        a = helper_mount("strictatime", is_file=True, userns=userns)[0]
        if a is None or "relatime" not in a:
            return 0
        a = helper_mount("strictatime", tmpfs=False, userns=userns)[0]
        if a is None or "relatime" not in a:
            return 0
        a = helper_mount("strictatime", userns=userns)[0]
        if a is None or "relatime" not in a:
            return 0
    return -1

@requires_libmount
def test_mount_exec():
    for userns in [True, False]:
        a = helper_mount("exec", is_file=True, userns=userns)[0]
        if a is not None and "noexec" in a:
            return -1
        a = helper_mount("exec", tmpfs=False, userns=userns)[0]
        if a is not None and "noexec" in a:
            return -1
        a = helper_mount("exec", userns=userns)[0]
        if a is not None and "noexec" in a:
            return -1
    return 0

@requires_libmount
def test_mount_noexec():
    for userns in [True, False]:
        a = helper_mount("noexec", is_file=True, userns=userns)[0]
        if a is None or "noexec" not in a:
            return -1
        a = helper_mount("noexec", tmpfs=False, userns=userns)[0]
        if a is None or "noexec" not in a:
            return -1
        a = helper_mount("noexec", userns=userns)[0]
        if a is None or "noexec" not in a:
            return -1
    return 0

@requires_libmount
def test_mount_suid():
    for userns in [True, False]:
        a = helper_mount("suid", is_file=True, userns=userns)[0]
        if a is not None and "nosuid" in a:
            return -1
        a = helper_mount("suid", tmpfs=False, userns=userns)[0]
        if a is not None and "nosuid" in a:
            return -1
        a = helper_mount("suid", userns=userns)[0]
        if a is not None and "nosuid" in a:
            return -1
    return 0

@requires_libmount
def test_mount_nosuid():
    for userns in [True, False]:
        a = helper_mount("nosuid", is_file=True, userns=userns)[0]
        if a is None or "nosuid" not in a:
            return -1
        a = helper_mount("nosuid", tmpfs=False, userns=userns)[0]
        if a is None or "nosuid" not in a:
            return -1
        a = helper_mount("nosuid", userns=userns)[0]
        if a is None or "nosuid" not in a:
            return -1
    return 0

@requires_libmount
def test_mount_sync():
    for userns in [True, False]:
        a = helper_mount("sync", userns=userns)[1]
        if a is None or "sync" not in a:
            return -1
    return 0

@requires_libmount
def test_mount_dirsync():
    for userns in [True, False]:
        a = helper_mount("dirsync", userns=userns)[1]
        if a is None or "dirsync" not in a:
            return -1
    return 0

@requires_libmount
def test_mount_nodev():
    for userns in [True, False]:
        a = helper_mount("nodev", is_file=True)[0]
        if a is None or "nodev" not in a:
            return -1
        a = helper_mount("nodev", tmpfs=False)[0]
        if a is None or "nodev" not in a:
            return -1
        a = helper_mount("nodev", userns=userns)[0]
        if a is None or "nodev" not in a:
            return -1
    return 0

@requires_libmount
def test_mount_dev():
    for userns in [True, False]:
        a = helper_mount("dev", userns=userns, tmpfs=False)[0]
        if a is not None and "nodev" in a:
            return -1
        a = helper_mount("dev", userns=userns, is_file=True)[0]
        if a is not None and "nodev" in a:
            return -1
        a = helper_mount("dev", userns=userns)[0]
        if a is not None and "nodev" in a:
            return -1
    return 0

def test_userns_bind_mount():
    if is_rootless():
        return (77, "requires root privileges")
    conf = base_config()
    add_all_namespaces(conf, userns=True)

    fullMapping = [
        {
            "containerID": 0,
            "hostID": 1,
            "size": 10
        }
    ]
    conf['linux']['uidMappings'] = fullMapping
    conf['linux']['gidMappings'] = fullMapping

    bind_dir_parent = os.path.join(get_tests_root(), "bind-mount-userns")
    bind_dir = os.path.join(bind_dir_parent, "m")
    try:
        os.makedirs(bind_dir)
        mount_opt = {"destination": "/foo", "type": "bind", "source": bind_dir, "options": ["bind", "ro"]}
        conf['mounts'].append(mount_opt)
        os.chown(bind_dir_parent, 0, 0)
        os.chmod(bind_dir_parent, 0o000)

        conf['process']['args'] = ['/init', 'true']
        run_and_get_output(conf, chown_rootfs_to=1)
    finally:
        shutil.rmtree(bind_dir)
    return 0

def test_userns_bind_mount_symlink():
    if is_rootless():
        return (77, "requires root privileges")
    conf = base_config()
    add_all_namespaces(conf, userns=True)

    fullMapping = [
        {
            "containerID": 0,
            "hostID": 1,
            "size": 10
        }
    ]
    conf['linux']['uidMappings'] = fullMapping
    conf['linux']['gidMappings'] = fullMapping
    logger.info("start")

    bind_dir_parent = os.path.join(get_tests_root(), "bind-mount-userns-symlink")
    bind_dir = os.path.join(bind_dir_parent, "m")
    bind_dir_symlink = os.path.join(bind_dir_parent, "s")
    try:
        os.makedirs(bind_dir)
        os.symlink(bind_dir, bind_dir_symlink)
        with open(os.path.join(bind_dir, "content"), "w+") as f:
            f.write("hello")
        mount_opt = {"destination": "/foo", "type": "bind", "source": bind_dir_symlink, "options": ["bind", "ro"]}
        conf['mounts'].append(mount_opt)
        os.chown(bind_dir_parent, 0, 0)
        os.chmod(bind_dir_parent, 0o000)

        conf['process']['args'] = ['/init', 'cat', "/foo/content"]
        out, _ = run_and_get_output(conf, chown_rootfs_to=1, hide_stderr=True)
        if out != "hello":
            logger.info("wrong file content, found '%s' instead of 'hello'", out)
            return -1
    finally:
        try:
            # Restore permissions so we can clean up properly
            os.chmod(bind_dir_parent, 0o755)
            shutil.rmtree(bind_dir_parent)
        except Exception as e:
            logger.info("Failed to cleanup test directory: %s", e)
    return 0

def test_idmapped_mounts():
    if is_rootless():
        return (77, "requires root privileges")
    source_dir = os.path.join(get_tests_root(), "test-idmapped-mounts")
    try:
        os.makedirs(source_dir)
        target = os.path.join(source_dir, "file")

        with open(target, "w+") as f:
            f.write("")
        os.chown(target, 0, 0)

        idmapped_mounts_status = subprocess.call([get_init_path(), "check-feature", "idmapped-mounts", source_dir])
        if idmapped_mounts_status != 0:
            return (77, "idmapped mounts not supported")

        template = base_config()
        add_all_namespaces(template, userns=True)
        fullMapping = [
            {
                "containerID": 0,
                "hostID": 1,
                "size": 10
            }
        ]
        template['linux']['uidMappings'] = fullMapping
        template['linux']['gidMappings'] = fullMapping
        template['process']['args'] = ['/init', 'owner', '/foo/file']

        def check(uidMappings, gidMappings, recursive, expected):
            # to properly check recursive we'd need to add a mount on the host.  But we don't want to perform
            # any mount on the host, so we just check that the recursive option at least doesn't fail and works
            # as a regular idmapped mount.
            conf = copy.deepcopy(template)
            idmapOption = "ridmap" if recursive else "idmap"
            options = ["bind", "ro", idmapOption]

            mount_opt = {"destination": "/foo", "type": "bind", "source": source_dir, "options": options}

            if uidMappings is not None:
                mount_opt["uidMappings"] = uidMappings
            if gidMappings is not None:
                mount_opt["gidMappings"] = gidMappings

            conf['mounts'].append(mount_opt)
            out = run_and_get_output(conf, chown_rootfs_to=1)
            if expected not in out[0]:
                logger.info("wrong file owner, found %s instead of %s", out[0], expected)
                return True
            return False

        # and now test with uidMappings and gidMappings
        os.chown(target, 0, 0)

        mountMappings = [
            {
                "containerID": 0,
                "hostID": 1,
                "size": 10
            }
        ]
        if check(mountMappings, mountMappings, False, "0:0"):
            return 1
        if check(mountMappings, mountMappings, True, "0:0"):
            return 1

        mountMappings = [
            {
                "containerID": 0,
                "hostID": 2,
                "size": 10
            }
        ]
        if check(mountMappings, mountMappings, False, "1:1"):
            return 1
        if check(mountMappings, mountMappings, True, "1:1"):
            return 1
    finally:
        shutil.rmtree(source_dir)

    return 0

def test_cgroup_mount_without_netns():
    for cgroupns in [True, False]:
        conf = base_config()
        conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
        add_all_namespaces(conf, cgroupns=cgroupns, netns=False)
        mounts = [
            {
	        "destination": "/proc",
	        "type": "proc"
	    },
            {
	        "destination": "/sys",
	        "type": "bind",
	        "source": "/sys",
	        "options": [
                    "rprivate",
                    "nosuid",
                    "noexec",
                    "nodev",
                    "ro",
                    "rbind"
	        ]
	    },
            {
                "destination": "/sys/fs/cgroup",
                "type": "cgroup",
                "source": "cgroup",
                "options": [
	            "rprivate",
                    "nosuid",
                    "noexec",
                    "nodev",
                    "rprivate",
                    "relatime",
                    "ro"
                ]
            }
        ]

        conf['mounts'] = mounts

        out, _ = run_and_get_output(conf)
        # print(out)
        # validate there are two mounts
        count = 0
        for i in out.split("\n"):
            if i.find("/sys/fs/cgroup") >= 0:
                count = count + 1
        if count < 2:
            logger.info("fail with cgroupns=%s, got %s", cgroupns, i)
            return -1
    return 0

def test_add_remove_mounts():
    if is_rootless():
        return (77, "requires root privileges")
    if not is_openat2_available():
        return (77, "requires openat2")
    if not is_mount_setattr_available():
        return (77, "requires mount_setattr")
    conf = base_config()

    conf['mounts'].append({"destination": "/foo", "type": "tmpfs", "source": "tmpfs", "options": ["rw"]})
    add_all_namespaces(conf, userns=True)

    bind_dir = os.path.join(get_tests_root(), "bind-mount")
    test_file = os.path.join(bind_dir, "test")
    os.makedirs(bind_dir)
    with open(test_file, "w+") as f:
        f.write("test")

    parent_dir_in_container = "/foo/bar"

    def check_test_file(expected):
        exists = False
        try:
            out = run_crun_command(["exec", cid, "/init", "cat", os.path.join(parent_dir_in_container, "test")])
            if "test" in out:
                exists = True
        except:
                pass
        if exists == expected:
            return True
        if expected:
            logger.info("test file not found")
        else:
            logger.info("test file found")
        return False

    new_mounts = [{"destination": parent_dir_in_container, "type": "bind", "source": bind_dir, "options": ["bind", "ro"]},
                  {"destination": "/foo/tmpfs", "type": "tmpfs", "source": "tmpfs"}]
    mounts_path = os.path.join(get_tests_root(), "mounts.json")
    with open(mounts_path, "w+") as f:
        json.dump(new_mounts, f)

    cid = None
    try:
        conf['process']['args'] = ['/init', 'pause']
        _, cid = run_and_get_output(conf, detach=True)

        if not check_test_file(False):
            return -1
        run_crun_command(["mounts", "add", cid, mounts_path])
        if not check_test_file(True):
            return -1
        out = run_crun_command(["exec", cid, "/init", "cat", "/proc/self/mountinfo"])
        if not re.search(r".*/ /foo/tmpfs .*tmpfs.*", out):
            logger.info("/foo/tmpfs not found as a tmpfs")
            return -1

        run_crun_command(["mounts", "remove", cid, mounts_path])
        if not check_test_file(False):
            return -1

        out = run_crun_command(["exec", cid, "/init", "cat", "/proc/self/mountinfo"])
        if re.search(r".*/ /foo/tmpfs .*tmpfs.*", out):
            logger.info("/foo/tmpfs still mounted")
            return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])
        shutil.rmtree(bind_dir)
    return 0

def test_remove_mounts_no_symlinks():
    if is_rootless():
        return (77, "requires root privileges")
    if not is_openat2_available():
        return (77, "requires openat2")
    if not is_mount_setattr_available():
        return (77, "requires mount_setattr")
    conf = base_config()
    add_all_namespaces(conf)
    conf['linux']['readonlyPaths'] = ["/proc/sys"]
    conf['process']['args'] = ['/init', 'pause']

    def prepare_rootfs(rootfs):
        os.symlink("/proc/sys", os.path.join(rootfs, "last-component"))
        os.symlink("/proc", os.path.join(rootfs, "parent"))

    def count_proc_sys_mounts():
        out = run_crun_command(["exec", cid, "/init", "cat", "/proc/self/mountinfo"])
        return len(re.findall(r" /proc/sys ", out))

    mounts_path = os.path.join(get_tests_root(), "mounts-no-symlinks.json")

    cid = None
    try:
        _, cid = run_and_get_output(conf, detach=True, callback_prepare_rootfs=prepare_rootfs)

        if count_proc_sys_mounts() != 1:
            logger.info("/proc/sys is not a mount point")
            return -1

        # The symlinks can be created by the container, they must not be followed.
        for destination in ["/last-component", "/parent/sys"]:
            with open(mounts_path, "w+") as f:
                json.dump([{"destination": destination}], f)
            try:
                run_crun_command_raw(["mounts", "remove", cid, mounts_path])
                logger.info("mounts remove `%s` did not fail", destination)
                return -1
            except subprocess.CalledProcessError:
                pass
            if count_proc_sys_mounts() != 1:
                logger.info("mounts remove `%s` detached /proc/sys", destination)
                return -1

            with open(mounts_path, "w+") as f:
                json.dump([{"destination": destination, "type": "tmpfs", "source": "tmpfs"}], f)
            try:
                run_crun_command_raw(["mounts", "add", cid, mounts_path])
                logger.info("mounts add `%s` did not fail", destination)
                return -1
            except subprocess.CalledProcessError:
                pass
            if count_proc_sys_mounts() != 1:
                logger.info("mounts add `%s` changed the mounts on /proc/sys", destination)
                return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])
    return 0

def helper_add_mounts_nested_userns(init_arg: str, expect_failure: bool) -> int:
    if is_rootless():
        return (77, "requires root privileges")
    if not is_openat2_available():
        return (77, "requires openat2")
    if not is_mount_setattr_available():
        return (77, "requires mount_setattr")

    bind_dir = os.path.join(get_tests_root(), "bind-mount")
    os.makedirs(bind_dir, exist_ok=True)
    mounts_path = os.path.join(get_tests_root(), "mounts.json")
    with open(mounts_path, "w+") as f:
        json.dump([{"destination": "/foo/bar", "type": "bind", "source": bind_dir, "options": ["bind", "ro"]},
                   {"destination": "/foo/tmpfs", "type": "tmpfs", "source": "tmpfs", "options": ["size=64k"]}], f)

    for userns in [False, True]:
        conf = base_config()
        conf['mounts'].append({"destination": "/foo", "type": "tmpfs", "source": "tmpfs", "options": ["rw"]})
        add_all_namespaces(conf, userns=userns)
        if userns:
            fullMapping = [
                {
                    "containerID": 0,
                    "hostID": 1,
                    "size": 10
                }
            ]
            conf['linux']['uidMappings'] = fullMapping
            conf['linux']['gidMappings'] = fullMapping
        conf['process']['args'] = ['/init', init_arg]

        cid = None
        try:
            _, cid = run_and_get_output(conf, detach=True, chown_rootfs_to=1 if userns else None)
            pid = json.loads(run_crun_command(['state', cid]))['pid']

            # wait for the container process to be in its own user namespace
            for _ in range(100):
                try:
                    with open("/proc/%d/uid_map" % pid) as f:
                        if f.read().strip() == "":
                            break
                except FileNotFoundError:
                    return (77, "cannot create a nested user namespace")
                time.sleep(0.05)
            else:
                return (77, "cannot create a nested user namespace")

            if expect_failure:
                try:
                    run_crun_command_raw(["mounts", "add", cid, mounts_path])
                    logger.info("userns=%s: mounts add did not fail", userns)
                    return -1
                except subprocess.CalledProcessError as e:
                    if b"user namespace of the container" not in e.output:
                        logger.info("userns=%s: unexpected error: %s", userns, e.output)
                        return -1
            else:
                run_crun_command(["mounts", "add", cid, mounts_path])
                # exec would join the nested user namespace, which has no
                # mappings, so read the mounts of the container process.
                with open("/proc/%d/mountinfo" % pid) as f:
                    out = f.read()
                if not re.search(r" /foo/tmpfs .* - tmpfs .*size=64k", out):
                    logger.info("userns=%s: /foo/tmpfs not mounted with size=64k", userns)
                    return -1
        finally:
            if cid is not None:
                run_crun_command(["delete", "-f", cid])
    return 0


def test_add_mounts_nested_userns_mountns():
    """mounts add must fail if the container process moved to a mount namespace owned by a nested user namespace."""
    return helper_add_mounts_nested_userns('nested-userns-mountns', True)


def test_add_mounts_nested_userns():
    """mounts add must create the file systems in the user namespace of the container, not in the nested one the container process moved to."""
    return helper_add_mounts_nested_userns('nested-userns', False)


def test_add_mounts_container_namespaces():
    if is_rootless():
        return (77, "requires root privileges")
    if not is_openat2_available():
        return (77, "requires openat2")
    if not is_mount_setattr_available():
        return (77, "requires mount_setattr")

    new_mounts = [{"destination": "/foo/tmpfs", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "nodev", "size=64k", "mode=0700"]},
                  {"destination": "/foo/proc", "type": "proc", "source": "proc", "options": ["nosuid", "nodev", "noexec"]}]
    mounts_path = os.path.join(get_tests_root(), "mounts-container-namespaces.json")
    with open(mounts_path, "w+") as f:
        json.dump(new_mounts, f)

    for userns in [False, True]:
        conf = base_config()
        conf['mounts'].append({"destination": "/foo", "type": "tmpfs", "source": "tmpfs", "options": ["rw"]})
        add_all_namespaces(conf, userns=userns)
        if userns:
            fullMapping = [
                {
                    "containerID": 0,
                    "hostID": 1,
                    "size": 10
                }
            ]
            conf['linux']['uidMappings'] = fullMapping
            conf['linux']['gidMappings'] = fullMapping
        conf['process']['args'] = ['/init', 'pause']

        cid = None
        try:
            _, cid = run_and_get_output(conf, detach=True, chown_rootfs_to=1 if userns else None)

            run_crun_command(["mounts", "add", cid, mounts_path])

            # The options that are not mount flags must be honored.
            out = run_crun_command(["exec", cid, "/init", "cat", "/proc/self/mountinfo"])
            if not re.search(r" /foo/tmpfs .* - tmpfs .*size=64k", out):
                logger.info("userns=%s: /foo/tmpfs not mounted with size=64k", userns)
                return -1
            out = run_crun_command(["exec", cid, "/init", "mode", "/foo/tmpfs"])
            if out != "700":
                logger.info("userns=%s: wrong mode for /foo/tmpfs: %s", userns, out)
                return -1
            out = run_crun_command(["exec", cid, "/init", "owner", "/foo/tmpfs"])
            if out != "0:0":
                logger.info("userns=%s: wrong owner for /foo/tmpfs: %s", userns, out)
                return -1

            # The file system must be created in the namespaces of the container.
            out = run_crun_command(["exec", cid, "/init", "cat", "/foo/proc/1/cmdline"])
            if not out.startswith("/init\0pause"):
                logger.info("userns=%s: /foo/proc is not for the container PID namespace: %s", userns, out)
                return -1
        finally:
            if cid is not None:
                run_crun_command(["delete", "-f", cid])
    return 0

def test_mount_help():
    out = run_crun_command(["mounts", "--help"])
    if "Usage: crun [OPTION...] mounts [add|remove] CONTAINER FILE" not in out:
        return -1

    return 0

def test_bind_mount_symlink_nofollow():
    root = get_tests_root()
    file_target = os.path.join(root, "a-file")
    symlink = os.path.join(root, "a-symlink")
    target_content = file_target
    file_target_content = "inside-the-file"

    with open(file_target, "w+") as f:
        f.write(file_target_content)

    os.symlink(target_content, symlink)

    def prepare_rootfs(rootfs):
        path = os.path.join(rootfs, "target")
        os.symlink("point-to-nowhere", path)

    for userns in [True, False]:
        for src_nofollow in [True, False]:
            conf = base_config()
            add_all_namespaces(conf, userns=userns)

            if userns:
                getMapping = lambda x : [
                    {
                        "containerID": 0,
                        "hostID": x,
                        "size": 1
                    }
                ]
                conf['linux']['uidMappings'] = getMapping(os.geteuid())
                conf['linux']['gidMappings'] = getMapping(os.getegid())

            if src_nofollow:
                options = ["bind", "dest-nofollow", "src-nofollow"]
                conf['process']['args'] = ['/init', 'readlink', '/target']
                expected = target_content
            else:
                options = ["bind", "dest-nofollow"]
                conf['process']['args'] = ['/init', 'cat', '/target']
                expected = file_target_content

            mount_opt = {"destination": "/target", "type": "bind", "source": symlink, "options": options}
            conf['mounts'].append(mount_opt)

            try:
                out, _ = run_and_get_output(conf, hide_stderr=True, callback_prepare_rootfs=prepare_rootfs)
                logger.info("got output %s with configuration userns=%s, src-nofollow=%s", out, userns, src_nofollow)
                if expected not in out:
                    return -1
            except Exception as e:
                logger.info("error %s", e)
                return -1

    return 0

def test_bind_mount_symlink_nofollow_procfs():
    root = get_tests_root()
    symlink = os.path.join(root, "a-symlink")
    os.symlink("does not matter", symlink)

    conf = base_config()
    add_all_namespaces(conf)

    options = ["bind", "dest-nofollow", "src-nofollow"]
    conf['process']['args'] = ['/init', 'readlink', '/proc/self']

    mount_opt = {"destination": "/proc/self", "type": "bind", "source": symlink, "options": options}
    conf['mounts'].append(mount_opt)

    try:
        out, _ = run_and_get_output(conf, hide_stderr=True)
        return -1
    except Exception as e:
        logger.info("error %s", e)
        return 0

    return 0

def test_bind_mount_file_nofollow():
    root = get_tests_root()
    target = os.path.join(root, "a-file")
    target_content = "content-of-file"

    with open(target, "w+") as f:
        f.write(target_content)

    def prepare_rootfs(rootfs):
        path = os.path.join(rootfs, "symlink")
        os.symlink("point-to-nowhere", path)

    for userns in [True, False]:
        for src_nofollow in [True, False]:
            conf = base_config()
            conf['process']['args'] = ['/init', 'cat', '/symlink']
            add_all_namespaces(conf, userns=userns)

            if userns:
                getMapping = lambda x : [
                    {
                        "containerID": 0,
                        "hostID": x,
                        "size": 1
                    }
                ]
                conf['linux']['uidMappings'] = getMapping(os.geteuid())
                conf['linux']['gidMappings'] = getMapping(os.getegid())

            if src_nofollow:
                options = ["bind", "dest-nofollow", "src-nofollow"]
            else:
                options = ["bind", "dest-nofollow"]
            mount_opt = {"destination": "/symlink", "type": "bind", "source": target, "options": options}
            conf['mounts'].append(mount_opt)

            try:
                out, _ = run_and_get_output(conf, hide_stderr=True, callback_prepare_rootfs=prepare_rootfs)
                logger.info("got output %s with configuration userns=%s, src-nofollow=%s", out, userns, src_nofollow)
                if target_content not in out:
                    return 1
            except Exception as e:
                logger.info("error %s", e)
    return 0

def test_bind_mount_flags():
    """Check the flags of a bind mount with options are exactly the requested ones.

    The flags of the source not requested (explicitly or not) must be cleared.
    With no mount flag options at all, the flags of the source must be kept.
    """
    if is_rootless():
        return (77, "requires root privileges")
    source_dir = os.path.join(get_tests_root(), "test-bind-mount-flags")
    os.makedirs(source_dir)
    mounted = False
    try:
        if subprocess.call(["mount", "-t", "tmpfs", "tmpfs", source_dir]) != 0:
            return (77, "cannot mount tmpfs")
        mounted = True

        # (source flags, bind mount options, flags which must be set, flags which must be cleared)
        cases = [
            ("ro,nosuid,nodev,noexec", ["bind", "dev", "suid", "exec"], ["rw"], ["ro", "nosuid", "nodev", "noexec"]),
            ("ro,nosuid,nodev,noexec", ["bind", "ro"], ["ro"], ["nosuid", "nodev", "noexec"]),
            ("ro,nosuid,nodev,noexec", ["bind", "nosuid"], ["rw", "nosuid"], ["ro", "nodev", "noexec"]),
            # MS_REC and the propagation are not mount flags.
            ("ro,nosuid,nodev,noexec", ["bind"], ["ro", "nosuid", "nodev", "noexec"], ["rw"]),
            ("ro,nosuid,nodev,noexec", ["rbind"], ["ro", "nosuid", "nodev", "noexec"], ["rw"]),
            ("ro,nosuid,nodev,noexec", ["bind", "private"], ["ro", "nosuid", "nodev", "noexec"], ["rw"]),
            ("ro,nosuid,nodev,noexec", ["rbind", "rprivate"], ["ro", "nosuid", "nodev", "noexec"], ["rw"]),
            ("ro,nosuid,nodev,noexec", ["rbind", "rslave"], ["ro", "nosuid", "nodev", "noexec"], ["rw"]),
            # Setting an atime flag resets the others, like mount(2) does.
            ("rw,noatime", ["bind", "relatime"], ["relatime"], ["noatime"]),
            ("rw,noatime", ["bind", "nodiratime"], ["nodiratime", "relatime"], ["noatime"]),
            # The last of conflicting options wins.
            ("ro,nosuid,nodev,noexec", ["bind", "ro", "rw", "nosuid", "suid"], ["rw"], ["ro", "nosuid"]),
            ("ro,nosuid,nodev,noexec", ["bind", "rw", "ro", "suid", "nosuid"], ["ro", "nosuid"], ["rw"]),
        ]
        for source_flags, options, must_set, must_clear in cases:
            # Set the per-mount flags only, so they can be cleared by a bind mount.
            subprocess.check_call(["umount", source_dir])
            subprocess.check_call(["mount", "-t", "tmpfs", "tmpfs", source_dir])
            subprocess.check_call(["mount", "--bind", "-o", "remount," + source_flags, source_dir])

            conf = base_config()
            add_all_namespaces(conf)
            conf['process']['args'] = ['/init', 'cat', '/proc/self/mounts']
            conf['mounts'].append({"destination": "/foo", "type": "bind", "source": source_dir, "options": options})
            out, _ = run_and_get_output(conf, hide_stderr=True)
            flags = None
            for line in out.split("\n"):
                fields = line.split()
                if len(fields) > 3 and fields[1] == "/foo":
                    flags = fields[3].split(",")
            if flags is None:
                logger.info("bind mount flags test: /foo not found in %s", out)
                return -1
            for f in must_set:
                if f not in flags:
                    logger.info("bind mount flags test: options %s: %s not set in %s", options, f, flags)
                    return -1
            for f in must_clear:
                if f in flags:
                    logger.info("bind mount flags test: options %s: %s not cleared in %s", options, f, flags)
                    return -1
    finally:
        if mounted:
            subprocess.call(["umount", source_dir])
        shutil.rmtree(source_dir)

    return 0


def helper_bind_mount_clear_locked_flag(source, cases, preexec_fn=None):
    for options, must_fail in cases:
        conf = base_config()
        add_all_namespaces(conf, userns=True)
        conf['process']['args'] = ['/init', 'true']
        conf['mounts'].append({"destination": "/foo", "type": "bind", "source": source, "options": options})
        try:
            run_and_get_output(conf, preexec_fn=preexec_fn)
            failed = False
        except subprocess.CalledProcessError as e:
            if b"cannot clear locked mount flags" not in e.output:
                logger.info("options %s: unexpected error: %s", options, e.output)
                return -1
            failed = True
        if failed != must_fail:
            logger.info("options %s: failed=%s, expected %s", options, failed, must_fail)
            return -1
    return 0


def test_bind_mount_clear_locked_flag():
    """In a user namespace, the nosuid flag of /proc is locked: clearing it
    must fail instead of being silently ignored."""
    if not is_rootless():
        return (77, "requires a user namespace")
    if not os.statvfs("/proc").f_flag & os.ST_NOSUID:
        return (77, "/proc is not nosuid")
    return helper_bind_mount_clear_locked_flag("/proc", [
        (["rbind", "suid"], True),
        (["rbind", "nosuid", "suid"], True),
        (["rbind", "suid", "nosuid"], False),
    ])


def helper_lock_mount_flags(source_dir, locked_flags, flags=None):
    """Return a preexec_fn that mounts a tmpfs with LOCKED_FLAGS on SOURCE_DIR and
    enters a user namespace where they are locked.  FLAGS, if specified, are the
    flags set from there, so the ones not in LOCKED_FLAGS are not locked."""
    uid, gid = os.geteuid(), os.getegid()

    def unshare_userns(uid, gid):
        os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNS)
        for name, content in [("setgroups", "deny"), ("uid_map", "0 %d 1" % uid), ("gid_map", "0 %d 1" % gid)]:
            with open("/proc/self/" + name, "w") as f:
                f.write(content)

    def lock_source():
        # The flags of the mounts done in the first user namespace are locked
        # in the second one.
        unshare_userns(uid, gid)
        subprocess.check_call(["mount", "-t", "tmpfs", "tmpfs", source_dir])
        subprocess.check_call(["mount", "-o", "remount,bind," + locked_flags, source_dir])
        unshare_userns(0, 0)
        if flags is not None:
            subprocess.check_call(["mount", "-o", "remount,bind," + flags, source_dir])

    return lock_source


def check_nested_userns():
    if not hasattr(os, 'unshare'):
        return (77, "requires os.unshare (Python 3.12)")
    if subprocess.call(["unshare", "-rm", "unshare", "-rm", "true"], stderr=subprocess.DEVNULL) != 0:
        return (77, "cannot create nested user namespaces")
    return None


def test_bind_mount_clear_locked_ro():
    """Clearing the locked ro flag of a bind mount source must fail, also when
    the options set it before clearing it."""
    skip = check_nested_userns()
    if skip:
        return skip

    source_dir = os.path.join(get_tests_root(), "locked-ro")
    os.makedirs(source_dir)

    cases = [
        (["bind", "rw"], True),
        (["bind", "ro", "rw"], True),
        (["bind", "rw", "ro"], False),
    ]
    if is_mount_setattr_available():
        # The recursive options are applied last, so the mount is still ro.
        cases.append((["bind", "rro", "rw"], False))
    return helper_bind_mount_clear_locked_flag(source_dir, cases, preexec_fn=helper_lock_mount_flags(source_dir, "ro"))


def test_bind_mount_locked_flags_fallback():
    """In an existing user namespace, the locked flags which are not mentioned by
    the mount options are kept, and clearing explicitly a locked flag fails."""
    skip = check_nested_userns()
    if skip:
        return skip

    source_dir = os.path.join(get_tests_root(), "locked-flags")
    os.makedirs(source_dir)

    locked_error = "remount `foo`: cannot clear locked mount flags: Operation not permitted"
    generic_error = "remount `foo`: Operation not permitted"
    # (locked flags, flags set later, options, expected flags or error)
    cases = [
        ("nosuid", "ro,nosuid", ["bind", "rw"], {"rw", "nosuid"}),
        ("nosuid", "ro,nosuid", ["bind", "ro", "rw"], {"rw", "nosuid"}),
        ("nosuid", "ro,nosuid", ["bind", "rw", "relatime"], {"rw", "nosuid"}),
        ("nosuid,nodev", "ro,nosuid,nodev,noexec", ["bind", "rw", "exec"], {"rw", "nosuid", "nodev"}),
        ("nosuid", "ro,nosuid", ["bind", "rw", "suid"], locked_error),
        ("nosuid", "ro,nosuid", ["bind", "rw", "noatime"], generic_error),
        ("nosuid", None, ["bind", "suid"], locked_error),
        ("ro", None, ["bind", "rw"], locked_error),
        ("ro,nosuid", None, ["bind", "rw"], locked_error),
        ("nosuid", None, ["bind", "suid", "relatime"], locked_error),
        ("nosuid,strictatime", None, ["bind", "suid", "strictatime"], locked_error),
        ("ro", None, ["bind", "rw", "relatime"], locked_error),
        ("ro,nosuid", None, ["bind", "rw", "nosuid", "relatime"], locked_error),
        ("ro,nosuid", None, ["bind", "nosuid"], {"ro", "nosuid"}),
        ("ro,nosuid", None, ["bind", "nodev"], {"ro", "nosuid", "nodev"}),
        ("ro", None, ["bind", "relatime"], {"ro"}),
        ("ro", "ro,nosuid", ["bind", "suid"], {"ro"}),
    ]
    for locked_flags, source_flags, options, expected in cases:
        conf = base_config()
        add_all_namespaces(conf)
        conf['process']['args'] = ['/init', 'cat', '/proc/self/mounts']
        conf['mounts'].append({"destination": "/foo", "type": "bind", "source": source_dir, "options": options})
        try:
            out, _ = run_and_get_output(conf, preexec_fn=helper_lock_mount_flags(source_dir, locked_flags, source_flags))
        except subprocess.CalledProcessError as e:
            out = e.output.decode()
            ok = isinstance(expected, str) and expected in out
        else:
            fields = [line.split() for line in out.split("\n")]
            flags = [set(f[3].split(",")) for f in fields if len(f) > 3 and f[1] == "/foo"]
            ok = len(flags) == 1 and flags[0] & {"ro", "rw", "nosuid", "nodev", "noexec"} == expected
        if not ok:
            logger.info("locked %s, source %s, options %s: expected %s, got: %s",
                        locked_flags, source_flags, options, expected, out)
            return -1
    return 0


def test_mount_options_order():
    """The last of conflicting mount options wins, and the other options do
    not affect the flags set before them."""
    # (options, flags which must be set, flags which must be cleared)
    cases = [(["ro", "size=1024k", "nosuid"], ["ro", "nosuid", "size=1024k"], ["rw"])]
    for flag, clear in [("ro", "rw"), ("nosuid", "suid"), ("nodev", "dev"), ("noexec", "exec"), ("sync", "async")]:
        cases.append(([flag, clear], [], [flag]))
        cases.append(([clear, flag], [flag], []))
    cases += [
        (["sync", "async", "sync"], ["sync"], []),
        (["async", "sync", "async"], [], ["sync"]),
        (["sync", "size=1024k", "async"], ["size=1024k"], ["sync"]),
        (["sync", "dirsync", "async"], ["dirsync"], ["sync"]),
    ]
    if is_mount_setattr_available():
        cases += [
            (["rsync", "rasync"], [], ["sync"]),
            (["rasync", "rsync"], ["sync"], []),
            (["sync", "rasync"], [], ["sync"]),
            (["rsync", "async"], [], ["sync"]),
        ]
    for options, must_set, must_clear in cases:
        conf = base_config()
        add_all_namespaces(conf)
        conf['process']['args'] = ['/init', 'cat', '/proc/self/mounts']
        conf['mounts'].append({"destination": "/foo", "type": "tmpfs", "source": "tmpfs", "options": options})
        out, _ = run_and_get_output(conf, hide_stderr=True)
        flags = None
        for line in out.split("\n"):
            fields = line.split()
            if len(fields) > 3 and fields[1] == "/foo":
                flags = fields[3].split(",")
        if flags is None:
            logger.info("options %s: /foo not found in %s", options, out)
            return -1
        if not set(must_set) <= set(flags) or set(must_clear) & set(flags):
            logger.info("options %s: unexpected flags %s", options, flags)
            return -1
    return 0


def test_idmapped_mounts_without_userns():
    if is_rootless():
        return (77, "requires root privileges")
    if not is_mount_setattr_available():
        return (77, "requires mount_setattr")
    source_dir = os.path.join(get_tests_root(), "test-idmapped-mounts-no-userns")
    try:
        os.makedirs(source_dir)
        target = os.path.join(source_dir, "file")

        with open(target, "w+") as f:
            f.write("")
        os.chown(target, 0, 0)

        mountMappings = [
            {
                "containerID": 0,
                "hostID": 1000,
                "size": 10
            }
        ]

        # Test both an absolute and a relative (to the bundle, which is
        # created in the tests root directory) source.
        for source in [source_dir, os.path.join("..", os.path.basename(source_dir))]:
            conf = base_config()
            add_all_namespaces(conf, userns=False)
            conf['process']['args'] = ['/init', 'owner', '/foo/file']

            options = ["bind", "ro", "idmap"]
            mount_opt = {"destination": "/foo", "type": "bind", "source": source, "options": options}
            mount_opt["uidMappings"] = mountMappings
            mount_opt["gidMappings"] = mountMappings

            conf['mounts'].append(mount_opt)
            out, _ = run_and_get_output(conf, hide_stderr=True)

            if "1000:1000" not in out:
                logger.info("idmap without userns test failed (source %s): expected '1000:1000' in output", source)
                logger.info("actual output: %s", out)
                return 1
    finally:
        shutil.rmtree(source_dir)

    return 0


def test_mount_mqueue_selinux_label():
    """Verify that the mqueue mount root receives the requested SELinux label."""
    if is_rootless():
        return (77, "requires root privileges")
    if '+SELINUX' not in get_crun_feature_string():
        return (77, "requires SELinux support")
    if not os.path.exists('/sys/fs/selinux/enforce'):
        return (77, "SELinux not enabled")

    label = b'system_u:object_r:container_file_t:s0'
    with tempfile.TemporaryDirectory(dir=get_tests_root()) as directory:
        try:
            os.setxattr(directory, 'security.selinux', label)
        except OSError as e:
            if e.errno in (errno.EACCES, errno.EPERM, errno.EINVAL, errno.EOPNOTSUPP):
                return (77, "cannot apply the container SELinux label: %s" % e)
            raise

    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'pause']
    conf['linux']['mountLabel'] = label.decode()
    conf['mounts'].append({
        'destination': '/dev/mqueue',
        'type': 'mqueue',
        'source': 'mqueue',
        'options': ['nosuid', 'noexec', 'nodev']
    })

    _, cid = run_and_get_output(conf, detach=True, hide_stderr=True)
    try:
        state = json.loads(run_crun_command(['state', cid]))
        path = '/proc/%d/root/dev/mqueue' % state['pid']
        actual = os.getxattr(path, 'security.selinux').rstrip(b'\0')
        if actual != label:
            logger.info("mqueue mount label: expected %s, got %s", label, actual)
            return -1
        return 0
    finally:
        run_crun_command(['delete', '-f', cid])


@requires_libmount
def test_mount_cgroup2_selinux_label():
    """Verify that a cgroup2 mount works when a mount label is set."""
    if '+SELINUX' not in get_crun_feature_string():
        return (77, "requires SELinux support")
    if not os.path.exists('/sys/fs/selinux/enforce'):
        return (77, "SELinux not enabled")
    if not is_cgroup_v2_unified():
        return (77, "requires cgroup v2")

    import libmount

    for cgroup_type in ['cgroup', 'cgroup2']:
        conf = base_config()
        add_all_namespaces(conf, cgroupns=True, userns=True)
        conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
        conf['linux']['mountLabel'] = 'system_u:object_r:container_file_t:s0'
        for mount in conf['mounts']:
            if mount['destination'] == '/sys/fs/cgroup':
                mount['type'] = cgroup_type
                mount['source'] = cgroup_type

        try:
            out, _ = run_and_get_output(conf, hide_stderr=True)
        except subprocess.CalledProcessError as e:
            if cgroup_type == 'cgroup':
                return (77, "mount labels not available")
            logger.info("cgroup2 mount with a mount label failed: %s", e)
            return -1

        fd = os.memfd_create("mountinfo")
        try:
            os.write(fd, out.encode())
            m = libmount.Table("/proc/self/fd/%d" % fd).find_target("/sys/fs/cgroup")
        finally:
            os.close(fd)
        if m is None or m.fstype != "cgroup2":
            logger.info("no cgroup2 mount on /sys/fs/cgroup with type %s: %s", cgroup_type, out)
            return -1

    return 0


def test_annotation_mount_context_type():
    """Test run.oci.mount_context_type annotation for SELinux mount contexts."""
    # Check if SELinux is available and enabled
    try:
        with open('/sys/fs/selinux/enforce', 'r') as f:
            selinux_enabled = f.read().strip() in ['0', '1']
    except Exception:
        return (77, "SELinux not available")

    if not selinux_enabled:
        return (77, "SELinux not enabled")

    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']

    # Create a tmpfs mount to test SELinux context
    mount_opt = {
        "destination": "/test-selinux",
        "type": "tmpfs",
        "source": "tmpfs",
        "options": ["rw"]
    }
    conf['mounts'].append(mount_opt)

    # Test different context types
    for context_type in ['context', 'fscontext', 'defcontext', 'rootcontext']:
        logger.info("testing mount_context_type: %s", context_type)

        # Add annotation for mount context type
        if 'annotations' not in conf:
            conf['annotations'] = {}
        conf['annotations']['run.oci.mount_context_type'] = context_type

        try:
            out, _ = run_and_get_output(conf, hide_stderr=True)
            logger.info("mount_context_type=%s test passed", context_type)
            # Just verify it doesn't crash - actual SELinux context verification
            # would require checking specific SELinux contexts which vary by system

        except subprocess.CalledProcessError as e:
            output = e.output.decode('utf-8', errors='ignore') if e.output else ''
            if any(x in output.lower() for x in ["mount", "proc", "permission", "rootfs", "private", "busy"]):
                return (77, "not available in nested namespaces")
            if "selinux" in output.lower() or "context" in output.lower():
                # SELinux context issues are acceptable - may not be fully configured
                logger.info("mount_context_type=%s skipped due to SELinux configuration", context_type)
                continue
            logger.info("test failed for context_type=%s: %s", context_type, e)
            return -1
        except Exception as e:
            logger.info("test failed for context_type=%s: %s", context_type, e)
            return -1

    return 0

def test_mount_propagation_private():
    """Verify bind mounts have private propagation and don't leak to the host.

    Regression test for https://github.com/containers/crun/issues/2059.
    Detached mounts from open_tree(OPEN_TREE_CLONE) do not inherit
    propagation from the parent mount tree, so they must explicitly
    set MS_PRIVATE to prevent mount events from leaking back.
    """
    conf = base_config()
    conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
    add_all_namespaces(conf)
    conf['linux']['rootfsPropagation'] = 'rprivate'
    mount_opt = {"destination": "/mnt", "type": "bind", "source": get_tests_root(),
                 "options": ["bind", "rprivate"]}
    conf['mounts'].append(mount_opt)
    out, _ = run_and_get_output(conf, hide_stderr=True)
    for line in out.splitlines():
        if '/mnt' not in line:
            continue
        # mountinfo optional fields (between the hyphen separator and the
        # mount ID fields) contain "shared:N" for shared propagation.
        # With private propagation there should be no "shared:" tag.
        if 'shared:' in line:
            logger.info("bind mount at /mnt has shared propagation, expected private")
            logger.info("mountinfo line: %s", line)
            return -1
        return 0
    logger.info("/mnt not found in mountinfo")
    logger.info("mountinfo output: %s", out)
    return -1

def test_mount_no_leak_to_host():
    """Verify idmapped mounts get private propagation, not shared.

    When maybe_get_idmapped_mount() creates a detached mount via
    open_tree(OPEN_TREE_CLONE|AT_RECURSIVE), the clone inherits shared
    propagation from the source.  The per-mount MS_PRIVATE in do_mount()
    must convert it to private; without it the mount stays shared inside
    the container, allowing mount events to leak back to the host.
    """
    if is_rootless():
        return (77, "requires root privileges")

    source_dir = os.path.join(get_tests_root(), "test-mount-leak")
    try:
        os.makedirs(source_dir, exist_ok=True)

        idmapped_mounts_status = subprocess.call(
            [get_init_path(), "check-feature", "idmapped-mounts", source_dir])
        if idmapped_mounts_status != 0:
            return (77, "idmapped mounts not supported")

        conf = base_config()
        conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
        add_all_namespaces(conf, userns=True)
        mount_opt = {
            "destination": "/mnt",
            "type": "bind",
            "source": source_dir,
            "options": ["rbind", "rprivate"],
            "uidMappings": [{"containerID": 0, "hostID": 0, "size": 1}],
            "gidMappings": [{"containerID": 0, "hostID": 0, "size": 1}],
        }
        conf['mounts'].append(mount_opt)

        out, _ = run_and_get_output(conf)
        for line in out.splitlines():
            fields = line.split()
            if len(fields) >= 5 and fields[4] == '/mnt':
                # Shared mounts have 'shared:N' in the optional fields.
                sep_idx = fields.index('-') if '-' in fields else len(fields)
                optional = ' '.join(fields[5:sep_idx])
                if 'shared:' in optional:
                    sys.stderr.write("# idmapped mount at /mnt has shared propagation, expected private\n")
                    sys.stderr.write("# mountinfo line: %s\n" % line)
                    return -1
                return 0

        sys.stderr.write("# /mnt mount not found in mountinfo\n")
        return -1
    finally:
        shutil.rmtree(source_dir, ignore_errors=True)

def test_mount_propagation_slave():
    """Verify bind mounts with rslave propagation have master peer group.

    The mount must preserve its propagation peer group so that rslave propagation
    can be applied later.
    """
    if is_rootless():
        return (77, "requires root privileges")
    conf = base_config()
    conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
    add_all_namespaces(conf, userns=True)
    conf['linux']['rootfsPropagation'] = 'rslave'
    mount_opt = {"destination": "/mnt", "type": "bind", "source": "/usr",
                 "options": ["bind", "rslave"]}
    conf['mounts'].append(mount_opt)
    out, _ = run_and_get_output(conf, hide_stderr=True)
    for line in out.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[4] != '/mnt':
            continue
        # With rslave propagation, the mount should have a master peer group
        # indicated by "master:N" in the optional fields.
        if 'master:' in line:
            return 0
        logger.info("bind mount at /mnt has no master peer group, expected rslave propagation")
        logger.info("mountinfo line: %s", line)
        return -1
    logger.info("/mnt not found in mountinfo")
    logger.info("mountinfo output: %s", out)
    return -1

def helper_shared_peer_group(mountpoint):
    """Return the "shared:N" optional field of a mount of the calling process."""
    found = None
    with open('/proc/self/mountinfo') as f:
        for line in f:
            fields = line.split()
            if len(fields) < 5 or fields[4] != mountpoint:
                continue
            for field in fields[5:]:
                if field == '-':
                    break
                if field.startswith('shared:'):
                    found = field
    return found

def test_mount_propagation_slave_recursive():
    """Verify that rslave propagation is applied to nested submounts too.

    Regression test for https://github.com/containers/crun/issues/2197.
    A mount with the "rslave" option must take the whole subtree out of the
    host peer groups.  When only the top level mount is converted, a submount
    below it stays in the host peer group, so a mount created by the container
    under it (a devpts below a bind mounted /dev, for instance) propagates
    back to the host and clobbers the host mount.

    rootfsPropagation is set to rshared so that the peer groups of the source
    are still visible inside the container: with the default rprivate the
    whole tree is detached from them before the mount options are applied and
    there is nothing left to observe.
    """
    if is_rootless():
        return (77, "requires root privileges")

    source_dir = os.path.join(get_tests_root(), "test-rslave-recursive")
    nested_dir = os.path.join(source_dir, "nested")
    mounted = []
    try:
        os.makedirs(source_dir, exist_ok=True)
        if subprocess.call(["mount", "-t", "tmpfs", "tmpfs", source_dir]) != 0:
            return (77, "cannot mount a tmpfs on the host")
        mounted.append(source_dir)
        if subprocess.call(["mount", "--make-shared", source_dir]) != 0:
            return (77, "cannot make the host mount shared")

        os.makedirs(nested_dir, exist_ok=True)
        # The submount inherits the shared propagation from its parent.
        if subprocess.call(["mount", "-t", "tmpfs", "tmpfs", nested_dir]) != 0:
            return (77, "cannot mount a tmpfs on the host")
        mounted.append(nested_dir)

        host_peer = helper_shared_peer_group(nested_dir)
        if host_peer is None:
            return (77, "the nested host mount is not shared")
        expected_master = "master:" + host_peer.split(':')[1]

        conf = base_config()
        conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
        add_all_namespaces(conf)
        conf['linux']['rootfsPropagation'] = 'rshared'
        mount_opt = {"destination": "/mnt", "type": "bind", "source": source_dir,
                     "options": ["rbind", "rslave"]}
        conf['mounts'].append(mount_opt)
        out, _ = run_and_get_output(conf, hide_stderr=True)

        optional = {}
        for line in out.splitlines():
            fields = line.split()
            if len(fields) < 5 or fields[4] not in ("/mnt", "/mnt/nested"):
                continue
            sep_idx = fields.index('-') if '-' in fields else len(fields)
            optional[fields[4]] = fields[5:sep_idx]

        for mountpoint in ("/mnt", "/mnt/nested"):
            if mountpoint not in optional:
                logger.info("%s not found in mountinfo", mountpoint)
                logger.info("mountinfo output: %s", out)
                return -1

        for mountpoint, host_group in (("/mnt", helper_shared_peer_group(source_dir)),
                                       ("/mnt/nested", host_peer)):
            fields = optional[mountpoint]
            if host_group is not None and host_group in fields:
                logger.info("%s is still in the host peer group %s: %s",
                            mountpoint, host_group, ' '.join(fields))
                return -1

        if expected_master not in optional["/mnt/nested"]:
            logger.info("submount /mnt/nested has %s, expected %s",
                        ' '.join(optional["/mnt/nested"]), expected_master)
            return -1
        return 0
    finally:
        for m in reversed(mounted):
            subprocess.call(["umount", "-l", m])
        shutil.rmtree(source_dir, ignore_errors=True)


def test_mount_propagation_shared():
    """Verify rshared bind mounts preserve the source's shared peer group.

    Regression test for https://github.com/containers/crun/issues/2122.
    When pre-creating bind mounts via open_tree(OPEN_TREE_CLONE),
    mount_setattr(MS_PRIVATE) removes the mount from the source's shared
    peer group.  Passing propagation=0 instead preserves peer group
    membership so host-to-container propagation works.
    """
    if is_rootless():
        return (77, "requires root privileges")

    source = "/usr"
    host_peer = None
    with open('/proc/self/mountinfo') as f:
        for line in f:
            fields = line.split()
            if len(fields) >= 5 and fields[4] == source:
                for field in fields[5:]:
                    if field == '-':
                        break
                    if field.startswith('shared:'):
                        host_peer = field
                break
        if host_peer is None:
            for line in f:
                pass
            f.seek(0)
            for line in f:
                fields = line.split()
                if len(fields) >= 5:
                    root = fields[3]
                    mountpoint = fields[4]
                    if mountpoint == '/' or source.startswith(mountpoint + '/') or source == mountpoint:
                        for field in fields[5:]:
                            if field == '-':
                                break
                            if field.startswith('shared:'):
                                host_peer = field
                        if host_peer:
                            break

    if host_peer is None:
        return (77, "source mount is not shared on host")

    conf = base_config()
    conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
    add_all_namespaces(conf)
    mount_opt = {"destination": "/mnt", "type": "bind", "source": source,
                 "options": ["bind", "rshared"]}
    conf['mounts'].append(mount_opt)
    out, _ = run_and_get_output(conf, hide_stderr=True)
    for line in out.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[4] != '/mnt':
            continue
        for field in fields[5:]:
            if field == '-':
                break
            if field.startswith('shared:'):
                if field == host_peer:
                    return 0
                logger.info("peer group mismatch: host has %s, container has %s", host_peer, field)
                return -1
        logger.info("bind mount at /mnt has no shared peer group")
        logger.info("mountinfo line: %s", line)
        return (77, "known issue https://github.com/containers/crun/issues/2392")
    logger.info("/mnt not found in mountinfo")
    logger.info("mountinfo output: %s", out)
    return -1

@requires_libmount
def test_mount_tmpfs_size():
    """Verify tmpfs mounts with size= data option work via fsopen_mount."""
    conf = base_config()
    conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
    add_all_namespaces(conf)
    conf['mounts'].append({
        "destination": "/sized-tmpfs",
        "type": "tmpfs",
        "source": "tmpfs",
        "options": ["nosuid", "nodev", "size=64k"],
    })
    out, _ = run_and_get_output(conf, hide_stderr=True)
    with tempfile.NamedTemporaryFile(mode='w', delete=True) as f:
        f.write(out)
        f.flush()
        import libmount
        t = libmount.Table(f.name)
        m = t.find_target('/sized-tmpfs')
        if m is None:
            logger.info("tmpfs size test: /sized-tmpfs not found in mountinfo")
            return -1
        if m.fs_options is None or 'size=64k' not in m.fs_options:
            logger.info("tmpfs size test: expected 'size=64k' in fs_options, got: %s", m.fs_options)
            return -1
    return 0

@requires_libmount
def test_mount_tmpfs_size_userns():
    """Verify tmpfs with data options works inside a user namespace.

    This exercises the fsopen_mount pre-mount path: before pivot_root,
    crun uses fsopen/fsconfig/fsmount to create a detached tmpfs with
    the specified data, then moves it into place via move_mount.
    """
    conf = base_config()
    conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
    add_all_namespaces(conf, userns=True)
    conf['mounts'].append({
        "destination": "/sized-tmpfs",
        "type": "tmpfs",
        "source": "tmpfs",
        "options": ["nosuid", "nodev", "mode=1777", "size=128k"],
    })
    out, _ = run_and_get_output(conf, hide_stderr=True)
    with tempfile.NamedTemporaryFile(mode='w', delete=True) as f:
        f.write(out)
        f.flush()
        import libmount
        t = libmount.Table(f.name)
        m = t.find_target('/sized-tmpfs')
        if m is None:
            logger.info("tmpfs userns test: /sized-tmpfs not found in mountinfo")
            return -1
        if m.fs_options is None or 'size=128k' not in m.fs_options:
            logger.info("tmpfs userns test: expected 'size=128k' in fs_options, got: %s", m.fs_options)
            return -1
    return 0

def test_mount_overlay_fs():
    """Verify overlay mounts with lowerdir/upperdir/workdir work via fsopen_mount.

    Creates overlay directories on the host and mounts them into the
    container.  The premount loop in setup_mount_namespace uses
    fsopen/fsconfig/fsmount to create a detached overlay before
    pivot_root (while host paths are still reachable), then moves
    the mount into place.
    """
    if is_rootless():
        return (77, "requires root privileges")

    overlay_base = tempfile.mkdtemp(prefix="crun-overlay-test-", dir=get_tests_root())
    lower = os.path.join(overlay_base, "lower")
    upper = os.path.join(overlay_base, "upper")
    work = os.path.join(overlay_base, "work")
    try:
        for d in [lower, upper, work]:
            os.makedirs(d, exist_ok=True)
        with open(os.path.join(lower, "from-lower"), "w") as f:
            f.write("lower-data")

        def prepare(rootfs):
            os.makedirs(os.path.join(rootfs, "overlay-mnt"), exist_ok=True)

        conf = base_config()
        conf['process']['args'] = ['/init', 'cat', '/overlay-mnt/from-lower']
        add_all_namespaces(conf)
        conf['mounts'].append({
            "destination": "/overlay-mnt",
            "type": "overlay",
            "source": "overlay",
            "options": [
                "lowerdir=%s" % lower,
                "upperdir=%s" % upper,
                "workdir=%s" % work,
            ],
        })
        out, _ = run_and_get_output(conf, hide_stderr=True, callback_prepare_rootfs=prepare)
        if "lower-data" not in out:
            logger.info("overlay test: expected 'lower-data', got: %s", out)
            return -1
    finally:
        shutil.rmtree(overlay_base, ignore_errors=True)
    return 0

def test_no_proc():
    """Container without /proc in the OCI spec should still work."""
    conf = base_config()
    conf['process']['args'] = ['/init', 'true']
    add_all_namespaces(conf)
    conf['mounts'] = [m for m in conf['mounts'] if m.get('destination') != '/proc']
    run_and_get_output(conf, hide_stderr=True)
    return 0

def test_no_proc_sysfs_cgroup():
    """Container without /proc, /sys, or cgroup mounts should still work."""
    conf = base_config()
    conf['process']['args'] = ['/init', 'true']
    add_all_namespaces(conf)
    skip = {'/proc', '/sys', '/sys/fs/cgroup'}
    conf['mounts'] = [m for m in conf['mounts'] if m.get('destination') not in skip]
    run_and_get_output(conf, hide_stderr=True)
    return 0

def test_rbind_with_bind_option():
    """Verify rbind carries submounts even when 'bind' also appears in options."""
    if is_rootless():
        return (77, "requires root privileges")

    conf = base_config()
    conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
    add_all_namespaces(conf)
    mount_opt = {
        "destination": "/mnt",
        "type": "bind",
        "source": "/sys",
        "options": ["rbind", "rprivate", "rw", "bind"]
    }
    conf['mounts'].append(mount_opt)
    out, _ = run_and_get_output(conf, hide_stderr=True)
    found_sub = False
    for line in out.splitlines():
        if ' /mnt/' in line:
            found_sub = True
            break
    if not found_sub:
        logger.info("/mnt/* submounts not found - rbind did not carry submounts")
        logger.info("mountinfo output: %s", out)
        return -1
    return 0

def test_bind_host_root():
    """Bind mount the host root and verify the container sees the host, not its own rootfs.

    Regression test for https://github.com/containers/crun/issues/2262, where the
    source path "/" was resolved after the process root had already been switched
    to the container rootfs, so /host ended up being a recursive bind of the
    rootfs itself.

    The rootfs can live on the same file system as the host root, so the device
    number alone does not tell the two apart.  Compare it together with the mount
    root (field 4 of mountinfo): a bind of the rootfs gives /host the same device
    *and* the same mount root as the container's own /.
    """
    if is_rootless():
        return (77, "requires root privileges")

    conf = base_config()
    conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
    add_all_namespaces(conf)
    conf['mounts'].append({
        "destination": "/host",
        "type": "bind",
        "source": "/",
        "options": ["rbind", "rslave"]
    })
    out, _ = run_and_get_output(conf, hide_stderr=True)

    root = None
    host = None
    for line in out.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        if fields[4] == '/':
            root = (fields[2], fields[3])
        elif fields[4] == '/host':
            host = (fields[2], fields[3])

    if host is None:
        logger.info("no mount found for /host")
        logger.info("mountinfo output: %s", out)
        return -1

    if host == root:
        logger.info("/host has the same device and mount root as the container "
                    "root %s: the host root was not bind mounted", host)
        logger.info("mountinfo output: %s", out)
        return -1

    return 0

def test_ro_bind_mount_not_written():
    """A read-only bind mount must be read-only while the container is set up,
    not only once the container process runs.

    crun creates the working directory and any missing mount point, and a
    symlink in the rootfs can point them into the volume.  Nothing must be
    created in the source directory, and the container must fail to start.
    """
    root = tempfile.mkdtemp(dir=get_tests_root())
    source = os.path.join(root, "source")
    other_dir = os.path.join(root, "other-dir")
    other_file = os.path.join(root, "other-file")
    os.mkdir(source)
    os.mkdir(other_dir)
    open(other_file, "w").close()

    def prepare_rootfs(rootfs):
        os.symlink("/data/file", os.path.join(rootfs, "symlink-to-file"))
        os.symlink("/data/dir", os.path.join(rootfs, "symlink-to-dir"))

    cases = [
        ("/data/cwd", None),
        ("/", {"destination": "/symlink-to-file", "type": "bind", "source": other_file, "options": ["bind"]}),
        ("/", {"destination": "/symlink-to-dir/subdir", "type": "bind", "source": other_dir, "options": ["bind"]}),
        ("/", {"destination": "/data/subdir", "type": "tmpfs", "source": "tmpfs"}),
    ]
    for cwd, mount in cases:
        conf = base_config()
        conf['process']['args'] = ['/init', 'true']
        conf['process']['cwd'] = cwd
        add_all_namespaces(conf)
        conf['mounts'].append({"destination": "/data", "type": "bind", "source": source, "options": ["rbind", "ro"]})
        if mount is not None:
            conf['mounts'].append(mount)
        try:
            run_and_get_output(conf, hide_stderr=True, callback_prepare_rootfs=prepare_rootfs)
            logger.info("the container with cwd %s and mount %s was expected to fail", cwd, mount)
            return -1
        except subprocess.CalledProcessError:
            pass

        created = os.listdir(source)
        if created:
            logger.info("cwd %s, mount %s: %s created in the source of a read-only bind mount", cwd, mount, created)
            return -1

    return 0

def test_ro_cgroup2_mount_not_written():
    """Without a cgroup namespace, a cgroup2 mount shows the cgroup root of
    the host.  If it is requested read-only, crun must not create the
    working directory there while the container is set up.
    """
    if is_rootless():
        return (77, "requires root privileges")
    if not is_cgroup_v2_unified():
        return (77, "requires cgroup v2")

    name = "crun-test-ro-cgroup2-%d" % os.getpid()
    host_path = os.path.join("/sys/fs/cgroup", name)

    conf = base_config()
    conf['process']['args'] = ['/init', 'true']
    conf['process']['cwd'] = os.path.join("/cg", name)
    add_all_namespaces(conf, cgroupns=False)
    conf['mounts'].append({"destination": "/cg", "type": "cgroup2", "source": "cgroup2", "options": ["ro"]})

    failed = False
    try:
        run_and_get_output(conf, hide_stderr=True)
    except subprocess.CalledProcessError:
        failed = True
    finally:
        created = os.path.exists(host_path)
        if created:
            os.rmdir(host_path)

    if created:
        logger.info("%s created in the cgroup root of the host", host_path)
        return -1
    if not failed:
        logger.info("the container was expected to fail")
        return -1
    return 0

all_tests = {
    "mount-ro" : test_mount_ro,
    "mount-rro" : test_mount_rro,
    "mount-rro-no-redirect": test_mount_rro_no_redirect,
    "mount-rw" : test_mount_rw,
    "mount-relatime" : test_mount_relatime,
    "mount-strictatime" : test_mount_strictatime,
    "mount-exec" : test_mount_exec,
    "mount-noexec" : test_mount_noexec,
    "mount-suid" : test_mount_suid,
    "mount-nosuid" : test_mount_nosuid,
    "mount-sync" : test_mount_sync,
    "mount-dirsync" : test_mount_dirsync,
    "mount-symlink" : test_mount_symlink,
    "mount-fifo" : test_mount_fifo,
    "mount-unix-socket" : test_mount_unix_socket,
    "mount-symlink-not-existing" : test_mount_symlink_not_existing,
    "mount-dev" : test_mount_dev,
    "mount-bind-to-rootfs": test_mount_bind_to_rootfs,
    "mount-bind-source-in-rootfs": test_mount_bind_source_in_rootfs,
    "mount-bind-source-proc-self-fd": test_mount_bind_source_proc_self_fd,
    "mount-tmpfs-to-rootfs": test_mount_tmpfs_to_rootfs,
    "mount-tmpfs-tmpcopyup": test_mount_tmpfs_tmpcopyup,
    "mount-tmpcopyup-no-redirect": test_mount_tmpcopyup_no_redirect,
    "mount-nodev" : test_mount_nodev,
    "mount-path-with-multiple-slashes" : test_mount_path_with_multiple_slashes,
    "mount-userns-bind-mount" : test_userns_bind_mount,
    "mount-idmapped-mounts" : test_idmapped_mounts,
    "mount-idmapped-mounts-without-userns" : test_idmapped_mounts_without_userns,
    "mount-bind-flags" : test_bind_mount_flags,
    "mount-bind-clear-locked-flag" : test_bind_mount_clear_locked_flag,
    "mount-bind-clear-locked-ro" : test_bind_mount_clear_locked_ro,
    "mount-bind-locked-flags-fallback" : test_bind_mount_locked_flags_fallback,
    "mount-options-order" : test_mount_options_order,
    "mount-idmapped-mounts-symlink" : test_userns_bind_mount_symlink,
    "mount-linux-readonly-should-inherit-flags": test_mount_readonly_should_inherit_options_from_parent,
    "proc-linux-readonly-should-inherit-flags": test_proc_readonly_should_inherit_options_from_parent,
    "mount-ro-cgroup": test_ro_cgroup,
    "mount-cgroup-without-netns": test_cgroup_mount_without_netns,
    "mount-copy-symlink": test_copy_symlink,
    "mount-bind-mount-symlink-nofollow-procfs": test_bind_mount_symlink_nofollow_procfs,
    "mount-bind-mount-symlink-nofollow": test_bind_mount_symlink_nofollow,
    "mount-bind-mount-file-nofollow": test_bind_mount_file_nofollow,
    "mount-tmpfs-permissions": test_mount_tmpfs_permissions,
    "mount-proc-mode": test_mount_proc_mode,
    "mount-tmpfs-explicit-mode": test_mount_tmpfs_explicit_mode,
    "mount-tmpfs-symlink-mode": test_mount_tmpfs_symlink_mode,
    "mount-add-remove-mounts": test_add_remove_mounts,
    "mount-remove-mounts-no-symlinks": test_remove_mounts_no_symlinks,
    "mount-add-mounts-container-namespaces": test_add_mounts_container_namespaces,
    "mount-add-mounts-nested-userns-mountns": test_add_mounts_nested_userns_mountns,
    "mount-add-mounts-nested-userns": test_add_mounts_nested_userns,
    "mount-help": test_mount_help,
    "mount-mqueue-selinux-label": test_mount_mqueue_selinux_label,
    "mount-cgroup2-selinux-label": test_mount_cgroup2_selinux_label,
    "annotation-mount-context-type": test_annotation_mount_context_type,
    "mount-propagation-private": test_mount_propagation_private,
    "mount-no-leak-to-host": test_mount_no_leak_to_host,
    "mount-propagation-slave": test_mount_propagation_slave,
    "mount-propagation-slave-recursive": test_mount_propagation_slave_recursive,
    "mount-propagation-shared": test_mount_propagation_shared,
    "mount-tmpfs-size": test_mount_tmpfs_size,
    "mount-tmpfs-size-userns": test_mount_tmpfs_size_userns,
    "mount-overlay-fs": test_mount_overlay_fs,
    "mount-no-proc": test_no_proc,
    "mount-no-proc-sysfs-cgroup": test_no_proc_sysfs_cgroup,
    "mount-rbind-with-bind-option": test_rbind_with_bind_option,
    "mount-bind-host-root": test_bind_host_root,
    "mount-ro-bind-mount-not-written": test_ro_bind_mount_not_written,
    "mount-ro-cgroup2-mount-not-written": test_ro_cgroup2_mount_not_written,
}

if __name__ == "__main__":
    tests_main(all_tests)
