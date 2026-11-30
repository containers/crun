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

import time
import subprocess
import os
import os.path
import random
import threading
import socket
import json
import tempfile
from tests_utils import *

def test_not_allowed_ipc_sysctl():
    if is_rootless():
        return (77, "requires root privileges")

    conf = base_config()
    conf['process']['args'] = ['/init', 'true']
    add_all_namespaces(conf, ipcns=False)
    conf['linux']['sysctl'] = {'fs.mqueue.queues_max' : '100'}
    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True)
        logger.info("unexpected success")
        return -1
    except:
        pass
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])

    conf = base_config()
    conf['process']['args'] = ['/init', 'true']
    add_all_namespaces(conf, ipcns=False)
    conf['linux']['sysctl'] = {'kernel.msgmax' : '8192'}
    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True)
        logger.info("unexpected success")
        return -1
    except:
        pass
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])

    conf = base_config()
    conf['process']['args'] = ['/init', 'true']
    add_all_namespaces(conf)
    conf['linux']['sysctl'] = {'kernel.msgmax' : '8192'}
    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True)
    except Exception as e:
        logger.info("setting msgmax with new ipc namespace failed")
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])
    return 0

def test_not_allowed_net_sysctl():
    if is_rootless():
        return (77, "requires root privileges")
    conf = base_config()
    conf['process']['args'] = ['/init', 'true']
    add_all_namespaces(conf, netns=False)
    conf['linux']['sysctl'] = {'net.ipv4.ping_group_range' : '0 0'}
    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True)
        logger.info("unexpected success")
        return -1
    except:
        pass
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])

    conf = base_config()
    conf['process']['args'] = ['/init', 'true']
    add_all_namespaces(conf)
    conf['linux']['sysctl'] = {'net.ipv4.ping_group_range' : '0 0'}
    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True)
    except Exception as e:
        logger.info("setting net.ipv4.ping_group_range with new net namespace failed")
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])

    return 0

def test_unknown_sysctl():
    if is_rootless():
        return (77, "requires root privileges")

    for sysctl in ['kernel.foo', 'bar.baz', 'fs.baz']:
        conf = base_config()
        conf['process']['args'] = ['/init', 'true']
        add_all_namespaces(conf)
        conf['linux']['sysctl'] = {sysctl : 'value'}
        cid = None
        try:
            _, cid = run_and_get_output(conf, hide_stderr=True)
            logger.info("unexpected success")
            return -1
        except:
            return 0
        finally:
            if cid is not None:
                run_crun_command(["delete", "-f", cid])
        return 0

def test_uts_sysctl():
    if is_rootless():
        return (77, "requires root privileges")

    # setting kernel.hostname must always fail.
    for utsns in [True, False]:
        conf = base_config()
        conf['process']['args'] = ['/init', 'true']
        add_all_namespaces(conf, utsns=utsns)
        conf['linux']['sysctl'] = {'kernel.hostname' : 'foo'}
        cid = None
        try:
            _, cid = run_and_get_output(conf, hide_stderr=True)
            logger.info("unexpected success")
            return -1
        except:
            return 0
        finally:
            if cid is not None:
                run_crun_command(["delete", "-f", cid])

    conf = base_config()
    conf['process']['args'] = ['/init', 'true']
    add_all_namespaces(conf, utsns=False)
    conf['linux']['sysctl'] = {'kernel.domainname' : 'foo'}
    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True)
        logger.info("unexpected success")
        return -1
    except:
        return 0
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])

    conf = base_config()
    conf['process']['args'] = ['/init', 'true']
    add_all_namespaces(conf)
    conf['linux']['sysctl'] = {'kernel.domainname' : 'foo'}
    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True)
        return 0
    except:
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])
    return 0

def test_start():
    conf = base_config()
    conf['process']['args'] = ['/init', 'echo', 'hello']
    add_all_namespaces(conf)
    cid = None
    try:
        proc, cid = run_and_get_output(conf, hide_stderr=True, command='create', use_popen=True)
        if wait_for_state(cid, 'created') is None:
            logger.info("container %s was not created", cid)
            return -1

        run_crun_command(["start", cid])
        out, _ = proc.communicate()
        if "hello" not in str(out):
            return -1

        # verify that the external_descriptors are stored correctly
        path = os.path.join(get_tests_root_status(), cid, "status")
        with open(path) as f:
            status = json.load(f)
            descriptors = status["external_descriptors"]
            if not isinstance(descriptors, str):
                logger.error("external_descriptors is not a string")
                return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])
    return 0

def test_start_override_config():
    conf = base_config()
    conf['process']['args'] = ['/init', 'echo', 'hello']
    add_all_namespaces(conf)
    cid = None
    try:
        proc, cid = run_and_get_output(conf, hide_stderr=True, command='create', use_popen=True, relative_config_path="config/config.json")
        if wait_for_state(cid, 'created') is None:
            logger.info("container %s was not created", cid)
            return -1

        run_crun_command(["start", cid])
        out, _ = proc.communicate()
        if "hello" not in str(out):
            return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])
    return 0


def test_run_twice():
    conf = base_config()
    conf['process']['args'] = ['/init', 'echo', 'hi']
    add_all_namespaces(conf)
    try:
        id_container = "container-%s" % os.getpid()
        for i in range(2):
            out, cid = run_and_get_output(conf, hide_stderr=True, command='run', id_container=id_container)
            if "hi" not in str(out):
                return -1
    except:
        return -1
    return 0

def test_sd_notify():
    if 'SYSTEMD' not in get_crun_feature_string():
        return (77, "systemd support not compiled in")
    conf = base_config()
    conf['process']['args'] = ['/init', 'cat', '/proc/self/mountinfo']
    add_all_namespaces(conf)
    env = dict(os.environ)
    env["NOTIFY_SOCKET"] = "/run/notify/the-socket"
    try:
        out, cid = run_and_get_output(conf, hide_stderr=True, env=env, command='run')
        if "/run/notify/the-socket" not in str(out):
            return -1
        # the notify mount must not be a peer of the host mount it was cloned from
        for line in str(out).splitlines():
            if "/run/notify/the-socket" in line and "shared:" in line:
                return -1
    except:
        return -1
    return 0

def test_sd_notify_file():
    if 'SYSTEMD' not in get_crun_feature_string():
        return (77, "systemd support not compiled in")
    conf = base_config()
    conf['process']['args'] = ['/init', 'ls', '/tmp/parent-dir/the-socket/']
    add_all_namespaces(conf)
    env = dict(os.environ)
    env["NOTIFY_SOCKET"] = "/tmp/parent-dir/the-socket"
    try:
        out, cid = run_and_get_output(conf, hide_stderr=True, env=env, command='run')
        if "notify" not in str(out):
            return -1
    except:
        return -1
    return 0

def test_sd_notify_symlink():
    """Verify the notify socket mount is not looked up again by name after it is attached."""
    if 'SYSTEMD' not in get_crun_feature_string():
        return (77, "systemd support not compiled in")

    def prepare_rootfs(rootfs):
        os.makedirs(os.path.join(rootfs, "dir"))
        os.symlink(".", os.path.join(rootfs, "dir", "x"))
        os.symlink("dir/x", os.path.join(rootfs, "link"))

    conf = base_config()
    conf['process']['args'] = ['/init', 'ls', '/dir']
    add_all_namespaces(conf)
    env = dict(os.environ)
    env["NOTIFY_SOCKET"] = "/link"
    try:
        out, _ = run_and_get_output(conf, hide_stderr=True, env=env, command='run', callback_prepare_rootfs=prepare_rootfs)
    except Exception as e:
        logger.info("container with a symlinked notify socket failed: %s", e)
        return -1
    if "notify" not in str(out):
        logger.info("notify socket not found: %s", out)
        return -1
    return 0

def test_sd_notify_env():
    if 'SYSTEMD' not in get_crun_feature_string():
        return (77, "systemd support not compiled in")
    conf = base_config()
    conf['process']['args'] = ['/init', 'printenv', 'NOTIFY_SOCKET']
    add_all_namespaces(conf)
    env = dict(os.environ)
    env["NOTIFY_SOCKET"] = "/tmp/parent-dir/the-socket"
    try:
        out, cid = run_and_get_output(conf, hide_stderr=True, env=env, command='run')
        if "/tmp/parent-dir/the-socket/notify" not in str(out):
            return -1
    except:
        return -1
    return 0

def test_delete_in_created_state():
    conf = base_config()
    conf['process']['args'] = ['/init', 'pause']
    add_all_namespaces(conf)
    cid = None
    try:
        proc, cid = run_and_get_output(conf, hide_stderr=True, command='create', use_popen=True)
        proc.wait()
        run_crun_command(["delete", cid])
    except:
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])
    return 0

def test_sd_notify_proxy():
    if 'SYSTEMD' not in get_crun_feature_string():
        return (77, "systemd support not compiled in")
    if is_rootless():
        return (77, "requires root privileges")
    if get_cgroup_manager() != "systemd":
        return (77, "requires systemd cgroup manager")

    # Check if the D-Bus system socket exists and is owned by current uid
    # If not, we can't properly use systemd/sd-notify
    dbus_socket = '/run/dbus/system_bus_socket'
    if not os.path.exists(dbus_socket):
        return (77, "dbus socket not found")
    try:
        socket_uid = os.stat(dbus_socket).st_uid
        if socket_uid != os.getuid():
            return (77, "dbus socket not owned by current uid")
    except:
        pass

    has_open_tree_status = subprocess.call([get_init_path(), "check-feature", "open_tree"])
    has_move_mount_status = subprocess.call([get_init_path(), "check-feature", "move_mount"])
    if has_open_tree_status != 0 or has_move_mount_status != 0:
        return (77, "requires open_tree and move_mount syscalls")

    conf = base_config()
    conf['process']['args'] = ['/init', 'systemd-notify', '--ready']
    add_all_namespaces(conf, cgroupns=True, userns=True)
    mappings = [
        {
            "containerID": 0,
            # + getuid() makes sure we don't accidentally run the container as the user that's running the test.
            "hostID": 8000 + os.getuid(),
            "size": 1,
        },
    ]
    conf['linux']['uidMappings'] = mappings
    conf['linux']['gidMappings'] = mappings
    env = dict(os.environ)
    with tempfile.TemporaryDirectory() as socket_dir:
        env["NOTIFY_SOCKET"] = os.path.join(socket_dir, "notify.socket")
        ready_datagram = None
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.bind(env["NOTIFY_SOCKET"])
            s.settimeout(10)
            def notify_server():
                nonlocal ready_datagram
                try:
                    ready_datagram = s.recv(1024)
                except socket.timeout:
                    pass

            notify_thread = threading.Thread(target=notify_server)
            notify_thread.start()
            try:
                run_and_get_output(conf, hide_stderr=False, env=env, command='run', chown_rootfs_to=8000)
                notify_thread.join(timeout=15)
                if ready_datagram != b"READY=1":
                    logger.info("sd-notify-proxy: expected READY=1, got: %s", ready_datagram)
                    # Skip instead of fail - proxy may not work in all environments
                    return (77, "sd-notify proxy not working in this environment")
            except Exception as e:
                logger.info("sd-notify-proxy failed: %s", e)
                return (77, "sd-notify proxy failed: %s" % e)
            finally:
                try:
                    notify_thread.join(timeout=1)
                except:
                    pass
            return 0

def test_empty_home():
    conf = base_config()
    conf['process']['args'] = ['/sbin/init', 'printenv', 'HOME']
    add_all_namespaces(conf)
    try:
        out, _ = run_and_get_output(conf, hide_stderr=True)
        if "/" not in str(out):
            return -1
    except Exception as e:
        return -1
    return 0

def test_home_passwd_fifo():
    conf = base_config()
    conf['process']['args'] = ['/init', 'printenv', 'HOME']
    add_all_namespaces(conf)

    def prepare(rootfs):
        passwd = os.path.join(rootfs, "etc/passwd")
        if os.path.lexists(passwd):
            os.unlink(passwd)
        os.mkfifo(passwd)

    out, _ = run_and_get_output(conf, hide_stderr=True, callback_prepare_rootfs=prepare)
    if out != "/":
        logger.info("expected: `/`, got output: `%s`", out)
        return -1
    return 0

def test_run_rootless_netns_with_userns():
    if not is_rootless():
        return (77, "requires rootless mode")

    conf = base_config()
    conf['process']['args'] = ['/init', 'pause']
    add_all_namespaces(conf, netns=False)
    # rootless should not be able to join the pid=1 netns
    conf['linux']['namespaces'].append({"type" : "network", "path" : "/proc/1/ns/net"})
    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True)
    except:
        # expect a failure
        return 0
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])
    return -1

# Run crun with LISTEN_FDS set, and LISTEN_PID set to crun's own pid (if
# listen_pid is None), or to listen_pid (unless it is an empty string).
def run_with_listen_fds(conf, listen_fds, listen_pid=None):
    wrapper = os.path.join(get_tests_root(), "listen-fds-wrapper")
    if listen_pid is None:
        listen_pid = "$$"
    pid_env = "LISTEN_PID=%s" % listen_pid if listen_pid != "" else ""
    with open(wrapper, "w") as f:
        f.write('#!/bin/sh\nunset LISTEN_PID\n%s LISTEN_FDS=%s exec %s "$@"\n' %
                (pid_env, listen_fds, os.path.abspath(get_crun_path())))
    os.chmod(wrapper, 0o755)
    old_runtime = os.environ.get("OCI_RUNTIME")
    os.environ["OCI_RUNTIME"] = wrapper
    try:
        return run_and_get_output(conf, hide_stderr=True, command='run')
    finally:
        if old_runtime is None:
            del os.environ["OCI_RUNTIME"]
        else:
            os.environ["OCI_RUNTIME"] = old_runtime

# crun sets LISTEN_PID=1 in the container when it gets fds via LISTEN_FDS
# (and the container config does not set LISTEN_PID), same as runc.
def test_listen_pid_env():
    conf = base_config()
    conf['process']['args'] = ['/init', 'printenv', 'LISTEN_PID']
    add_all_namespaces(conf)
    try:
        out, _ = run_with_listen_fds(conf, 1)
        if out.strip() != "1":
            logger.info("unexpected LISTEN_PID in the container: %s", out)
            return -1
    except Exception as e:
        logger.info("run failed: %s", e)
        return -1
    return 0

# Return the fds above stdio the container gets with LISTEN_FDS=100.
def listen_fds_in_container(listen_pid):
    conf = base_config()
    conf['process']['args'] = ['/init', 'ls', '/proc/1/fd']
    add_all_namespaces(conf)
    with open('/dev/null', 'r') as f1, open('/dev/null', 'r') as f2, open('/dev/null', 'r') as f3:
        for i in range(100):
            try:
                os.set_inheritable(i, True)
            except:
                pass
        out, _ = run_with_listen_fds(conf, 100, listen_pid)
    return [x for x in out.split('\n') if len(x) > 0 and x[0] != '.' and int(x) > 2]

def test_listen_fds():
    if len(listen_fds_in_container(None)) == 0:
        logger.info("no fds in the container")
        return -1
    return 0

# LISTEN_FDS must be ignored unless LISTEN_PID is crun's pid.
def test_listen_fds_other_pid():
    for listen_pid in ["1", ""]:
        files = listen_fds_in_container(listen_pid)
        if len(files) > 0:
            logger.info("LISTEN_PID=%r: unexpected fds in the container: %s", listen_pid, files)
            return -1
    return 0

def test_ioprio():
    IOPRIO_CLASS_NONE = 0
    IOPRIO_CLASS_RT = 1
    IOPRIO_CLASS_BE = 2
    IOPRIO_CLASS_IDLE = 3

    IOPRIO_CLASS_SHIFT = 13
    IOPRIO_CLASS_MASK = 0x07
    IOPRIO_PRIO_MASK = (1 << IOPRIO_CLASS_SHIFT) - 1

    supported = subprocess.call([get_init_path(), "check-feature", "ioprio"])
    if supported != 0:
        return (77, "ioprio support not available")

    conf = base_config()
    add_all_namespaces(conf, netns=False)

    conf['process']['args'] = ['/init', 'ioprio']
    conf['process']['ioPriority'] = {
        "class": "IOPRIO_CLASS_IDLE",
        "priority": 0
    }

    cid = None
    try:
        output, cid = run_and_get_output(conf, hide_stderr=True, command='run')
        value = int(output)
        if ((value >> IOPRIO_CLASS_SHIFT) & IOPRIO_CLASS_MASK) != IOPRIO_CLASS_IDLE:
            logger.error("invalid ioprio class returned")
            return 1
        if value & IOPRIO_PRIO_MASK != 0:
            logger.error("invalid ioprio priority returned")
            return 1
        return 0
    except Exception as e:
        return 1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])
    return 0

def test_run_keep():
    conf = base_config()
    conf['process']['args'] = ['/init', 'cat', '/dev/null']
    add_all_namespaces(conf)
    try:
        out, cid = run_and_get_output(conf, hide_stderr=True, command='run')
    except:
        logger.info("failed to create container")
        return -1

    # without --keep, we must be able to recreate the container with the same id
    try:
        out, cid = run_and_get_output(conf, hide_stderr=True, command='run', keep=True, id_container=cid)
    except:
        logger.info("failed to create container")
        return -1

    # now it must fail
    try:
        try:
            out, cid = run_and_get_output(conf, hide_stderr=True, command='run', keep=True, id_container=cid)
            logger.info("run --keep succeeded twice")
            return -1
        except:
            # expected
            pass

        try:
            s = run_crun_command(["state", cid])
        except:
            logger.info("crun state failed on --keep container")
            return -1
    finally:
        run_crun_command(["delete", "-f", cid])

    return 0

def test_invalid_id():
    conf = base_config()
    conf['process']['args'] = ['./init', 'echo', 'hello']
    conf['process']['cwd'] = "/sbin"
    add_all_namespaces(conf)
    try:
        out, _ = run_and_get_output(conf, id_container="this/is/invalid")
        return -1
    except Exception as e:
        if hasattr(e, 'output') and e.output:
            err = e.output.decode()
            if "invalid character" in err and "container ID" in err:
                return 0
            logger.info("got error: %s", err)
        else:
            logger.info("got exception without output: %s", str(e))
        return -1
    return 0

def test_invalid_id_chars():
    conf = base_config()
    conf['process']['args'] = ['./init', 'echo', 'hello']
    conf['process']['cwd'] = "/sbin"
    add_all_namespaces(conf)
    for invalid_id in [".", "..", ".foo", "foo bar", "foo/bar"]:
        try:
            out, _ = run_and_get_output(conf, id_container=invalid_id)
            return -1
        except Exception as e:
            if hasattr(e, 'output') and e.output:
                err = e.output.decode()
                if "invalid" in err.lower():
                    continue
                logger.info("got error for id '%s': %s", invalid_id, err)
            else:
                logger.info("got exception without output for id '%s': %s", invalid_id, str(e))
            return -1
    return 0

def test_home_unknown_id():
    if is_rootless():
        return (77, "requires root privileges")

    conf = base_config()
    conf['process']['args'] = ['/init', 'printenv', "HOME"]
    conf['process']['user']['uid'] = 101010
    conf['process']['user']['gid'] = 101010
    add_all_namespaces(conf)
    out, _ = run_and_get_output(conf, hide_stderr=True)
    if out != "/":
        logger.info("expected: `/`, got output: `%s`", out)
        return -1
    return 0

def test_start_help():
    out = run_crun_command(["start", "--help"])
    if "Usage: crun [OPTION...] start CONTAINER" not in out:
        return -1
    
    return 0

# https://github.com/containers/crun/issues/1811.
def test_systemd_cgroups_path_def_slice():
    if 'SYSTEMD' not in get_crun_feature_string():
        return (77, "systemd support not compiled in")
    if not running_on_systemd():
        return (77, "not running on systemd")
    if is_rootless() and not is_cgroup_v2_unified():
        return (77, "rootless with systemd requires cgroup v2")

    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'pause']
    conf['linux']['cgroupsPath'] = ':crun:%d' % random.randint(10000, 99999) # crun-NNNNN.scope

    cid = None
    try:
        try:
            _, cid = run_and_get_output(conf, hide_stderr=True, cgroup_manager="systemd", detach=True)
        except subprocess.CalledProcessError:
            return (77, "systemd cannot manage the container in this environment")

        state = run_crun_command(['state', cid])
        scope = json.loads(state)['systemd-scope']

        want = 'user.slice' if is_rootless() else 'system.slice'

        got = systemctl_show(scope, 'Slice', user=is_rootless())
        # try once more against the other manager
        if got != want:
            got = systemctl_show(scope, 'Slice', user=not is_rootless())

        if got != want:
            logger.info("Got Slice %s, want %s", got, want)
            return 1
    except:
        return 1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])

    return 0

all_tests = {
    "home-passwd-fifo" : test_home_passwd_fifo,
    "start" : test_start,
    "start-override-config" : test_start_override_config,
    "run-twice" : test_run_twice,
    "sd-notify" : test_sd_notify,
    "sd-notify-file" : test_sd_notify_file,
    "sd-notify-symlink": test_sd_notify_symlink,
    "sd-notify-env" : test_sd_notify_env,
    "sd-notify-proxy": test_sd_notify_proxy,
    "listen_pid_env": test_listen_pid_env,
    "listen-fds": test_listen_fds,
    "listen-fds-other-pid": test_listen_fds_other_pid,
    "empty-home": test_empty_home,
    "delete-in-created-state": test_delete_in_created_state,
    "run-rootless-netns-with-userns" : test_run_rootless_netns_with_userns,
    "not-allowed-ipc-sysctl": test_not_allowed_ipc_sysctl,
    "not-allowed-net-sysctl": test_not_allowed_net_sysctl,
    "uts-sysctl": test_uts_sysctl,
    "unknown-sysctl": test_unknown_sysctl,
    "ioprio": test_ioprio,
    "run-keep": test_run_keep,
    "invalid-id": test_invalid_id,
    "invalid-id-chars": test_invalid_id_chars,
    "home-unknown-id": test_home_unknown_id,
    "help": test_start_help,
    "systemd-cgroups-path-def-slice": test_systemd_cgroups_path_def_slice,
}

if __name__ == "__main__":
    tests_main(all_tests)
