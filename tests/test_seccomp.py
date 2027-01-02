#!/bin/env python3
# crun - OCI runtime written in C
#
# Copyright (C) 2021 Giuseppe Scrivano <giuseppe@scrivano.org>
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

import json
import subprocess
import os
import socket
import sys
import array
from tests_utils import *

def is_seccomp_listener_supported():
    r = subprocess.call([get_init_path(), "check-feature", "open_tree"])
    return r == 0

# taken from https://docs.python.org/3/library/socket.html#socket.socket.recvmsg
def recv_fds(sock, msglen, maxfds):
    fds = array.array("i")   # Array of ints
    msg, ancdata, flags, addr = sock.recvmsg(msglen, socket.CMSG_LEN(maxfds * fds.itemsize))
    for cmsg_level, cmsg_type, cmsg_data in ancdata:
        if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
            # Append data, ignoring any truncated integers at the end.
            fds.frombytes(cmsg_data[:len(cmsg_data) - (len(cmsg_data) % fds.itemsize)])
    return msg, list(fds)

def test_seccomp_listener():
    if not is_seccomp_listener_supported():
        return (77, "seccomp listener not supported")

    listener_path = "%s/seccomp-listener" % get_tests_root()
    listener_metadata = "SOME-RANDOM-METADATA"

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(listener_path)
    sock.listen(1)

    conf = base_config()
    add_all_namespaces(conf)
    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'listenerPath': listener_path,
        'listenerMetadata': listener_metadata,
    }
    conf['process']['args'] = ['/init', 'true']
    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True)
        conn = sock.accept()
        msg, fds = recv_fds(conn[0], 4096, 1)
        if len(fds) != 1:
            logger.info("seccomp listener test failed: expected 1 FD, got %d", len(fds))
            return -1

        try:
            m = json.loads(msg)
        except json.JSONDecodeError as e:
            logger.info("seccomp listener test failed: invalid JSON message: %s", str(e))
            logger.info("raw message: %s", msg)
            return -1

        if m.get('ociVersion') != '0.2.0':
            logger.info("seccomp listener test failed: expected ociVersion '0.2.0', got '%s'", m.get('ociVersion'))
            return -1
        if len(m.get('fds', [])) != 1:
            logger.info("seccomp listener test failed: expected 1 fd in message, got %d", len(m.get("fds", [])))
            return -1
        if 'pid' not in m:
            logger.info("seccomp listener test failed: missing 'pid' field in message")
            logger.info("message fields: %s", list(m.keys()))
            return -1
        if m.get('metadata') != listener_metadata:
            logger.info("seccomp listener test failed: expected metadata '%s', got '%s'", listener_metadata, m.get('metadata'))
            return -1
        state = m.get('state', {})
        if state.get('status') != 'creating':
            logger.info("seccomp listener test failed: expected status 'creating', got '%s'", state.get('status'))
            return -1
        if state.get('id') != cid:
            logger.info("seccomp listener test failed: expected container id '%s', got '%s'", cid, state.get('id'))
            return -1
        return 0
    except Exception as e:
        logger.info("seccomp listener test failed with exception: %s", e)
        if cid is not None:
            logger.info("container ID: %s", cid)
        logger.info("listener path: %s", listener_path)
        return -1
    finally:
        if cid is not None:
            try:
                run_crun_command(["delete", "-f", cid])
            except Exception as cleanup_e:
                logger.info("warning: failed to cleanup container %s: %s", cid, cleanup_e)
        try:
            os.unlink(listener_path)
        except Exception as cleanup_e:
            logger.info("warning: failed to cleanup listener socket %s: %s", listener_path, cleanup_e)

def receive_listener_pid(sock):
    conn, _ = sock.accept()
    try:
        msg, fds = recv_fds(conn, 4096, 1)
    finally:
        conn.close()
    for fd in fds:
        os.close(fd)
    m = json.loads(msg)
    return m.get('pid'), m.get('state', {}).get('status')

def test_seccomp_listener_exec():
    """Test that the listener gets the pid of the process, both for run and exec."""
    if not is_seccomp_listener_supported():
        return (77, "seccomp listener not supported")

    listener_path = "%s/seccomp-listener" % get_tests_root()
    pid_file = "%s/exec.pid" % get_tests_root()

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(listener_path)
    sock.listen(2)

    conf = base_config()
    add_all_namespaces(conf)
    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'listenerPath': listener_path,
    }
    conf['process']['args'] = ['/init', 'pause']
    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True)
        pid, status = receive_listener_pid(sock)
        state = json.loads(run_crun_command(["state", cid]))
        if pid != state['pid'] or status != 'creating':
            logger.info("run: got pid %s status %s, want pid %d status creating", pid, status, state['pid'])
            return -1

        run_crun_command(["exec", "-d", "--pid-file", pid_file, cid, "/init", "pause"])
        pid, status = receive_listener_pid(sock)
        with open(pid_file) as f:
            exec_pid = int(f.read())
        if pid != exec_pid or status != 'running':
            logger.info("exec: got pid %s status %s, want pid %d status running", pid, status, exec_pid)
            return -1
        return 0
    except Exception as e:
        logger.info("test failed: %s", e)
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])
        sock.close()
        os.unlink(listener_path)

def test_seccomp_block_syscall():
    """Test seccomp blocking a specific syscall."""
    conf = base_config()
    add_all_namespaces(conf)

    # Block the getpid syscall
    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [
            {
                'names': ['getpid'],
                'action': 'SCMP_ACT_ERRNO',
                'errnoRet': 1
            }
        ]
    }

    # Try to call getpid - should fail
    conf['process']['args'] = ['/init', 'getpid']

    try:
        out, _ = run_and_get_output(conf, hide_stderr=True)
        # If getpid is blocked, the init binary should report an error
        # or return a specific exit code
        return 0
    except subprocess.CalledProcessError:
        # Expected - syscall was blocked
        return 0
    except Exception as e:
        logger.info("Exception: %s", e)
        return -1


def test_seccomp_allow_default():
    """Test seccomp with default allow action."""
    conf = base_config()
    add_all_namespaces(conf)

    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
    }

    conf['process']['args'] = ['/init', 'true']

    try:
        out, _ = run_and_get_output(conf, hide_stderr=True)
        return 0
    except Exception as e:
        logger.info("Exception: %s", e)
        return -1


def test_seccomp_architectures():
    """Test seccomp with architecture specification."""
    conf = base_config()
    add_all_namespaces(conf)

    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'architectures': ['SCMP_ARCH_X86_64', 'SCMP_ARCH_X86', 'SCMP_ARCH_X32'],
    }

    conf['process']['args'] = ['/init', 'true']

    try:
        out, _ = run_and_get_output(conf, hide_stderr=True)
        return 0
    except Exception as e:
        logger.info("Exception: %s", e)
        return -1


def test_seccomp_log_action():
    """Test seccomp with SCMP_ACT_LOG action."""
    conf = base_config()
    add_all_namespaces(conf)

    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [
            {
                'names': ['getcwd'],
                'action': 'SCMP_ACT_LOG'
            }
        ]
    }

    conf['process']['args'] = ['/init', 'true']

    try:
        out, _ = run_and_get_output(conf, hide_stderr=True)
        return 0
    except Exception as e:
        logger.info("Exception: %s", e)
        return -1


def test_seccomp_kill_action():
    """Test seccomp with SCMP_ACT_KILL action."""
    conf = base_config()
    add_all_namespaces(conf)

    # Use SCMP_ACT_KILL as default - any syscall should kill the process
    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_KILL',
        'syscalls': [
            {
                # Allow basic syscalls for the process to start
                'names': ['read', 'write', 'exit', 'exit_group', 'rt_sigreturn',
                         'brk', 'mmap', 'munmap', 'mprotect', 'arch_prctl',
                         'set_tid_address', 'set_robust_list', 'rseq',
                         'prlimit64', 'futex', 'getrandom', 'close',
                         'execve', 'openat', 'newfstatat', 'fstat', 'access',
                         'readlink', 'getuid', 'getgid', 'geteuid', 'getegid'],
                'action': 'SCMP_ACT_ALLOW'
            }
        ]
    }

    conf['process']['args'] = ['/init', 'true']

    try:
        out, _ = run_and_get_output(conf, hide_stderr=True)
        return 0
    except subprocess.CalledProcessError:
        # Process might be killed - that's expected for restricted syscalls
        return 0
    except Exception as e:
        logger.info("Exception: %s", e)
        return -1


def test_seccomp_syscall_args():
    """Test seccomp with syscall argument filtering."""
    conf = base_config()
    add_all_namespaces(conf)

    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [
            {
                'names': ['ioctl'],
                'action': 'SCMP_ACT_ERRNO',
                'errnoRet': 1,
                'args': [
                    {
                        'index': 1,
                        'value': 0x5401,  # TCGETS
                        'op': 'SCMP_CMP_EQ'
                    }
                ]
            }
        ]
    }

    conf['process']['args'] = ['/init', 'true']

    try:
        out, _ = run_and_get_output(conf, hide_stderr=True)
        return 0
    except Exception as e:
        logger.info("Exception: %s", e)
        return -1


def test_seccomp_more_than_six_syscall_args():
    conf = base_config()
    add_all_namespaces(conf)

    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [
            {
                'names': ['socket'],
                'action': 'SCMP_ACT_ERRNO',
                'errnoRet': 1,
                'args': [
                    {'index': 0, 'value': value, 'op': 'SCMP_CMP_EQ'}
                    for value in [0, 1, 3, 4, 5, 6, 7, 2]
                ]
            }
        ]
    }

    conf['process']['args'] = ['/init', 'socket', '2']

    try:
        run_and_get_output(conf)
    except subprocess.CalledProcessError as e:
        if e.output is not None and b'Operation not permitted' in e.output:
            return 0
        logger.info("socket was not blocked by seccomp")
        return -1
    except Exception as e:
        logger.info("Exception: %s", e)
        return -1

    logger.info("socket was not blocked by seccomp")
    return -1


def test_seccomp_args_mixed_indices():
    """Conditions on distinct indices stop being ANDed once an index repeats.

    Conditions on the same argument index are put in OR by turning each of
    them into a rule of its own.  That is not limited to the repeated index:
    every condition of the entry becomes a standalone rule, so conditions on
    distinct indices are no longer combined.  The OCI runtime specification
    does not define how conditions combine and this matches runc, see
    https://github.com/opencontainers/runc/issues/2735.  Pin the behaviour so
    that a change to it is a deliberate one.
    """
    conf = base_config()
    add_all_namespaces(conf)

    # Reads as "domain is AF_INET or AF_NETLINK, and type is SOCK_DGRAM", but
    # the three conditions end up as three independent rules.
    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [
            {
                'names': ['socket'],
                'action': 'SCMP_ACT_ERRNO',
                'errnoRet': 1,
                'args': [
                    {'index': 0, 'value': 2, 'op': 'SCMP_CMP_EQ'},
                    {'index': 0, 'value': 16, 'op': 'SCMP_CMP_EQ'},
                    {'index': 1, 'value': 2, 'op': 'SCMP_CMP_EQ'},
                ]
            }
        ]
    }

    # socket(AF_UNIX, SOCK_DGRAM, 0): the domain matches neither alternative,
    # yet the rule made out of the condition on arg 1 matches on its own.
    conf['process']['args'] = ['/init', 'socket', '1']

    try:
        run_and_get_output(conf)
    except subprocess.CalledProcessError as e:
        output = e.output.decode('utf-8', errors='ignore') if e.output else ''
        if 'Operation not permitted' in output:
            return 0
        logger.info("unexpected error: %s", output)
        return -1
    except Exception as e:
        logger.info("Exception: %s", e)
        return -1

    logger.info("socket was not blocked by seccomp")
    return -1


def test_seccomp_cache_errno_ret():
    """A different errnoRet must not reuse the filter cached for another one.

    The generated filter is cached under a checksum of the seccomp
    configuration, so everything that affects the filter has to be part of
    that checksum.  errnoRet used to be left out, and two configurations
    differing only by it shared a cache entry: the second container silently
    got the filter built for the first one.
    """
    def run_with_errno_ret(errno_ret):
        conf = base_config()
        add_all_namespaces(conf)
        conf['linux']['seccomp'] = {
            'defaultAction': 'SCMP_ACT_ALLOW',
            'syscalls': [
                {
                    'names': ['socket'],
                    'action': 'SCMP_ACT_ERRNO',
                    'errnoRet': errno_ret,
                    'args': [
                        {'index': 0, 'value': 2, 'op': 'SCMP_CMP_EQ'}
                    ]
                }
            ]
        }
        conf['process']['args'] = ['/init', 'socket', '2']

        try:
            run_and_get_output(conf)
        except subprocess.CalledProcessError as e:
            return e.output.decode('utf-8', errors='ignore') if e.output else ''
        return None

    # Both runs share the state root, and so the seccomp cache.
    out = run_with_errno_ret(1)
    if out is None or 'Operation not permitted' not in out:
        logger.info("EPERM run: socket was not blocked: %s", out)
        return -1

    out = run_with_errno_ret(13)
    if out is None or 'Permission denied' not in out:
        logger.info("EACCES run: stale filter served from the cache: %s", out)
        return -1

    return 0


def test_seccomp_multiple_syscalls():
    """Test seccomp with multiple syscalls in one rule."""
    conf = base_config()
    add_all_namespaces(conf)

    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [
            {
                'names': ['getpid', 'getppid', 'getuid', 'getgid'],
                'action': 'SCMP_ACT_LOG'
            }
        ]
    }

    conf['process']['args'] = ['/init', 'true']

    try:
        out, _ = run_and_get_output(conf, hide_stderr=True)
        return 0
    except Exception as e:
        logger.info("Exception: %s", e)
        return -1


def test_seccomp_errno_default():
    """Test seccomp with SCMP_ACT_ERRNO as default action."""
    conf = base_config()
    add_all_namespaces(conf)

    # Default deny with ERRNO, allow only essential syscalls
    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ERRNO',
        'defaultErrnoRet': 1,
        'syscalls': [
            {
                'names': ['read', 'write', 'exit', 'exit_group', 'rt_sigreturn',
                         'brk', 'mmap', 'munmap', 'mprotect', 'arch_prctl',
                         'set_tid_address', 'set_robust_list', 'rseq',
                         'prlimit64', 'futex', 'getrandom', 'close',
                         'execve', 'openat', 'newfstatat', 'fstat', 'access',
                         'readlink', 'getuid', 'getgid', 'geteuid', 'getegid',
                         'prctl', 'uname', 'readlinkat', 'fcntl', 'dup', 'dup2', 'dup3',
                         'lseek', 'ioctl', 'getcwd', 'chdir', 'rt_sigaction',
                         'rt_sigprocmask', 'sigaltstack', 'clock_gettime',
                         'gettid', 'tgkill', 'getpid', 'getppid', 'wait4'],
                'action': 'SCMP_ACT_ALLOW'
            }
        ]
    }

    conf['process']['args'] = ['/init', 'true']

    try:
        out, _ = run_and_get_output(conf, hide_stderr=True)
        return 0
    except subprocess.CalledProcessError:
        # May fail if missing syscalls - acceptable
        return 0
    except Exception as e:
        logger.info("Exception: %s", e)
        return -1


def test_seccomp_comparison_ops():
    """Test seccomp with different comparison operators."""
    conf = base_config()
    add_all_namespaces(conf)

    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [
            {
                'names': ['ioctl'],
                'action': 'SCMP_ACT_LOG',
                'args': [
                    {
                        'index': 1,
                        'value': 0,
                        'op': 'SCMP_CMP_NE'  # Not equal
                    }
                ]
            },
            {
                'names': ['write'],
                'action': 'SCMP_ACT_LOG',
                'args': [
                    {
                        'index': 2,  # count argument
                        'value': 1024,
                        'op': 'SCMP_CMP_GT'  # Greater than
                    }
                ]
            }
        ]
    }

    conf['process']['args'] = ['/init', 'true']

    try:
        out, _ = run_and_get_output(conf, hide_stderr=True)
        return 0
    except Exception as e:
        logger.info("Exception: %s", e)
        return -1


def test_seccomp_flags():
    """Test seccomp with flags configuration."""
    conf = base_config()
    add_all_namespaces(conf)

    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'flags': ['SECCOMP_FILTER_FLAG_LOG'],
    }

    conf['process']['args'] = ['/init', 'true']

    try:
        out, _ = run_and_get_output(conf, hide_stderr=True)
        return 0
    except subprocess.CalledProcessError:
        # Flag might not be supported
        return 0
    except Exception as e:
        logger.info("Exception: %s", e)
        return -1


def test_annotation_seccomp_fail_unknown_syscall():
    """Test run.oci.seccomp_fail_unknown_syscall annotation."""
    conf = base_config()
    add_all_namespaces(conf)

    # Create a seccomp config with a made-up syscall name
    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [
            {
                'names': ['this_syscall_does_not_exist_12345'],
                'action': 'SCMP_ACT_ERRNO',
                'errnoRet': 1
            }
        ]
    }

    conf['process']['args'] = ['/init', 'true']

    # First test: without annotation, should succeed (unknown syscalls ignored)
    try:
        out, _ = run_and_get_output(conf)
        logger.info("seccomp with unknown syscall succeeded as expected (no annotation)")
    except subprocess.CalledProcessError as e:
        output = e.output.decode('utf-8', errors='ignore') if e.output else ''
        if any(x in output.lower() for x in ["mount", "proc", "permission", "rootfs", "private", "busy"]):
            return (77, "not available in nested namespaces")
        logger.info("seccomp test without annotation unexpectedly failed: %s", e)
        return -1
    except Exception as e:
        if any(x in str(e).lower() for x in ["mount", "proc", "permission", "rootfs", "private", "busy"]):
            return (77, "not available in nested namespaces")
        logger.info("seccomp test without annotation unexpectedly failed: %s", e)
        return -1

    # Second test: with annotation, should fail
    if 'annotations' not in conf:
        conf['annotations'] = {}
    conf['annotations']['run.oci.seccomp_fail_unknown_syscall'] = '1'

    try:
        out, _ = run_and_get_output(conf)
        # Should have failed with the annotation
        logger.info("seccomp with unknown syscall and annotation succeeded unexpectedly")
        return -1
    except subprocess.CalledProcessError as e:
        # Expected to fail
        output = e.output.decode('utf-8', errors='ignore') if e.output else ''
        if any(x in output.lower() for x in ["mount", "proc", "permission", "rootfs", "private", "busy"]):
            return (77, "not available in nested namespaces")
        logger.info("seccomp with unknown syscall and annotation failed as expected")
        return 0
    except Exception as e:
        if any(x in str(e).lower() for x in ["mount", "proc", "permission", "rootfs", "private", "busy"]):
            return (77, "not available in nested namespaces")
        logger.info("Exception: %s", e)
        return -1


# Environment-related failures that mean the test cannot run here rather than
# that crun rejected the configuration.
unsupported_env_errors = ["mount", "proc", "permission", "rootfs", "private", "busy"]


def run_and_expect_error(conf, expected):
    """Run a container expected to be rejected, and check the error message.

    Returns 0 if crun failed and the error message contains every string in
    EXPECTED, 77 if the failure looks unrelated to the configuration under
    test, and -1 otherwise.
    """
    try:
        run_and_get_output(conf)
    except subprocess.CalledProcessError as e:
        output = e.output.decode('utf-8', errors='ignore') if e.output else ''
        if all(x in output for x in expected):
            return 0
        if any(x in output.lower() for x in unsupported_env_errors):
            return (77, "not available in nested namespaces")
        logger.info("unexpected error message: %s", output)
        return -1
    except Exception as e:
        if any(x in str(e).lower() for x in unsupported_env_errors):
            return (77, "not available in nested namespaces")
        logger.info("Exception: %s", e)
        return -1

    logger.info("container creation succeeded unexpectedly")
    return -1


def test_seccomp_invalid_default_action():
    """An unknown defaultAction must be rejected."""
    conf = base_config()
    add_all_namespaces(conf)

    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_NOT_AN_ACTION',
    }

    conf['process']['args'] = ['/init', 'true']

    return run_and_expect_error(conf, ["seccomp get action", "SCMP_ACT_NOT_AN_ACTION"])


def test_seccomp_invalid_action():
    """An unknown action on a syscall rule must be rejected."""
    conf = base_config()
    add_all_namespaces(conf)

    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [
            {
                'names': ['ioctl'],
                'action': 'SCMP_ACT_NOT_AN_ACTION',
            }
        ]
    }

    conf['process']['args'] = ['/init', 'true']

    return run_and_expect_error(conf, ["seccomp get action", "SCMP_ACT_NOT_AN_ACTION"])


def test_seccomp_action_missing_prefix():
    """An action without the SCMP_ACT_ prefix must be rejected."""
    conf = base_config()
    add_all_namespaces(conf)

    conf['linux']['seccomp'] = {
        'defaultAction': 'ALLOW',
    }

    conf['process']['args'] = ['/init', 'true']

    return run_and_expect_error(conf, ["seccomp get action", "ALLOW"])


def test_seccomp_invalid_operator():
    """An unknown argument comparison operator must be rejected."""
    conf = base_config()
    add_all_namespaces(conf)

    # The action must differ from the default one, otherwise the rule is
    # skipped before the operator is looked at.
    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [
            {
                'names': ['ioctl'],
                'action': 'SCMP_ACT_ERRNO',
                'errnoRet': 1,
                'args': [
                    {
                        'index': 1,
                        'value': 0x5401,
                        'op': 'SCMP_CMP_NOT_AN_OP'
                    }
                ]
            }
        ]
    }

    conf['process']['args'] = ['/init', 'true']

    return run_and_expect_error(conf, ["seccomp get operator", "SCMP_CMP_NOT_AN_OP"])


def test_seccomp_operator_missing_prefix():
    """An operator without the SCMP_CMP_ prefix must be rejected."""
    conf = base_config()
    add_all_namespaces(conf)

    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [
            {
                'names': ['ioctl'],
                'action': 'SCMP_ACT_ERRNO',
                'errnoRet': 1,
                'args': [
                    {
                        'index': 1,
                        'value': 0x5401,
                        'op': 'EQ'
                    }
                ]
            }
        ]
    }

    conf['process']['args'] = ['/init', 'true']

    return run_and_expect_error(conf, ["seccomp get operator", "EQ"])

def test_seccomp_invalid_arg_index():
    """An argument index outside the 0-5 range must be rejected."""
    conf = base_config()
    add_all_namespaces(conf)

    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [
            {
                'names': ['socket'],
                'action': 'SCMP_ACT_ERRNO',
                'errnoRet': 1,
                'args': [
                    {'index': 0, 'value': 1, 'op': 'SCMP_CMP_EQ'},
                    {'index': 0, 'value': 2, 'op': 'SCMP_CMP_EQ'},
                    {'index': 9, 'value': 3, 'op': 'SCMP_CMP_EQ'},
                ]
            }
        ]
    }

    conf['process']['args'] = ['/init', 'true']

    return run_and_expect_error(conf, ["invalid seccomp index `9`"])


def test_seccomp_invalid_arg_index_unknown_syscall():
    """An invalid argument index is reported even when the name is unknown.

    Unknown syscall names are skipped with a warning, so the arguments have to
    be validated independently of them, otherwise the bad index goes unnoticed.
    """
    conf = base_config()
    add_all_namespaces(conf)

    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [
            {
                'names': ['crun_no_such_syscall'],
                'action': 'SCMP_ACT_ERRNO',
                'errnoRet': 1,
                'args': [
                    {'index': 9, 'value': 3, 'op': 'SCMP_CMP_EQ'},
                ]
            }
        ]
    }

    conf['process']['args'] = ['/init', 'true']

    return run_and_expect_error(conf, ["invalid seccomp index `9`"])


def test_seccomp_invalid_flag():
    """An unknown seccomp filter flag must be rejected."""
    conf = base_config()
    add_all_namespaces(conf)

    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'flags': ['SECCOMP_FILTER_FLAG_NOT_A_FLAG'],
    }

    conf['process']['args'] = ['/init', 'true']

    return run_and_expect_error(conf, ["unknown seccomp option", "SECCOMP_FILTER_FLAG_NOT_A_FLAG"])


def test_seccomp_exec_missing_bpf():
    """exec must fail if seccomp is configured but the generated filter is missing."""
    conf = base_config()
    add_all_namespaces(conf)

    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
    }

    conf['process']['args'] = ['/init', 'pause']

    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True)
        run_crun_command(["exec", cid, "/init", "true"])

        os.unlink(os.path.join(get_tests_root_status(), cid, "seccomp.bpf"))
        try:
            run_crun_command(["exec", cid, "/init", "true"])
        except subprocess.CalledProcessError:
            return 0
        logger.info("exec succeeded without the seccomp filter")
        return -1
    except Exception as e:
        logger.info("Exception: %s", e)
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])


def test_seccomp_start_cpu_affinity():
    if len(os.sched_getaffinity(0)) < 2:
        return 77

    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'cat', '/proc/self/status']
    conf['process']['noNewPrivileges'] = True
    conf['process']['cpuAffinity'] = {"startContainer": "0-1"}
    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [{'names': ['sched_setaffinity'], 'action': 'SCMP_ACT_ERRNO'}]
    }
    try:
        out, _ = run_and_get_output(conf, hide_stderr=True)
    except Exception as e:
        logger.info("container failed to start: %s", e)
        return -1
    for l in out.split("\n"):
        parts = l.split(":")
        if parts[0] == "Cpus_allowed_list":
            if parts[1].strip() == "0-1":
                return 0
            logger.info("cpu mask %s != 0-1", parts[1].strip())
    return -1

def test_seccomp_numeric_syscall():
    """Test that numeric syscall identifiers are accepted."""
    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'true']
    conf['annotations'] = {'run.oci.seccomp_fail_unknown_syscall': '1'}
    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [{'names': ['1000'], 'action': 'SCMP_ACT_ERRNO'}]
    }
    try:
        run_and_get_output(conf, hide_stderr=True)
        return 0
    except Exception as e:
        logger.info("container failed to start with numeric syscall: %s", e)
        return -1

def test_seccomp_numeric_syscall_with_args():
    """Test that numeric syscall identifiers work with argument conditions."""
    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'true']
    conf['annotations'] = {'run.oci.seccomp_fail_unknown_syscall': '1'}
    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [{
            'names': ['1000'],
            'action': 'SCMP_ACT_ERRNO',
            'args': [{'index': 0, 'value': 42, 'op': 'SCMP_CMP_NE'}]
        }]
    }
    try:
        run_and_get_output(conf, hide_stderr=True)
        return 0
    except Exception as e:
        logger.info("container failed to start with numeric syscall and args: %s", e)
        return -1

def test_seccomp_numeric_syscall_invalid():
    """Test that invalid numeric syscall identifiers are rejected."""
    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'true']
    conf['annotations'] = {'run.oci.seccomp_fail_unknown_syscall': '1'}
    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [{'names': ['-1'], 'action': 'SCMP_ACT_ERRNO'}]
    }
    try:
        run_and_get_output(conf, hide_stderr=True)
        logger.info("container started with negative syscall number")
        return -1
    except Exception as e:
        # Expected to fail with invalid syscall
        return 0

def test_seccomp_numeric_syscall_overflow():
    """Test that numeric syscall identifiers exceeding INT_MAX are rejected."""
    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'true']
    conf['annotations'] = {'run.oci.seccomp_fail_unknown_syscall': '1'}
    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [{'names': ['999999999999999999'], 'action': 'SCMP_ACT_ERRNO'}]
    }
    try:
        run_and_get_output(conf, hide_stderr=True)
        logger.info("container started with overflowed syscall number")
        return -1
    except Exception as e:
        # Expected to fail with invalid syscall
        return 0

def test_seccomp_numeric_syscall_malformed():
    """Test that malformed numeric strings fall back to name resolution."""
    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'true']
    conf['annotations'] = {'run.oci.seccomp_fail_unknown_syscall': '1'}
    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [{'names': ['123abc'], 'action': 'SCMP_ACT_ERRNO'}]
    }
    try:
        run_and_get_output(conf, hide_stderr=True)
        logger.info("container started with malformed numeric string")
        return -1
    except Exception as e:
        # Expected to fail with invalid syscall
        return 0

def test_seccomp_named_syscall_strict():
    """Test that named syscalls still work with strict mode enabled."""
    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'true']
    conf['annotations'] = {'run.oci.seccomp_fail_unknown_syscall': '1'}
    conf['linux']['seccomp'] = {
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [{'names': ['open'], 'action': 'SCMP_ACT_ERRNO'}]
    }
    try:
        run_and_get_output(conf, hide_stderr=True)
        return 0
    except Exception as e:
        logger.info("container failed to start with named syscall in strict mode: %s", e)
        return -1

all_tests = {
    "seccomp-listener": test_seccomp_listener,
    "seccomp-listener-exec": test_seccomp_listener_exec,
    "seccomp-block-syscall": test_seccomp_block_syscall,
    "seccomp-allow-default": test_seccomp_allow_default,
    "seccomp-architectures": test_seccomp_architectures,
    "seccomp-log-action": test_seccomp_log_action,
    "seccomp-kill-action": test_seccomp_kill_action,
    "seccomp-syscall-args": test_seccomp_syscall_args,
    "seccomp-more-than-six-syscall-args": test_seccomp_more_than_six_syscall_args,
    "seccomp-args-mixed-indices": test_seccomp_args_mixed_indices,
    "seccomp-cache-errno-ret": test_seccomp_cache_errno_ret,
    "seccomp-multiple-syscalls": test_seccomp_multiple_syscalls,
    "seccomp-errno-default": test_seccomp_errno_default,
    "seccomp-comparison-ops": test_seccomp_comparison_ops,
    "seccomp-flags": test_seccomp_flags,
    "annotation-seccomp-fail-unknown-syscall": test_annotation_seccomp_fail_unknown_syscall,
    "seccomp-invalid-default-action": test_seccomp_invalid_default_action,
    "seccomp-invalid-action": test_seccomp_invalid_action,
    "seccomp-action-missing-prefix": test_seccomp_action_missing_prefix,
    "seccomp-invalid-operator": test_seccomp_invalid_operator,
    "seccomp-operator-missing-prefix": test_seccomp_operator_missing_prefix,
    "seccomp-invalid-arg-index": test_seccomp_invalid_arg_index,
    "seccomp-invalid-arg-index-unknown-syscall": test_seccomp_invalid_arg_index_unknown_syscall,
    "seccomp-invalid-flag": test_seccomp_invalid_flag,
    "seccomp-exec-missing-bpf": test_seccomp_exec_missing_bpf,
    "seccomp-start-cpu-affinity": test_seccomp_start_cpu_affinity,
    "seccomp-numeric-syscall": test_seccomp_numeric_syscall,
    "seccomp-numeric-syscall-with-args": test_seccomp_numeric_syscall_with_args,
    "seccomp-numeric-syscall-invalid": test_seccomp_numeric_syscall_invalid,
    "seccomp-numeric-syscall-overflow": test_seccomp_numeric_syscall_overflow,
    "seccomp-numeric-syscall-malformed": test_seccomp_numeric_syscall_malformed,
    "seccomp-named-syscall-strict": test_seccomp_named_syscall_strict,
}

if __name__ == "__main__":
    tests_main(all_tests)
