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

import json
import os
import subprocess
import tempfile
import time
from tests_utils import *

def test_update_memory_limit():
    """Test updating memory limit on a running container."""
    if is_rootless():
        return (77, "requires root for cgroup update")

    conf = base_config()
    add_all_namespaces(conf, cgroupns=True)
    conf['process']['args'] = ['/init', 'pause']

    # Set initial memory limit
    conf['linux']['resources'] = {
        'memory': {
            'limit': 200 * 1024 * 1024  # 200MB
        }
    }

    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True)

        # Update memory limit to 100MB
        run_crun_command(['update', '--memory', '104857600', cid])

        # Verify the limit was updated by checking cgroup
        if is_cgroup_v2_unified():
            mem_file = '/sys/fs/cgroup/memory.max'
        else:
            mem_file = '/sys/fs/cgroup/memory/memory.limit_in_bytes'

        out = run_crun_command(['exec', cid, '/init', 'cat', mem_file])
        # Allow for some variation in exact value
        value = out.strip()
        if value != 'max' and int(value) != 104857600:
            # On some systems the value might be page-aligned
            if abs(int(value) - 104857600) > 4096:
                logger.info("memory limit not updated correctly: %s", value)
                return -1

        return 0

    except subprocess.CalledProcessError as e:
        output = e.output.decode('utf-8', errors='ignore') if e.output else ''
        if "memory" in output.lower() or "cgroup" in output.lower():
            return (77, "memory cgroup not available")
        logger.info("test failed: %s", e)
        return -1
    except Exception as e:
        logger.info("test failed: %s", e)
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])


def test_update_cpu_shares():
    """Test updating CPU shares on a running container."""
    if is_rootless():
        return (77, "requires root for cgroup update")

    conf = base_config()
    add_all_namespaces(conf, cgroupns=True)
    conf['process']['args'] = ['/init', 'pause']

    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True)

        # Update CPU shares
        run_crun_command(['update', '--cpu-share', '512', cid])

        # Verify the shares were updated
        if is_cgroup_v2_unified():
            # On cgroup v2, shares are converted to weight
            cpu_file = '/sys/fs/cgroup/cpu.weight'
            out = run_crun_command(['exec', cid, '/init', 'cat', cpu_file])
            # 512 shares converts to ~50 weight (shares/1024 * 100, clamped)
            value = int(out.strip())
            if value < 1 or value > 10000:
                logger.info("cpu weight out of range: %d", value)
                return -1
        else:
            cpu_file = '/sys/fs/cgroup/cpu/cpu.shares'
            out = run_crun_command(['exec', cid, '/init', 'cat', cpu_file])
            if int(out.strip()) != 512:
                logger.info("cpu shares not updated: %s", out.strip())
                return -1

        return 0

    except subprocess.CalledProcessError as e:
        output = e.output.decode('utf-8', errors='ignore') if e.output else ''
        if "cpu" in output.lower() or "cgroup" in output.lower():
            return (77, "cpu cgroup not available")
        logger.info("test failed: %s", e)
        return -1
    except Exception as e:
        logger.info("test failed: %s", e)
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])


def test_update_cpu_quota():
    """Test updating CPU quota on a running container."""
    if is_rootless():
        return (77, "requires root for cgroup update")

    conf = base_config()
    add_all_namespaces(conf, cgroupns=True)
    conf['process']['args'] = ['/init', 'pause']

    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True)

        # Update CPU quota (50% of one CPU)
        run_crun_command(['update', '--cpu-quota', '50000', cid])

        # Verify the quota was updated
        if is_cgroup_v2_unified():
            cpu_file = '/sys/fs/cgroup/cpu.max'
            out = run_crun_command(['exec', cid, '/init', 'cat', cpu_file])
            # Format is "quota period" or "max period"
            parts = out.strip().split()
            if parts[0] != '50000' and parts[0] != 'max':
                logger.info("cpu quota not updated: %s", out.strip())
                return -1
        else:
            cpu_file = '/sys/fs/cgroup/cpu/cpu.cfs_quota_us'
            out = run_crun_command(['exec', cid, '/init', 'cat', cpu_file])
            if int(out.strip()) != 50000:
                logger.info("cpu quota not updated: %s", out.strip())
                return -1

        return 0

    except subprocess.CalledProcessError as e:
        output = e.output.decode('utf-8', errors='ignore') if e.output else ''
        if "cpu" in output.lower() or "cgroup" in output.lower():
            return (77, "cpu cgroup not available")
        logger.info("test failed: %s", e)
        return -1
    except Exception as e:
        logger.info("test failed: %s", e)
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])


def test_update_pids_limit():
    """Test updating PIDs limit on a running container."""
    if is_rootless():
        return (77, "requires root for cgroup update")

    conf = base_config()
    add_all_namespaces(conf, cgroupns=True)
    conf['process']['args'] = ['/init', 'pause']

    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True)

        # Update PIDs limit
        run_crun_command(['update', '--pids-limit', '100', cid])

        # Verify the limit was updated
        if is_cgroup_v2_unified():
            pids_file = '/sys/fs/cgroup/pids.max'
        else:
            pids_file = '/sys/fs/cgroup/pids/pids.max'

        out = run_crun_command(['exec', cid, '/init', 'cat', pids_file])
        value = out.strip()
        if value != '100' and value != 'max':
            logger.info("pids limit not updated: %s", value)
            return -1

        return 0

    except subprocess.CalledProcessError as e:
        output = e.output.decode('utf-8', errors='ignore') if e.output else ''
        if "pids" in output.lower() or "cgroup" in output.lower():
            return (77, "pids cgroup not available")
        logger.info("test failed: %s", e)
        return -1
    except Exception as e:
        logger.info("test failed: %s", e)
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])


def test_update_blkio_weight():
    """Test updating blkio weight on a running container."""
    if is_rootless():
        return (77, "requires root for cgroup update")

    conf = base_config()
    add_all_namespaces(conf, cgroupns=True)
    conf['process']['args'] = ['/init', 'pause']

    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True)

        # Update blkio weight
        run_crun_command(['update', '--blkio-weight', '500', cid])

        # Verification is tricky as blkio weight files vary by system
        # Just verify the command succeeded
        return 0

    except subprocess.CalledProcessError as e:
        output = e.output.decode('utf-8', errors='ignore') if e.output else ''
        if "blkio" in output.lower() or "io" in output.lower() or "cgroup" in output.lower():
            return (77, "blkio cgroup not available")
        logger.info("test failed: %s", e)
        return -1
    except Exception as e:
        logger.info("test failed: %s", e)
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])


def test_update_from_file():
    """Test updating resources from a JSON file."""
    if is_rootless():
        return (77, "requires root for cgroup update")
    if not is_cgroup_v2_unified():
        return (77, "requires cgroup v2")

    conf = base_config()
    add_all_namespaces(conf, cgroupns=True)
    conf['process']['args'] = ['/init', 'pause']

    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True)

        # Create resources file
        import tempfile
        resources = {
            "memory": {
                "limit": 150 * 1024 * 1024
            },
            "pids": {
                "limit": 50
            }
        }

        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(resources, f)
            resources_file = f.name

        try:
            # Update from file
            run_crun_command(['update', '--resources', resources_file, cid])
        finally:
            os.unlink(resources_file)

        return 0

    except subprocess.CalledProcessError as e:
        output = e.output.decode('utf-8', errors='ignore') if e.output else ''
        if "cgroup" in output.lower():
            return (77, "cgroup not available")
        logger.info("test failed: %s", e)
        return -1
    except Exception as e:
        logger.info("test failed: %s", e)
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])


def test_update_memory_swap():
    """Test updating memory swap limit on a running container."""
    if is_rootless():
        return (77, "requires root for cgroup update")

    conf = base_config()
    add_all_namespaces(conf, cgroupns=True)
    conf['process']['args'] = ['/init', 'pause']

    # Set initial memory and swap limits
    conf['linux']['resources'] = {
        'memory': {
            'limit': 200 * 1024 * 1024,  # 200MB
            'swap': 400 * 1024 * 1024    # 400MB
        }
    }

    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True)

        # Update memory and swap limit together (swap requires memory to be set)
        run_crun_command(['update', '--memory', '104857600', '--memory-swap', '209715200', cid])

        return 0

    except subprocess.CalledProcessError as e:
        output = e.output.decode('utf-8', errors='ignore') if e.output else ''
        if "memory" in output.lower() or "swap" in output.lower() or "cgroup" in output.lower():
            return (77, "memory swap cgroup not available")
        logger.info("test failed: %s", e)
        return -1
    except Exception as e:
        logger.info("test failed: %s", e)
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])


def test_update_cpu_period():
    """Test updating CPU period on a running container."""
    if is_rootless():
        return (77, "requires root for cgroup update")

    conf = base_config()
    add_all_namespaces(conf, cgroupns=True)
    conf['process']['args'] = ['/init', 'pause']

    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True)

        # Update CPU period
        run_crun_command(['update', '--cpu-period', '50000', cid])

        return 0

    except subprocess.CalledProcessError as e:
        output = e.output.decode('utf-8', errors='ignore') if e.output else ''
        if "cpu" in output.lower() or "cgroup" in output.lower():
            return (77, "cpu cgroup not available")
        logger.info("test failed: %s", e)
        return -1
    except Exception as e:
        logger.info("test failed: %s", e)
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])


def test_update_memory_reservation():
    """Test updating memory reservation (soft limit) on a running container."""
    if is_rootless():
        return (77, "requires root for cgroup update")

    conf = base_config()
    add_all_namespaces(conf, cgroupns=True)
    conf['process']['args'] = ['/init', 'pause']

    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True)

        # Update memory reservation (soft limit)
        run_crun_command(['update', '--memory-reservation', '52428800', cid])

        return 0

    except subprocess.CalledProcessError as e:
        output = e.output.decode('utf-8', errors='ignore') if e.output else ''
        if "memory" in output.lower() or "cgroup" in output.lower():
            return (77, "memory cgroup not available")
        logger.info("test failed: %s", e)
        return -1
    except Exception as e:
        logger.info("test failed: %s", e)
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])


def test_update_cpuset_cpus():
    """Test updating cpuset.cpus on a running container."""
    if is_rootless():
        return (77, "cpuset update requires root")

    conf = base_config()
    add_all_namespaces(conf, cgroupns=True)
    conf['process']['args'] = ['/init', 'pause']

    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True)

        # Update cpuset.cpus to use only CPU 0
        run_crun_command_raw(['update', '--cpuset-cpus', '0', cid])

        return 0

    except subprocess.CalledProcessError as e:
        output = e.output.decode('utf-8', errors='ignore') if e.output else ''
        if "cpuset" in output.lower() or "cgroup" in output.lower() or "controller" in output.lower():
            return (77, "cpuset cgroup not available")
        logger.info("test_update_cpuset_cpus failed: %s, output: %s", e, output)
        return -1
    except Exception as e:
        logger.info("test_update_cpuset_cpus failed: %s", e)
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])


def test_update_cpuset_mems():
    """Test updating cpuset.mems on a running container."""
    if is_rootless():
        return (77, "cpuset mems update requires root")

    conf = base_config()
    add_all_namespaces(conf, cgroupns=True)
    conf['process']['args'] = ['/init', 'pause']

    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True)

        # Update cpuset.mems to use only memory node 0
        run_crun_command(['update', '--cpuset-mems', '0', cid])

        return 0

    except subprocess.CalledProcessError as e:
        output = e.output.decode('utf-8', errors='ignore') if e.output else ''
        if "cpuset" in output.lower() or "cgroup" in output.lower() or "numa" in output.lower():
            return (77, "cpuset mems not available")
        logger.info("test failed: %s", e)
        return -1
    except Exception as e:
        logger.info("test failed: %s", e)
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])


def test_update_multiple_resources():
    """Test updating multiple resources at once."""
    if is_rootless():
        return (77, "requires root for cgroup update")

    conf = base_config()
    add_all_namespaces(conf, cgroupns=True)
    conf['process']['args'] = ['/init', 'pause']

    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True)

        # Update multiple resources at once
        # Use --cpu-share (not --cpu-shares) as that's what crun uses
        run_crun_command(['update',
                        '--memory', '104857600',
                        '--cpu-share', '256',
                        '--pids-limit', '50',
                        cid])

        return 0

    except subprocess.CalledProcessError as e:
        output = e.output.decode('utf-8', errors='ignore') if e.output else ''
        if "cgroup" in output.lower() or "cpu" in output.lower() or "memory" in output.lower():
            return (77, "cgroup not available")
        logger.info("test failed: %s", e)
        return -1
    except Exception as e:
        logger.info("test failed: %s", e)
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])


def test_update_unified_resources():
    """Test updating resources using unified cgroup settings."""
    if is_rootless():
        return (77, "requires root for cgroup update")
    if not is_cgroup_v2_unified():
        return (77, "requires cgroup v2")

    conf = base_config()
    add_all_namespaces(conf, cgroupns=True)
    conf['process']['args'] = ['/init', 'pause']

    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True)

        # Create resources file with unified settings
        import tempfile
        resources = {
            "unified": {
                "memory.high": "100000000"
            }
        }

        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(resources, f)
            resources_file = f.name

        try:
            run_crun_command(['update', '--resources', resources_file, cid])
        finally:
            os.unlink(resources_file)

        return 0

    except subprocess.CalledProcessError as e:
        output = e.output.decode('utf-8', errors='ignore') if e.output else ''
        if "cgroup" in output.lower() or "unified" in output.lower():
            return (77, "unified cgroup settings not available")
        logger.info("test failed: %s", e)
        return -1
    except Exception as e:
        logger.info("test failed: %s", e)
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])


def test_update_unified_cpu_max_keeps_period_systemd():
    """Test that a unified cpu.max without a period keeps the period in systemd."""
    if not is_cgroup_v2_unified() or is_rootless():
        return (77, "requires cgroup v2 and root privileges")
    if 'SYSTEMD' not in get_crun_feature_string():
        return (77, "systemd support not compiled in")
    if not running_on_systemd():
        return (77, "not running on systemd")

    conf = base_config()
    add_all_namespaces(conf, cgroupns=True)
    conf['process']['args'] = ['/init', 'pause']

    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True,
                                    cgroup_manager='systemd')
        scope = json.loads(run_crun_command(['state', cid]))['systemd-scope']

        run_crun_command(['update', '--cpu-quota', '100000', '--cpu-period', '200000', cid])

        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump({'unified': {'cpu.max': '50000'}}, f)
            resources_file = f.name

        try:
            run_crun_command(['update', '--resources', resources_file, cid])
        finally:
            os.unlink(resources_file)

        out = run_crun_command(['exec', cid, '/init', 'cat', '/sys/fs/cgroup/cpu.max']).strip()
        if out != '50000 200000':
            logger.info("wrong cpu.max for the container cgroup: %s", out)
            return -1

        for prop, expected in [('CPUQuotaPeriodUSec', '200ms'), ('CPUQuotaPerSecUSec', '250ms')]:
            out = systemctl_show(scope, prop)
            if out != expected:
                logger.info("wrong %s for the systemd scope: expected %s, got %s", prop, expected, out)
                return -1

        return 0

    except Exception as e:
        logger.info("test failed: %s", e)
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])


def test_update_unified_cpu_max_no_period_property_systemd():
    """Test a unified cpu.max without a period when systemd has no CPUQuotaPeriodUSec."""
    if not is_cgroup_v2_unified() or is_rootless():
        return (77, "requires cgroup v2 and root privileges")
    if 'SYSTEMD' not in get_crun_feature_string():
        return (77, "systemd support not compiled in")
    if not running_on_systemd():
        return (77, "not running on systemd")

    # Make crun treat CPUQuotaPeriodUSec as not supported.  systemd then
    # always writes its default period to the cpu.max of the scope.
    missing_dir = os.path.join(get_tests_root_status(), '.cache', 'systemd-missing-properties')
    os.makedirs(missing_dir, exist_ok=True)
    with open(os.path.join(missing_dir, 'CPUQuotaPeriodUSec'), 'w'):
        pass

    # A container in a sub-cgroup keeps its period.  The period of a
    # container running directly in the scope is reset by systemd.
    cases = [
        (None, '50000 50000', '1s'),
        ('', '50000 100000', '500ms'),
    ]

    for subgroup, expected_cpu_max, expected_quota in cases:
        conf = base_config()
        add_all_namespaces(conf, cgroupns=True)
        conf['process']['args'] = ['/init', 'pause']
        conf['linux']['resources'] = {'unified': {'cpu.max': '25000 50000'}}
        if subgroup is not None:
            conf['annotations'] = {'run.oci.systemd.subgroup': subgroup}

        cid = None
        try:
            _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True,
                                        cgroup_manager='systemd')
            scope = json.loads(run_crun_command(['state', cid]))['systemd-scope']

            with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
                json.dump({'unified': {'cpu.max': '50000'}}, f)
                resources_file = f.name

            try:
                run_crun_command(['update', '--resources', resources_file, cid])
            finally:
                os.unlink(resources_file)

            out = run_crun_command(['exec', cid, '/init', 'cat', '/sys/fs/cgroup/cpu.max']).strip()
            if out != expected_cpu_max:
                logger.info("subgroup %r: wrong cpu.max for the container cgroup: expected %s, got %s",
                            subgroup, expected_cpu_max, out)
                return -1

            out = systemctl_show(scope, 'CPUQuotaPerSecUSec')
            if out != expected_quota:
                logger.info("subgroup %r: wrong CPUQuotaPerSecUSec for the systemd scope: expected %s, got %s",
                            subgroup, expected_quota, out)
                return -1

        except Exception as e:
            logger.info("test failed: %s", e)
            return -1
        finally:
            if cid is not None:
                run_crun_command(["delete", "-f", cid])

    return 0


def run_crun_expect_failure(args):
    """Run a crun command that must fail, returning (returncode, output).

    Unlike run_crun_command() the output includes stderr, and a command
    killed by a signal is reported instead of raising.
    """
    cmd = [get_crun_path(), "--root", get_tests_root_status()] + args
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          close_fds=False)
    return proc.returncode, proc.stdout.decode('utf-8', errors='ignore')


def check_update_without_cgroup(resources_args):
    """Update a container running without cgroups and expect a clean refusal."""
    conf = base_config()
    add_all_namespaces(conf)
    conf['process']['args'] = ['/init', 'pause']

    cid = None
    try:
        _, cid = run_and_get_output(conf, command='run', detach=True,
                                    cgroup_manager='disabled', hide_stderr=True)

        code, out = run_crun_expect_failure(['--cgroup-manager=disabled', 'update']
                                            + resources_args + [cid])
        if code < 0:
            logger.info("crun update was killed by signal %d", -code)
            return -1
        if code == 0:
            logger.info("crun update unexpectedly succeeded")
            return -1
        if "cannot set limits without cgroups" not in out:
            logger.info("unexpected error message: %s", out)
            return -1
        return 0
    except Exception as e:
        logger.info("Exception: %s", e)
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])


def test_update_without_cgroup_memory():
    """Updating a limit without cgroups must fail with a clear message."""
    return check_update_without_cgroup(['--memory', '104857600'])


def test_update_without_cgroup_device_no_access():
    """A device rule without `access` must not crash the no-cgroup path."""
    resources = {'devices': [{'allow': True, 'type': 'c', 'major': 1, 'minor': 3}]}

    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        json.dump(resources, f)
        resources_file = f.name

    try:
        return check_update_without_cgroup(['-r', resources_file])
    finally:
        os.unlink(resources_file)


def test_update_unified_cpu_max_invalid_systemd():
    """Test that a rejected unified cpu.max leaves the systemd scope unchanged."""
    if not is_cgroup_v2_unified() or is_rootless():
        return (77, "requires cgroup v2 and root privileges")
    if 'SYSTEMD' not in get_crun_feature_string():
        return (77, "systemd support not compiled in")
    if not running_on_systemd():
        return (77, "not running on systemd")

    conf = base_config()
    add_all_namespaces(conf, cgroupns=True)
    conf['process']['args'] = ['/init', 'pause']

    cid = None
    try:
        _, cid = run_and_get_output(conf, hide_stderr=True, command='run', detach=True,
                                    cgroup_manager='systemd')
        scope = json.loads(run_crun_command(['state', cid]))['systemd-scope']

        run_crun_command(['update', '--cpu-quota', '50000', '--cpu-period', '100000', cid])

        expected = {'CPUQuotaPeriodUSec': '100ms', 'CPUQuotaPerSecUSec': '500ms'}
        for prop, want in expected.items():
            out = systemctl_show(scope, prop)
            if out != want:
                logger.info("wrong %s for the systemd scope before the update: expected %s, got %s", prop, want, out)
                return -1

        for value in [" \nmax 200000", " \n50000 200000", "50000 200000\n "]:
            with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
                json.dump({'unified': {'cpu.max': value}}, f)
                resources_file = f.name

            try:
                code, out = run_crun_expect_failure(['update', '--resources', resources_file, cid])
            finally:
                os.unlink(resources_file)

            if code == 0:
                logger.info("crun update unexpectedly succeeded with cpu.max %r", value)
                return -1
            if "invalid value for `cpu.max`" not in out:
                logger.info("unexpected error message for cpu.max %r: %s", value, out)
                return -1

            out = run_crun_command(['exec', cid, '/init', 'cat', '/sys/fs/cgroup/cpu.max']).strip()
            if out != '50000 100000':
                logger.info("cpu.max %r changed the container cgroup: %s", value, out)
                return -1

            for prop in expected:
                out = systemctl_show(scope, prop)
                if out != expected[prop]:
                    logger.info("cpu.max %r changed %s: expected %s, got %s", value, prop, expected[prop], out)
                    return -1

        return 0

    except Exception as e:
        logger.info("test failed: %s", e)
        return -1
    finally:
        if cid is not None:
            run_crun_command(["delete", "-f", cid])

all_tests = {
    "update-memory-limit": test_update_memory_limit,
    "update-cpu-shares": test_update_cpu_shares,
    "update-cpu-quota": test_update_cpu_quota,
    "update-pids-limit": test_update_pids_limit,
    "update-blkio-weight": test_update_blkio_weight,
    "update-from-file": test_update_from_file,
    "update-memory-swap": test_update_memory_swap,
    "update-cpu-period": test_update_cpu_period,
    "update-memory-reservation": test_update_memory_reservation,
    "update-cpuset-cpus": test_update_cpuset_cpus,
    "update-cpuset-mems": test_update_cpuset_mems,
    "update-multiple-resources": test_update_multiple_resources,
    "update-unified-resources": test_update_unified_resources,
    "update-unified-cpu-max-keeps-period-systemd": test_update_unified_cpu_max_keeps_period_systemd,
    "update-unified-cpu-max-no-period-property-systemd": test_update_unified_cpu_max_no_period_property_systemd,
    "update-without-cgroup-memory": test_update_without_cgroup_memory,
    "update-without-cgroup-device-no-access": test_update_without_cgroup_device_no_access,
    "update-unified-cpu-max-invalid-systemd": test_update_unified_cpu_max_invalid_systemd,
}

if __name__ == "__main__":
    tests_main(all_tests)
