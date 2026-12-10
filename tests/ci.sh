#!/bin/bash
# Run a single CI test case.  Called from .github/workflows/test.yaml with the
# name of the test (i.e. the value of the "test" matrix entry) as its only
# argument.  Keeping this out of the workflow file means shellcheck and shfmt
# get to look at it.

set -e

test_name=${1:?usage: $0 <test-name>}

# Wrap a command in a collapsible log group, so that the build noise
# and the individual test runs can be told apart.  The group is closed
# on failure as well, so that anything printed afterwards -- the test
# suite log, most of all -- stays outside of it and thus visible.
group() {
    local name=$1 rc=0
    shift
    echo "::group::$name"
    "$@" || rc=$?
    echo "::endgroup::"
    return $rc
}

# Prepare for running the test suite, whose tests use user namespaces
# both rootless and as root.  In the latter case, a container with a
# limited ID mapping cannot access directories owned by unmapped users,
# such as the runner's home directory the source tree is under.
setup_userns() {
    sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
    sudo chmod a+X "$HOME"
}

# Print the test suite log and fail.  Called when a "make check" fails; the
# log is what actually says which test broke and how.
dump_log() {
    cat test-suite.log
    exit 1
}

# Configure and build, with any extra configure arguments in "$@".
build() {
    group configure ./configure --enable-embedded-blake3 --enable-werror --enable-criu "$@"
    group build make -j "$(nproc)"
}

# Configure for one of the emulated cross architecture builds, with any extra
# configure arguments in "$@".  Returns 2, rather than 1, when configure
# itself fails, so that the caller can tell that apart from a build failure.
cross_configure() {
    # --disable-maintainer-mode: the workflow runs autogen.sh natively before
    # entering the emulated container, and make must never decide to rerun the
    # autotools here, where they are very slow.
    ./configure --disable-maintainer-mode --enable-embedded-blake3 \
        --enable-werror "$@" || return 2
}

# Build just the crun binary, for the emulated cross architecture builds.
# Everything is roughly 20x slower under emulation, so nothing else is built,
# and a plain "make crun" does not do: the generated headers are not among
# its prerequisites, so they have to be made first.
cross_make() {
    make -j "$(nproc)" -C libocispec libocispec.la &&
        make git-version.h &&
        make -j "$(nproc)" libcrun.la &&
        make -j "$(nproc)" crun
}

# The cross architecture counterpart of build(), with any extra configure
# arguments in "$@".
cross_build() {
    # The status of each command is checked explicitly: "set -e" does not
    # apply inside a function whose caller looks at its exit status.
    group configure cross_configure "$@" || return
    group build cross_make
}

# Build the container image for the current test from tests/<test>/Dockerfile
# and run it with the repository bind mounted at /crun.  Any extra docker run
# arguments come from "$@".
run_container() {
    local image="crun-$test_name"

    group "docker build" sudo docker build -t "$image" "tests/$test_name"
    sudo docker run --rm -v "${PWD}":/crun "$@" "$image"
}

# The docker run arguments needed by a test that itself runs containers: it
# has to share the host cgroup namespace and see the host cgroup tree.
privileged=(--cgroupns=host --privileged -v "/sys/fs/cgroup:/sys/fs/cgroup:rw,rslave")

# Make the runc integration tests listed in tests/runc-integration-skip.txt
# skipped, by adding a "skip" to each of them in the runc checkout in ./runc,
# or, for an entry which is just a file name, by removing the whole file.
# An entry that does not match any test is an error, so that the list does
# not keep the tests which are gone or renamed.
skip_runc_tests() {
    local line file name
    while IFS= read -r line; do
        [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
        file="runc/tests/integration/${line%%: *}"
        if [[ $line != *": "* ]]; then
            rm "$file" || return
            continue
        fi
        name=${line#*: }
        awk -v t="@test \"$name\" {" '
            $0 == t { print; print "\tskip \"fails with crun\""; found = 1; next }
            { print }
            END { exit !found }
        ' "$file" >"$file.tmp" || {
            echo "no such test: $line" >&2
            return 1
        }
        mv "$file.tmp" "$file" || return
    done <tests/runc-integration-skip.txt
}

# Run the test suite in a VM, with both cgroup managers as root, and
# rootless.  PYTHON, if set, is the Python to run the tests with.
check_in_vm() {
    group configure ./configure --enable-werror --disable-dl ${PYTHON:+PYTHON="$PYTHON"}
    # Without tests/init only the unit tests are run, and they pass.
    if ! grep -qx "BUILD_STATIC_TESTS_TRUE=''" config.log; then
        echo "tests/init cannot be built, is glibc-static installed?" >&2
        exit 1
    fi
    group build make -j "$(nproc)"

    group "tests as root" \
        sudo make check || dump_log
    group "tests as root, systemd cgroup manager" \
        sudo make check-systemd || dump_log
    # Without cgroup delegation, containers run without a cgroup.
    group "tests as rootless" \
        make check || dump_log
}

# Build and install json-c from source, for distributions where it is
# older than the one crun needs.
install_json_c() {
    local version=0.17-20230812
    local sha256=024d302a3aadcbf9f78735320a6d5aedf8b77876c8ac8bbb95081ca55054c7eb
    local dir
    dir=$(mktemp -d)
    curl -sSfL --retry 5 -o "$dir/json-c.tar.gz" \
        "https://github.com/json-c/json-c/archive/refs/tags/json-c-$version.tar.gz"
    sha256sum --strict --check - <<<"$sha256 *$dir/json-c.tar.gz"
    tar -C "$dir" -xzf "$dir/json-c.tar.gz" --strip-components=1
    cmake -S "$dir" -B "$dir/build" -DCMAKE_INSTALL_PREFIX=/usr/local \
        -DBUILD_TESTING=OFF -DBUILD_STATIC_LIBS=OFF
    make -C "$dir/build" -j "$(nproc)"
    sudo make -C "$dir/build" install
    sudo ldconfig
}

# Install the build and test dependencies on Debian 11 or Ubuntu 20.04.
install_old_kernel_deps() {
    # Debian 11 security updates are only in the archive now.
    sudo sed -i 's|security.debian.org/debian-security|archive.debian.org/debian-security|' \
        /etc/apt/sources.list
    sudo apt-get -q -o Acquire::Check-Valid-Until=false update
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -q -y \
        autoconf automake cmake curl gcc git libc6-dev libcap-dev \
        libjson-c-dev libseccomp-dev libsystemd-dev libtool make \
        pkg-config python3.9
    # Ubuntu 20.04 has json-c 0.13.
    if ! pkg-config --atleast-version=0.14 json-c; then
        group "build json-c" install_json_c
    fi
}

case "$test_name" in
disable-systemd)
    build --disable-systemd
    ;;
check)
    setup_userns
    build --disable-dl
    group "man pages" make generate-man
    # Check that autogenerated files that are in git has not changed.
    git diff --exit-code

    group "syntax check" make syntax-check
    group "tests as root" \
        sudo make check ASAN_OPTIONS=detect_leaks=false || dump_log
    group "tests as rootless" \
        make check ASAN_OPTIONS=detect_leaks=false || dump_log
    group "tests as rootless in a user namespace" \
        unshare -r make check ASAN_OPTIONS=detect_leaks=false || dump_log
    ;;
check-sanitizers)
    # Run the test suite against a build with the address and undefined
    # behaviour sanitizers.  The run as root and the rootless one reach
    # different code -- cgroup setup, the mount handling and the user
    # namespace paths above all -- so both are worth doing under them.
    setup_userns
    build --disable-dl --enable-sanitizers

    group "tests as root, sanitizers" \
        sudo make check ASAN_OPTIONS=detect_leaks=false \
        UBSAN_OPTIONS=print_stacktrace=1 || dump_log
    group "tests as rootless, sanitizers" \
        make check ASAN_OPTIONS=detect_leaks=false \
        UBSAN_OPTIONS=print_stacktrace=1 || dump_log
    ;;
check-no-openat2)
    # Run the test suite with openat2(2) forced to fail with
    # ENOSYS, so that the safe_openat() fallback used on kernels
    # older than 5.6 is exercised.  GitHub runners always have a
    # much newer kernel, so this path is otherwise never tested.
    setup_userns
    build --disable-dl
    # Only the root run: without CAP_SYS_ADMIN the helper has to
    # set NO_NEW_PRIVS to install its seccomp filter, and that is
    # inherited by the test containers.
    group "tests as root, openat2 blocked" \
        sudo make check-no-openat2 ASAN_OPTIONS=detect_leaks=false || dump_log
    ;;
check-systemd)
    # Run the test suite with the systemd cgroup manager.  The
    # tests know which of them are specific to one cgroup manager
    # or the other, but by default they only ever exercise the
    # cgroupfs one.
    setup_userns
    build --disable-dl

    group "tests as root, systemd cgroup manager" \
        sudo make check-systemd ASAN_OPTIONS=detect_leaks=false || dump_log

    # The rootless run needs a systemd user session, since that
    # is what rootless crun asks to create the container scope.
    # The runner user never logs in, so nothing starts one:
    # install the session bus, then enable lingering to bring
    # user@$UID.service up, and point the run at its bus.  Ending
    # up in the right cgroup is up to the script, see the comment
    # in tests/run_rootless_systemd.sh.
    group "install dbus-user-session" sudo apt-get install -q -y dbus-user-session
    sudo loginctl enable-linger "$(id -un)"
    XDG_RUNTIME_DIR="/run/user/$(id -u)"
    DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"
    export XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS
    for _ in $(seq 30); do
        test -S "$XDG_RUNTIME_DIR/bus" && break
        sleep 1
    done

    group "tests as rootless, systemd cgroup manager" \
        ./tests/run_rootless_systemd.sh
    ;;
check-cgroup-v1)
    # Run the test suite on a cgroup v1 host.  This runs inside a VM, see
    # the cgroup-v1 job in .github/workflows/test.yaml.
    if [ "$(stat -f -c %T /sys/fs/cgroup)" != tmpfs ]; then
        echo "not a cgroup v1 host" >&2
        exit 1
    fi
    check_in_vm
    ;;
old-kernel-deps)
    # Install the dependencies in the VM of the old-kernel job in
    # .github/workflows/test.yaml.
    install_old_kernel_deps
    ;;
check-old-kernel)
    # Run the test suite on an old kernel, without mount_setattr(2) and
    # other recent features.  This runs inside a VM, see the old-kernel
    # job in .github/workflows/test.yaml.
    # The test suite needs Python 3.9, and Ubuntu 20.04 has 3.8.
    PYTHON=$(command -v python3.9) check_in_vm
    ;;
podman | centos10-build)
    sudo mkdir -p /var/lib/containers /var/tmp
    run_container "${privileged[@]}" \
        -v /var/tmp:/var/tmp:rw -v /var/lib/containers:/var/lib/containers:rw
    ;;
containerd)
    sudo mkdir -p /var/lib/var-containerd
    # Not "${privileged[@]}": this one wants all of /sys, not just the
    # cgroup tree.
    run_container --cgroupns=host --privileged --net host \
        -v /tmp:/tmp:rw -v /var/lib/var-containerd:/var/lib:rw -v /sys:/sys:rw,rslave
    ;;
oci-validation)
    run_container "${privileged[@]}"
    ;;
alpine-build | centos9-build | system-blake3 | krun-build)
    # These only build crun, they never run a container, so they need
    # none of the privileges the tests above do.
    run_container
    ;;
clang-format | clang-check | cppcheck)
    run_container -w /crun
    ;;
enable-shared)
    build --enable-shared
    ;;
bindings)
    # Build the Python and Lua bindings and load each freshly
    # built module.  The bindings link against internal libcrun
    # symbols, so a build here catches API drift and missing
    # exports (e.g. libcrun_container_spec, parse_json_file)
    # before it reaches a release.
    build --enable-shared --with-python-bindings --with-lua-bindings
    export LD_LIBRARY_PATH="$PWD/.libs:$LD_LIBRARY_PATH"
    PYTHONPATH="$PWD/.libs" python3 python/test_python_bindings.py
    LUA_CPATH="$PWD/.libs/?.so;;" lua5.4 lua/test_lua_bindings.lua
    ;;
embedded-blake3)
    build
    ;;
checkpoint-restore)
    build
    # Use check-am (not "make tests/*.trs", which always exits 0
    # regardless of the test result, and not "make check", which
    # recurses into libocispec with the TESTS override).
    group "tests as root" \
        sudo make check-am TESTS=tests/test_checkpoint_restore.py || dump_log
    ;;
runc-integration | runc-integration-rootless)
    # Run the runc integration test suite, from a runc checkout in ./runc,
    # against crun.  This mimics the way runc's own CI runs it, with both
    # the cgroupfs and the systemd cgroup manager.
    build
    sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
    # Make the BFQ I/O scheduler available, if possible, for the
    # "per-device io weight for bfq" test, which is skipped otherwise.
    sudo modprobe bfq || true
    # The test helpers do not need libpathrs, which is not packaged.
    group "build runc test binaries" \
        make -C runc RUNC_BUILDTAGS=-libpathrs test-binaries
    skip_runc_tests

    # A test which hangs should fail on its own, rather than eat up the
    # whole job time.
    export RUNC="$PWD/crun" RUNC_ALLOW_UNSAFE_TESTS=yes BATS_TEST_TIMEOUT=120
    # The tests checking runc specific behavior are not run.
    filter="--filter-tags '!runc-specific'"
    if [ "$test_name" = runc-integration-rootless ]; then
        group "add rootless user" runc/script/setup_rootless.sh
        # Let the rootless user get to the crun binary.
        sudo chmod a+X "$HOME"
        tests="runc/tests/rootless.sh $filter"
    else
        tests="bats -t $filter runc/tests/integration"
    fi

    # Delegate all cgroup v2 controllers to the rootless user's systemd
    # instance.  The default (since systemd v252) is "pids memory cpu".
    sudo mkdir -p /etc/systemd/system/user@.service.d
    printf "[Service]\nDelegate=yes\n" |
        sudo tee /etc/systemd/system/user@.service.d/delegate.conf
    sudo systemctl daemon-reload

    # Some tests need a terminal, which GitHub Actions does not provide,
    # so "script" is used to fake one.  The second run goes ahead even if
    # the first one fails, so that all the failures are seen at once.
    rc=0
    group "tests, cgroupfs cgroup manager" \
        sudo -E PATH="$PATH" script -e -c "$tests" || rc=1
    group "tests, systemd cgroup manager" \
        sudo -E PATH="$PATH" RUNC_USE_SYSTEMD=yes script -e -c "$tests" || rc=1
    exit $rc
    ;;
fuzzing)
    run_container "${privileged[@]}" -e RUN_TIME=300
    ;;
codespell)
    group "install codespell" pip install --break-system-packages codespell==v2.4.1 # Use known version
    codespell
    ;;
ruff)
    group "install ruff" pip install --break-system-packages ruff==0.16.8 # Use known version
    ruff check
    ;;
wasmedge-build)
    run_container "${privileged[@]}" -v containers:/var/lib/containers:rw -w /crun
    ;;
cross-static)
    cross_build || {
        cat config.log
        exit 1
    }
    ;;
cross-shared)
    # A shared build that cannot be configured is not treated as a failure,
    # which is what the exit status of 2 from cross_configure means here.
    # --disable-static: without it libtool compiles every object twice, PIC
    # and non-PIC, and the non-PIC ones are the static job's business.
    cross_build --enable-shared --disable-static || test $? -eq 2
    ;;
*)
    echo "unknown test: $test_name" >&2
    exit 1
    ;;
esac
