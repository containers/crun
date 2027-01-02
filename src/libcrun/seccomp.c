/*
 * crun - OCI runtime written in C
 *
 * Copyright (C) 2017, 2018, 2019 Giuseppe Scrivano <giuseppe@scrivano.org>
 * crun is free software; you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation; either version 2.1 of the License, or
 * (at your option) any later version.
 *
 * crun is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with crun.  If not, see <http://www.gnu.org/licenses/>.
 */

#define _GNU_SOURCE

#include <config.h>
#include "seccomp.h"
#include "linux.h"
#include "utils.h"
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <sched.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/stat.h>
#include <sys/mman.h>

#ifdef HAVE_BLAKE3
#  include <blake3.h>
#else
#  include "blake3/blake3.h"
#endif

#if HAVE_STDATOMIC_H
#  include <stdatomic.h>
#  ifndef HAVE_ATOMIC_INT
#    define atomic_int volatile int
#  endif
#endif

#ifdef HAVE_SECCOMP
#  include <seccomp.h>
#endif
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#ifndef __NR_seccomp
#  define __NR_seccomp 0xffff // seccomp syscall number unknown for this architecture
#endif

#ifndef MFD_NOEXEC_SEAL
#  define MFD_NOEXEC_SEAL 0x0008U
#endif

#ifndef SECCOMP_SET_MODE_STRICT
#  define SECCOMP_SET_MODE_STRICT 0
#endif

#ifndef SECCOMP_SET_MODE_FILTER
#  define SECCOMP_SET_MODE_FILTER 1
#endif

#ifndef SECCOMP_FILTER_FLAG_TSYNC
#  define SECCOMP_FILTER_FLAG_TSYNC (1UL << 0)
#endif

#ifndef SECCOMP_FILTER_FLAG_LOG
#  define SECCOMP_FILTER_FLAG_LOG (1UL << 1)
#endif

#ifndef SECCOMP_FILTER_FLAG_SPEC_ALLOW
#  define SECCOMP_FILTER_FLAG_SPEC_ALLOW (1UL << 2)
#endif

#ifndef SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV
#  define SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV (1UL << 5)
#endif

#define SECCOMP_CACHE_DIR ".cache/seccomp"

/* On Linux 5.19.15 x86_64, tmpfs reports 20 bytes + 20 bytes for each entry, so allow
   at least 32 entries.  */
#define MIN_CACHE_DIR_INODE_SIZE (20 + 32 * 20)

/* Heuristic to avoid the cache directory grows indefinitely.  The inode size for
   the directory is proportional to the number of entries it contains and it is
   cheaper to compute than iterating the cache directory.  */
static inline off_t
get_cache_dir_inode_max_size (off_t size_rundir)
{
  return size_rundir * 3 + MIN_CACHE_DIR_INODE_SIZE;
}

static int
syscall_seccomp (unsigned int operation, unsigned int flags, void *args)
{
  return (int) syscall (__NR_seccomp, operation, flags, args);
}

#ifdef HAVE_SECCOMP
static int
get_seccomp_operator (const char *name, enum scmp_compare *op, libcrun_error_t *err)
{
  static const struct
  {
    const char *name;
    enum scmp_compare op;
  } operators[] = {
    { "NE", SCMP_CMP_NE },
    { "LT", SCMP_CMP_LT },
    { "LE", SCMP_CMP_LE },
    { "EQ", SCMP_CMP_EQ },
    { "GE", SCMP_CMP_GE },
    { "GT", SCMP_CMP_GT },
    { "MASKED_EQ", SCMP_CMP_MASKED_EQ },
  };
  const char *p = name;
  size_t i;

  if (! has_prefix (p, "SCMP_CMP_"))
    goto fail;

  p += sizeof ("SCMP_CMP_") - 1;

  for (i = 0; i < sizeof (operators) / sizeof (operators[0]); i++)
    if (strcmp (p, operators[i].name) == 0)
      {
        *op = operators[i].op;
        return 0;
      }

fail:
  return crun_make_error (err, 0, "seccomp get operator `%s`", name);
}

static int
get_seccomp_action (const char *name, int errno_ret, uint32_t *action, libcrun_error_t *err)
{
  static const struct
  {
    const char *name;
    uint32_t action;
  } actions[] = {
    { "ALLOW", SCMP_ACT_ALLOW },
    { "KILL", SCMP_ACT_KILL },
    { "TRAP", SCMP_ACT_TRAP },
#  ifdef SCMP_ACT_LOG
    { "LOG", SCMP_ACT_LOG },
#  endif
#  ifdef SCMP_ACT_KILL_PROCESS
    { "KILL_PROCESS", SCMP_ACT_KILL_PROCESS },
#  endif
#  ifdef SCMP_ACT_KILL_THREAD
    { "KILL_THREAD", SCMP_ACT_KILL_THREAD },
#  endif
#  ifdef SCMP_ACT_NOTIFY
    { "NOTIFY", SCMP_ACT_NOTIFY },
#  endif
  };
  const char *p = name;
  size_t i;

  if (! has_prefix (p, "SCMP_ACT_"))
    goto fail;

  p += sizeof ("SCMP_ACT_") - 1;

  /* These two embed errno_ret, so they cannot be looked up in the table.  */
  if (strcmp (p, "ERRNO") == 0)
    {
      *action = SCMP_ACT_ERRNO (errno_ret);
      return 0;
    }
  if (strcmp (p, "TRACE") == 0)
    {
      *action = SCMP_ACT_TRACE (errno_ret);
      return 0;
    }

  for (i = 0; i < sizeof (actions) / sizeof (actions[0]); i++)
    if (strcmp (p, actions[i].name) == 0)
      {
        *action = actions[i].action;
        return 0;
      }

fail:
  return crun_make_error (err, 0, "seccomp get action `%s`", name);
}

#  ifndef HAVE_SECCOMP_EXPORT_BPF_MEM
/* A memfd is not affected by the free space, the write is short only
   when it reaches RLIMIT_FSIZE.  */
static int
export_bpf_to_memfd (scmp_filter_ctx ctx, int memfd, char **bpf, size_t *len, libcrun_error_t *err)
{
  struct rlimit rl;
  int ret;

  ret = seccomp_export_bpf (ctx, memfd);
  if (UNLIKELY (ret < 0))
    return crun_make_error (err, -ret, "seccomp_export_bpf");

  if (UNLIKELY (lseek (memfd, 0, SEEK_SET) < 0))
    return crun_make_error (err, errno, "lseek seccomp memfd");

  ret = read_all_fd (memfd, "seccomp memfd", bpf, len, err);
  if (UNLIKELY (ret < 0))
    return ret;

  ret = getrlimit (RLIMIT_FSIZE, &rl);
  if (UNLIKELY (ret < 0))
    return crun_make_error (err, errno, "getrlimit (RLIMIT_FSIZE)");
  if (UNLIKELY (rl.rlim_cur != RLIM_INFINITY && *len >= rl.rlim_cur))
    return crun_make_error (err, EFBIG, "the seccomp filter exceeds RLIMIT_FSIZE");

  return 0;
}

/* A pipe is not affected by the free space or by RLIMIT_FSIZE, the write
   is short only when it fills the pipe.  */
static int
export_bpf_to_pipe (scmp_filter_ctx ctx, char **bpf, size_t *len, libcrun_error_t *err)
{
  cleanup_close int pipe_r = -1;
  cleanup_close int pipe_w = -1;
  int p[2];
  int ret;

  ret = pipe2 (p, O_CLOEXEC | O_NONBLOCK);
  if (UNLIKELY (ret < 0))
    return crun_make_error (err, errno, "pipe");
  pipe_r = p[0];
  pipe_w = p[1];

  ret = seccomp_export_bpf (ctx, pipe_w);
  if (UNLIKELY (ret < 0))
    return crun_make_error (err, -ret, "seccomp_export_bpf");

  close_and_reset (&pipe_w);

  ret = read_all_fd (pipe_r, "seccomp pipe", bpf, len, err);
  if (UNLIKELY (ret < 0))
    return ret;

  ret = fcntl (pipe_r, F_GETPIPE_SZ);
  if (UNLIKELY (ret < 0))
    return crun_make_error (err, errno, "fcntl (F_GETPIPE_SZ)");
  if (UNLIKELY (*len >= (size_t) ret))
    return crun_make_error (err, 0, "the seccomp filter does not fit in a pipe");

  return 0;
}
#  endif

/* seccomp_export_bpf issues a single write and succeeds even when it is
   short, so retrieve the whole program first and write it with safe_write,
   which fails on ENOSPC or EFBIG instead of leaving a truncated filter.  */
static int
export_bpf (scmp_filter_ctx ctx, int fd, libcrun_error_t *err)
{
  cleanup_free char *bpf = NULL;
  size_t len = 0;
  int ret;

#  ifdef HAVE_SECCOMP_EXPORT_BPF_MEM
  ret = seccomp_export_bpf_mem (ctx, NULL, &len);
  if (UNLIKELY (ret < 0))
    return crun_make_error (err, -ret, "seccomp_export_bpf_mem");

  bpf = xmalloc (len);

  ret = seccomp_export_bpf_mem (ctx, bpf, &len);
  if (UNLIKELY (ret < 0))
    return crun_make_error (err, -ret, "seccomp_export_bpf_mem");
#  else
  cleanup_close int memfd = -1;

#    ifdef HAVE_MEMFD_CREATE
  /* Kernels older than 6.3 reject MFD_NOEXEC_SEAL with EINVAL.  */
  memfd = memfd_create ("seccomp-bpf", MFD_CLOEXEC | MFD_NOEXEC_SEAL);
  if (memfd < 0 && errno == EINVAL)
    memfd = memfd_create ("seccomp-bpf", MFD_CLOEXEC);
#    endif
  if (memfd >= 0)
    ret = export_bpf_to_memfd (ctx, memfd, &bpf, &len, err);
  else
    ret = export_bpf_to_pipe (ctx, &bpf, &len, err);
  if (UNLIKELY (ret < 0))
    return ret;
#  endif

  return safe_write (fd, "seccomp.bpf", bpf, len, err);
}
#endif /* HAVE_SECCOMP */

static void
make_lowercase (char *str)
{
  while (*str)
    {
      *str = tolower (*str);
      str++;
    }
}

static void
cleanup_seccompp (void *p)
{
#ifdef HAVE_SECCOMP
  scmp_filter_ctx *ctx = (void **) p;
  if (*ctx)
    seccomp_release (*ctx);
#endif
}
#define cleanup_seccomp __attribute__ ((cleanup (cleanup_seccompp)))

int
libcrun_apply_seccomp (int infd, int listener_receiver_fd, const char *receiver_fd_payload,
                       size_t receiver_fd_payload_len, char **seccomp_flags, size_t seccomp_flags_len,
                       libcrun_error_t *err)
{
#ifdef HAVE_SECCOMP
  cleanup_mmap struct libcrun_mmap_s *mmap_region = NULL;
  cleanup_close int listener_fd = -1;
  cleanup_pid int helper_proc = -1;
  struct sock_fprog seccomp_filter;
  cleanup_free char *bpf = NULL;
  unsigned int flags = 0;
  size_t len;
  int ret;

  if (infd < 0)
    return 0;

  if (UNLIKELY (lseek (infd, 0, SEEK_SET) == (off_t) -1))
    return crun_make_error (err, errno, "lseek");

  /* if no seccomp flag was specified use a sane default.  */
  if (seccomp_flags == NULL)
    flags = SECCOMP_FILTER_FLAG_SPEC_ALLOW;
  else
    {
      size_t i = 0;
      for (i = 0; i < seccomp_flags_len; i++)
        {
          if (seccomp_flags[i] == NULL)
            return crun_make_error (err, EINVAL, "seccomp flag is not specified");

          if (strcmp (seccomp_flags[i], "SECCOMP_FILTER_FLAG_TSYNC") == 0)
            flags |= SECCOMP_FILTER_FLAG_TSYNC;
          else if (strcmp (seccomp_flags[i], "SECCOMP_FILTER_FLAG_SPEC_ALLOW") == 0)
            flags |= SECCOMP_FILTER_FLAG_SPEC_ALLOW;
          else if (strcmp (seccomp_flags[i], "SECCOMP_FILTER_FLAG_LOG") == 0)
            flags |= SECCOMP_FILTER_FLAG_LOG;
          else if (strcmp (seccomp_flags[i], "SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV") == 0)
            flags |= SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV;
          else
            return crun_make_error (err, 0, "unknown seccomp option `%s`", seccomp_flags[i]);
        }
    }

  ret = read_all_fd (infd, "seccomp.bpf", &bpf, &len, err);
  if (UNLIKELY (ret < 0))
    return ret;

  seccomp_filter.len = len / 8;
  seccomp_filter.filter = (struct sock_filter *) bpf;

  if (listener_receiver_fd >= 0)
    {
      cleanup_close int memfd = -1;
      atomic_int *fd_received;

#  ifdef SECCOMP_FILTER_FLAG_NEW_LISTENER
      flags |= SECCOMP_FILTER_FLAG_NEW_LISTENER;
#  else
      return crun_make_error (err, 0, "the `SECCOMP_FILTER_FLAG_NEW_LISTENER` flag is not supported");
#  endif

#  ifdef HAVE_MEMFD_CREATE
      memfd = memfd_create ("seccomp-helper-memfd", O_RDWR | MFD_CLOEXEC);
      if (UNLIKELY (memfd < 0))
        return crun_make_error (err, errno, "memfd_create");
#  else
      return crun_make_error (err, ENOSYS, "memfd_create non supported");
#  endif

      ret = ftruncate (memfd, sizeof (atomic_int));
      if (UNLIKELY (ret < 0))
        return crun_make_error (err, errno, "ftruncate seccomp memfd");

      ret = libcrun_mmap (&mmap_region, NULL, sizeof (atomic_int),
                          PROT_WRITE | PROT_READ, MAP_SHARED, memfd, 0, err);
      if (UNLIKELY (ret < 0))
        return ret;

      /* memfd is not needed anymore.  */
      close_and_reset (&memfd);

      fd_received = mmap_region->addr;
      *fd_received = -1;

      /* The helper process shares the fd table with the current process.  */
      helper_proc = syscall_clone (CLONE_FILES | SIGCHLD, NULL);
      if (UNLIKELY (helper_proc < 0))
        return crun_make_error (err, errno, "clone seccomp listener helper process");

      /* helper process.  Wait that the seccomp listener fd is created then send it to the
         receiver fd.  We use the helper process since the seccomp profile could block the
         sendmsg syscall.   Its exit status is an errno value.  */
      if (helper_proc == 0)
        {
          int fd, timeout = 0;

          prctl (PR_SET_PDEATHSIG, SIGKILL);
          for (;;)
            {
              fd = *fd_received;
              if (fd == -1)
                {
                  usleep (1000);

                  /* Do not wait longer than 5 seconds.  */
                  if (timeout++ > 5000)
                    _safe_exit (EINVAL);
                  continue;
                }
#  if ! HAVE_STDATOMIC_H
              /* If stdatomic is not available, force a membarrier and read again.  */
              __sync_synchronize ();
              fd = *fd_received;
#  endif
              break;
            }
          ret = send_fd_to_socket_with_payload (listener_receiver_fd, fd,
                                                receiver_fd_payload,
                                                receiver_fd_payload_len,
                                                err);
          if (UNLIKELY (ret < 0))
            _safe_exit (crun_error_get_errno (err));
          _safe_exit (0);
        }
    }

  ret = syscall_seccomp (SECCOMP_SET_MODE_FILTER, flags, &seccomp_filter);
  if (UNLIKELY (ret < 0))
    {
      /* If any of the flags is not supported, try again without specifying them:  */
      if (errno == EINVAL && listener_receiver_fd < 0)
        ret = syscall_seccomp (SECCOMP_SET_MODE_FILTER, 0, &seccomp_filter);
      if (UNLIKELY (ret < 0))
        return crun_make_error (err, errno, "seccomp (SECCOMP_SET_MODE_FILTER)");
    }

  if (listener_receiver_fd >= 0)
    {
      atomic_int *fd_to_send = mmap_region->addr;
      int status = 0;

      /* Write atomically the listener fd to the shared memory.  No syscalls are used between
         the seccomp listener creation and the write.  */
      *fd_to_send = listener_fd = ret;

      ret = waitpid_ignore_stopped (helper_proc, &status, 0);
      if (UNLIKELY (ret < 0))
        return crun_make_error (err, errno, "waitpid seccomp listener helper process");

      ret = get_process_exit_status (status);
      if (ret != 0)
        return crun_make_error (err, 0, "send listener fd `%d` to receiver", listener_fd);
    }

  return 0;
#else
  return 0;
#endif
}

static bool
seccomp_action_supports_errno (const char *action)
{
  return strcmp (action, "SCMP_ACT_ERRNO") == 0
         || strcmp (action, "SCMP_ACT_TRACE") == 0;
}

/* Calculate a checksum for the specified seccomp configuration.

   Returns:
   < 0 in case of errors
   == 0 the checksum is supported and the value is in OUT.
 */
static int
calculate_seccomp_checksum (runtime_spec_schema_config_linux_seccomp *seccomp, unsigned int seccomp_gen_options, seccomp_checksum_t out, libcrun_error_t *err)
{
  blake3_hasher hasher;
  unsigned char hash[32];
  struct utsname utsbuf;
  size_t i;
  int ret;

  blake3_hasher_init (&hasher);

  /* Every field is framed so that distinct configurations cannot hash to the
     same value: strings carry a presence byte and an explicit length, arrays
     carry their element count, and optional scalars carry a presence byte.
     Everything that influences the generated filter MUST be included here,
     otherwise a stale filter could be served from the cache.  */
#define PROCESS_STRING(X)                                           \
  do                                                                \
    {                                                               \
      const char *str_ = (X);                                       \
      unsigned char present_ = str_ ? 1 : 0;                        \
      size_t len_ = str_ ? strlen (str_) : 0;                       \
      blake3_hasher_update (&hasher, &present_, sizeof (present_)); \
      blake3_hasher_update (&hasher, &len_, sizeof (len_));         \
      if (str_)                                                     \
        blake3_hasher_update (&hasher, str_, len_);                 \
  } while (0)
#define PROCESS_DATA(X)                                   \
  do                                                      \
    {                                                     \
      blake3_hasher_update (&hasher, &(X), sizeof ((X))); \
  } while (0)
#define PROCESS_OPTIONAL_DATA(PRESENT, X)                           \
  do                                                                \
    {                                                               \
      unsigned char present_ = (PRESENT) ? 1 : 0;                   \
      blake3_hasher_update (&hasher, &present_, sizeof (present_)); \
      if (PRESENT)                                                  \
        blake3_hasher_update (&hasher, &(X), sizeof ((X)));         \
  } while (0)
#define PROCESS_COUNT(X)                                        \
  do                                                            \
    {                                                           \
      size_t count_ = (X);                                      \
      blake3_hasher_update (&hasher, &count_, sizeof (count_)); \
  } while (0)

  PROCESS_STRING (PACKAGE_VERSION);

#ifdef HAVE_SECCOMP
  {
    const struct scmp_version *version = seccomp_version ();

    PROCESS_DATA (version->major);
    PROCESS_DATA (version->minor);
    PROCESS_DATA (version->micro);
  }
#endif

  memset (&utsbuf, 0, sizeof (utsbuf));
  ret = uname (&utsbuf);
  if (UNLIKELY (ret != 0))
    return crun_make_error (err, errno, "uname");

  PROCESS_STRING (utsbuf.release);
  PROCESS_STRING (utsbuf.version);
  PROCESS_STRING (utsbuf.machine);

  PROCESS_DATA (seccomp_gen_options);

  /* default_errno_ret is only honoured when present (absent defaults to EPERM).  */
  PROCESS_OPTIONAL_DATA (seccomp->default_errno_ret_present, seccomp->default_errno_ret);
  PROCESS_STRING (seccomp->default_action);

  PROCESS_COUNT (seccomp->flags_len);
  for (i = 0; i < seccomp->flags_len; i++)
    PROCESS_STRING (seccomp->flags[i]);

  PROCESS_COUNT (seccomp->architectures_len);
  for (i = 0; i < seccomp->architectures_len; i++)
    PROCESS_STRING (seccomp->architectures[i]);

  PROCESS_COUNT (seccomp->syscalls_len);
  for (i = 0; i < seccomp->syscalls_len; i++)
    {
      size_t j;

      PROCESS_STRING (seccomp->syscalls[i]->action);

      /* errno_ret is only honoured when present (absent defaults to EPERM).  */
      PROCESS_OPTIONAL_DATA (seccomp->syscalls[i]->errno_ret_present, seccomp->syscalls[i]->errno_ret);

      PROCESS_COUNT (seccomp->syscalls[i]->names_len);
      for (j = 0; j < seccomp->syscalls[i]->names_len; j++)
        PROCESS_STRING (seccomp->syscalls[i]->names[j]);

      PROCESS_COUNT (seccomp->syscalls[i]->args_len);
      for (j = 0; j < seccomp->syscalls[i]->args_len; j++)
        {
          /* index, value and value_two are used unconditionally by the
             generator (absent fields are 0), so hash them in fixed positions.  */
          PROCESS_DATA (seccomp->syscalls[i]->args[j]->index);
          PROCESS_DATA (seccomp->syscalls[i]->args[j]->value);
          PROCESS_DATA (seccomp->syscalls[i]->args[j]->value_two);
          PROCESS_STRING (seccomp->syscalls[i]->args[j]->op);
        }
    }

  blake3_hasher_finalize (&hasher, hash, sizeof (hash));

  for (i = 0; i < 32; i++)
    {
      size_t remaining = sizeof (seccomp_checksum_t) - i * 2;
      ret = snprintf (&out[i * 2], remaining, "%02x", hash[i]);
      if (UNLIKELY (ret != 2))
        return crun_make_error (err, 0, "internal error: static buffer has wrong size");
    }
  out[64] = 0;

#undef PROCESS_STRING
#undef PROCESS_DATA
#undef PROCESS_OPTIONAL_DATA
#undef PROCESS_COUNT
  return 1;
}

static int
open_rundir_dirfd (const char *state_root, libcrun_error_t *err)
{
  cleanup_free char *dir = NULL;
  int dirfd;
  int ret;

  ret = libcrun_get_state_directory (&dir, state_root, NULL, err);
  if (UNLIKELY (ret < 0))
    return ret;

  dirfd = TEMP_FAILURE_RETRY (open (dir, O_PATH | O_DIRECTORY | O_CLOEXEC));
  if (UNLIKELY (dirfd < 0))
    return crun_make_error (err, errno, "open `%s`", dir);

  return dirfd;
}

struct cache_entry
{
  seccomp_checksum_t checksum;
  struct timespec atime;
};

static int
compare_entries_by_atime (const void *a, const void *b)
{
  const struct cache_entry *entry_a = a;
  const struct cache_entry *entry_b = b;
  int ret;

  ret = entry_a->atime.tv_sec - entry_b->atime.tv_sec;
  if (ret)
    return ret;

  return entry_a->atime.tv_nsec - entry_b->atime.tv_nsec;
}

static int
evict_cache (int root_dfd, libcrun_error_t *err)
{
  cleanup_close int cache_dir_fd = -1;
  off_t cache_dir_inode_max_size;
  struct stat st;
  int ret;

  ret = TEMP_FAILURE_RETRY (fstat (root_dfd, &st));
  if (UNLIKELY (ret < 0))
    return crun_make_error (err, errno, "fstat rundir");

  cache_dir_inode_max_size = get_cache_dir_inode_max_size (st.st_size);

  cache_dir_fd = TEMP_FAILURE_RETRY (openat (root_dfd, SECCOMP_CACHE_DIR, O_DIRECTORY | O_CLOEXEC));
  if (UNLIKELY (cache_dir_fd < 0))
    {
      if (errno == ENOENT)
        return 0;
      return crun_make_error (err, errno, "open `%s`", SECCOMP_CACHE_DIR);
    }

  ret = TEMP_FAILURE_RETRY (fstat (cache_dir_fd, &st));
  if (ret == 0 && st.st_size > cache_dir_inode_max_size)
    {
      cleanup_free struct cache_entry *entries = NULL;
      cleanup_dir DIR *d = NULL;
      size_t i, n_entries = 0;
      struct dirent *de;
      int dfd;

      d = fdopendir (cache_dir_fd);
      if (d == NULL)
        return crun_make_error (err, errno, "cannot open seccomp cache directory");
      /* fdopendir owns the fd now.  */
      cache_dir_fd = -1;

      dfd = dirfd (d);
      while ((de = readdir (d)))
        {
          if (de->d_name[0] == '.')
            continue;

          ret = TEMP_FAILURE_RETRY (fstatat (dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW));
          if (UNLIKELY (ret < 0))
            continue;

          /* The cache file is already used, it is pointless to free it.  */
          if (st.st_nlink > 1)
            continue;

          /* If the sticky bit is set, then ignore it.  */
          if (st.st_mode & S_ISVTX)
            continue;

          if (strlen (de->d_name) != sizeof (seccomp_checksum_t) - 1)
            {
              /* No mercy for unknown files.  */
              unlinkat (dfd, de->d_name, 0);
              continue;
            }
          else
            {
              entries = xrealloc (entries, sizeof (struct cache_entry) * (n_entries + 1));

              memcpy (entries[n_entries].checksum, de->d_name, sizeof (seccomp_checksum_t));
              entries[n_entries].atime = st.st_atim;
              n_entries++;
            }
        }

      qsort (entries, n_entries, sizeof (struct cache_entry), compare_entries_by_atime);

      /* Attempt to delete half of them.  */
      for (i = 0; i < (n_entries == 1 ? 1 : n_entries / 2); i++)
        unlinkat (dfd, entries[i].checksum, 0);
    }
  return 0;
}

/* Open the run-directory dirfd and build the "<id>/seccomp.bpf" path
   relative to it.  Returns the (caller-owned) dirfd or a negative error.  */
static int
open_seccomp_bpf_dirfd (libcrun_container_t *container, char **rel_path, libcrun_error_t *err)
{
  int ret;
  int dirfd;

  dirfd = open_rundir_dirfd (container->context ? container->context->state_root : NULL, err);
  if (UNLIKELY (dirfd < 0))
    return dirfd;

  /* relative path to dirfd.  */
  ret = append_paths (rel_path, err, container->context->id, "seccomp.bpf", NULL);
  if (UNLIKELY (ret < 0))
    {
      TEMP_FAILURE_RETRY (close (dirfd));
      return ret;
    }

  return dirfd;
}

static int
store_seccomp_cache (struct libcrun_seccomp_gen_ctx_s *ctx, libcrun_error_t *err)
{
  libcrun_container_t *container = ctx->container;
  cleanup_free char *src_path = NULL;
  cleanup_free char *dest_path = NULL;
  cleanup_close int dirfd = -1;
  int ret;

  if (ctx->options & LIBCRUN_SECCOMP_SKIP_CACHE)
    return 0;

  if (is_empty_string (ctx->checksum))
    return 0;

  dirfd = open_seccomp_bpf_dirfd (container, &src_path, err);
  if (UNLIKELY (dirfd < 0))
    return dirfd;

  ret = append_paths (&dest_path, err, SECCOMP_CACHE_DIR, ctx->checksum, NULL);
  if (UNLIKELY (ret < 0))
    return ret;

  ret = crun_ensure_directory_at (dirfd, SECCOMP_CACHE_DIR, 0700, true, err);
  if (UNLIKELY (ret < 0))
    return ret;

  ret = evict_cache (dirfd, err);
  if (UNLIKELY (ret < 0))
    return ret;

  ret = linkat (dirfd, src_path, dirfd, dest_path, 0);
  if (UNLIKELY (ret < 0 && errno != EEXIST))
    return crun_make_error (err, errno, "link `%s` to `%s`", src_path, dest_path);
  return 0;
}

static inline runtime_spec_schema_config_linux_seccomp *
get_seccomp_configuration (struct libcrun_seccomp_gen_ctx_s *ctx)
{
  if (ctx->container == NULL || ctx->container->container_def == NULL
      || ctx->container->container_def->linux == NULL)
    return 0;

  return ctx->container->container_def->linux->seccomp;
}

/* Whether a seccomp.bpf file is expected to exist for the container.  */
static inline bool
has_seccomp_configuration (struct libcrun_seccomp_gen_ctx_s *ctx)
{
  if (ctx->container == NULL || ctx->container->container_def == NULL
      || ctx->container->container_def->linux == NULL)
    return false;

  return ctx->container->container_def->linux->seccomp != NULL
         || find_annotation (ctx->container, "run.oci.seccomp_bpf_data") != NULL;
}

static int
find_in_cache (struct libcrun_seccomp_gen_ctx_s *ctx, int dirfd, const char *dest_path, bool *created, libcrun_error_t *err)
{
  runtime_spec_schema_config_linux_seccomp *seccomp;
  cleanup_free char *cache_file_path = NULL;
  int ret;

  if (ctx->options & LIBCRUN_SECCOMP_SKIP_CACHE)
    return 0;

  seccomp = get_seccomp_configuration (ctx);
  if (seccomp == NULL)
    return 0;

  /* if the checksum could not be computed, returns early.  */
  ret = calculate_seccomp_checksum (seccomp, ctx->options, ctx->checksum, err);
  if (UNLIKELY (ret < 0))
    return ret;

  ret = append_paths (&cache_file_path, err, SECCOMP_CACHE_DIR, ctx->checksum, NULL);
  if (UNLIKELY (ret < 0))
    return ret;

  ret = TEMP_FAILURE_RETRY (linkat (dirfd, cache_file_path, dirfd, dest_path, 0));
  if (UNLIKELY (ret < 0 && errno != ENOENT))
    return crun_make_error (err, errno, "linkat `%s` to `%s`", cache_file_path, dest_path);

  *created = ret == 0;

  return 0;
}

int
libcrun_generate_seccomp (struct libcrun_seccomp_gen_ctx_s *gen_ctx, libcrun_error_t *err)
{
#ifdef HAVE_SECCOMP
  runtime_spec_schema_config_linux_seccomp *seccomp;
  int ret;
  size_t i;
  cleanup_seccomp scmp_filter_ctx ctx = NULL;
  int default_errno_value = EPERM;
  uint32_t action, default_action;
  const char *def_action = NULL;

  /* The bpf filter was loaded from the cache, nothing to do here.  */
  if (gen_ctx->from_cache)
    return 0;

  if (gen_ctx->container == NULL || gen_ctx->container->container_def == NULL || gen_ctx->container->container_def->linux == NULL)
    return 0;

  seccomp = gen_ctx->container->container_def->linux->seccomp;
  if (seccomp == NULL)
    return 0;

  /* seccomp not available.  */
  if (prctl (PR_GET_SECCOMP, 0, 0, 0, 0) < 0)
    return crun_make_error (err, errno, "prctl");

  def_action = seccomp->default_action;
  if (def_action == NULL)
    return crun_make_error (err, 0, "seccomp misses the default action");

  if (seccomp->default_errno_ret_present)
    {
      if (! seccomp_action_supports_errno (def_action))
        return crun_make_error (err, 0, "errno value specified for action `%s`", def_action);

      default_errno_value = seccomp->default_errno_ret;
    }

  ret = get_seccomp_action (def_action, default_errno_value, &default_action, err);
  if (UNLIKELY (ret < 0))
    return ret;

  ctx = seccomp_init (default_action);
  if (ctx == NULL)
    return crun_make_error (err, 0, "error seccomp_init");

  for (i = 0; i < seccomp->architectures_len; i++)
    {
      uint32_t arch_token;
      const char *arch = seccomp->architectures[i];
      char *end, lowercase_arch[32] = {
        0,
      };

      if (arch == NULL)
        return crun_make_error (err, EINVAL, "seccomp architecture is not specified");

      if (has_prefix (arch, "SCMP_ARCH_"))
        arch += 10;
      end = stpncpy (lowercase_arch, arch, sizeof (lowercase_arch) - 1);
      *end = '\0';
      make_lowercase (lowercase_arch);
#  ifdef SECCOMP_ARCH_RESOLVE_NAME
      arch_token = seccomp_arch_resolve_name (lowercase_arch);
      if (arch_token == 0)
        return crun_make_error (err, 0, "seccomp unknown architecture `%s`", arch);
#  else
      arch_token = SCMP_ARCH_NATIVE;
#  endif
      ret = seccomp_arch_add (ctx, arch_token);
      if (ret < 0 && ret != -EEXIST)
        return crun_make_error (err, -ret, "seccomp adding architecture");
    }

  for (i = 0; i < seccomp->syscalls_len; i++)
    {
      size_t j;
      bool multiple_args = false;
      int errno_ret = EPERM;

      if (seccomp->syscalls[i]->errno_ret_present)
        {
          if (! seccomp_action_supports_errno (seccomp->syscalls[i]->action))
            return crun_make_error (err, 0, "errno value specified for action `%s`", seccomp->syscalls[i]->action);
          errno_ret = seccomp->syscalls[i]->errno_ret;
        }

      ret = get_seccomp_action (seccomp->syscalls[i]->action, errno_ret, &action, err);
      if (UNLIKELY (ret < 0))
        return ret;

      if (action == default_action)
        continue;

      /* The argument indices do not depend on the syscall name, so validate
         them once per entry.  Doing it here also makes an invalid index an
         error even when every name below is unknown and skipped.  */
      if (seccomp->syscalls[i]->args != NULL)
        {
          uint32_t count[6] = {};
          size_t k;

          for (k = 0; k < seccomp->syscalls[i]->args_len; k++)
            {
              uint32_t index = seccomp->syscalls[i]->args[k]->index;

              if (index >= 6)
                return crun_make_error (err, 0, "invalid seccomp index `%u`", index);

              count[index]++;
              if (count[index] > 1)
                multiple_args = true;
            }
        }

      for (j = 0; j < seccomp->syscalls[i]->names_len; j++)
        {
          int syscall;
          const char *name = seccomp->syscalls[i]->names[j];
          char *endptr;
          long syscall_num;

          if (UNLIKELY (name == NULL))
            {
              if (gen_ctx->options & LIBCRUN_SECCOMP_FAIL_UNKNOWN_SYSCALL)
                return crun_make_error (err, 0, "invalid seccomp syscall (null)");

              libcrun_warning ("null seccomp syscall ignored");
              continue;
            }

          /* Try to parse as a numeric syscall identifier first.  */
          errno = 0;
          syscall_num = strtol (name, &endptr, 10);
          if (endptr != name && *endptr == '\0' && errno == 0 && syscall_num >= 0 && syscall_num <= INT_MAX)
            {
              syscall = (int) syscall_num;
            }
          else
            {
              /* Not a valid number, try name resolution.  */
              syscall = seccomp_syscall_resolve_name (name);

              if (UNLIKELY (syscall == __NR_SCMP_ERROR))
                {
                  if (gen_ctx->options & LIBCRUN_SECCOMP_FAIL_UNKNOWN_SYSCALL)
                    return crun_make_error (err, 0, "invalid seccomp syscall `%s`", name);

                  libcrun_warning ("unknown seccomp syscall `%s` ignored", name);
                  continue;
                }
            }

          if (seccomp->syscalls[i]->args == NULL)
            {
              ret = seccomp_rule_add (ctx, action, syscall, 0);
              if (UNLIKELY (ret < 0))
                return crun_make_error (err, -ret, "seccomp_rule_add `%s`", name);
            }
          else
            {
              size_t k;

              /* If multiple rules refer to the same argument, treat the rules are in OR.

                 Note this is not limited to the repeated argument: once any index
                 is repeated, every condition of the entry becomes a rule of its
                 own, so conditions on distinct indices stop being ANDed together.
                 The OCI runtime specification does not define how conditions
                 combine, and this matches what runc does; see
                 https://github.com/opencontainers/runc/issues/2735.  */
              if (multiple_args)
                {
                  size_t r;

                  for (r = 0; r < seccomp->syscalls[i]->args_len; r++)
                    {
                      struct scmp_arg_cmp arg_cmp;
                      char *op = seccomp->syscalls[i]->args[r]->op;

                      arg_cmp.arg = seccomp->syscalls[i]->args[r]->index;
                      ret = get_seccomp_operator (op, &arg_cmp.op, err);
                      if (UNLIKELY (ret < 0))
                        return ret;
                      arg_cmp.datum_a = seccomp->syscalls[i]->args[r]->value;
                      arg_cmp.datum_b = seccomp->syscalls[i]->args[r]->value_two;

                      ret = seccomp_rule_add_array (ctx, action, syscall, 1, &arg_cmp);
                      if (UNLIKELY (ret < 0))
                        return crun_make_error (err, -ret, "seccomp_rule_add_array");
                    }
                }
              else
                {
                  /* No index is repeated, so there are at most 6 distinct arguments.  */
                  const size_t args_len = seccomp->syscalls[i]->args_len;
                  struct scmp_arg_cmp arg_cmp[6];

                  for (k = 0; k < args_len; k++)
                    {
                      char *op = seccomp->syscalls[i]->args[k]->op;

                      arg_cmp[k].arg = seccomp->syscalls[i]->args[k]->index;
                      ret = get_seccomp_operator (op, &(arg_cmp[k].op), err);
                      if (UNLIKELY (ret < 0))
                        return ret;
                      arg_cmp[k].datum_a = seccomp->syscalls[i]->args[k]->value;
                      arg_cmp[k].datum_b = seccomp->syscalls[i]->args[k]->value_two;
                    }

                  /* An empty "args" array means the rule is unconditional.  Do not
                     hand over the uninitialized buffer for it.  */
                  ret = seccomp_rule_add_array (ctx, action, syscall, args_len, args_len ? arg_cmp : NULL);
                  if (UNLIKELY (ret < 0))
                    return crun_make_error (err, -ret, "seccomp_rule_add_array");
                }
            }
        }
    }

  if (gen_ctx->fd >= 0)
    {
      ret = export_bpf (ctx, gen_ctx->fd, err);
      if (UNLIKELY (ret < 0))
        return ret;

      return store_seccomp_cache (gen_ctx, err);
    }

  return 0;
#else
  return 0;
#endif
}

int
libcrun_copy_seccomp (struct libcrun_seccomp_gen_ctx_s *gen_ctx, const char *b64_bpf, libcrun_error_t *err)
{
  cleanup_free char *bpf_data = NULL;
  size_t size = 0;
  size_t in_size;
  int consumed;
  int ret;

  in_size = strlen (b64_bpf);
  bpf_data = xmalloc (in_size + 1);

  consumed = base64_decode (b64_bpf, in_size, bpf_data, in_size, &size);
  if (UNLIKELY (consumed != (int) in_size))
    return crun_make_error (err, 0, "invalid seccomp BPF data");

  ret = safe_write (gen_ctx->fd, "seccomp fd", bpf_data, size, err);
  if (UNLIKELY (ret < 0))
    return ret;

  return 0;
}

int
libcrun_open_seccomp_bpf (struct libcrun_seccomp_gen_ctx_s *ctx, int *fd, libcrun_error_t *err)
{
  cleanup_close int dirfd = -1;
  cleanup_free char *dest_path = NULL;
  libcrun_container_t *container = ctx->container;
  int ret;

  ctx->fd = *fd = -1;

  if (container == NULL || container->context == NULL)
    return crun_make_error (err, EINVAL, "invalid internal state");

  dirfd = open_seccomp_bpf_dirfd (container, &dest_path, err);
  if (UNLIKELY (dirfd < 0))
    return dirfd;

  if (ctx->create)
    {
      bool created = false;

      ret = find_in_cache (ctx, dirfd, dest_path, &created, err);
      if (UNLIKELY (ret < 0))
        return ret;

      if (created)
        {
          ctx->from_cache = true;
          goto open_existing_file;
        }

      ret = TEMP_FAILURE_RETRY (openat (dirfd, dest_path, O_CLOEXEC | O_RDWR | O_CREAT, 0700));
      if (UNLIKELY (ret < 0))
        return crun_make_error (err, errno, "open `seccomp.bpf`");
      ctx->fd = *fd = ret;
    }
  else
    {
    open_existing_file:
      ret = TEMP_FAILURE_RETRY (openat (dirfd, dest_path, O_CLOEXEC | O_RDONLY));
      if (UNLIKELY (ret < 0))
        {
          /* The file is missing only when the container has no seccomp
             configuration.  If it is configured, do not run without the filter.  */
          if (errno == ENOENT && ! has_seccomp_configuration (ctx))
            return 0;
          return crun_make_error (err, errno, "open `seccomp.bpf`");
        }
      ctx->fd = *fd = ret;
    }

  return 0;
}
