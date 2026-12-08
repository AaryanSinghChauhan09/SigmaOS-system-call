#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! system-call — syscall inspection and tracing summaries.
//!
//! Real implementation inspired by `strace -c`, `/proc/<pid>/syscall`
//! and syscall(2) tables:
//! - x86_64 syscall number → name table.
//! - Parse `/proc/<pid>/syscall` (nr + 6 args + sp + pc, or "running").
//! - Parse `strace -c` summary tables → per-syscall counts/errors/time.
//! - `syscall_name(nr)` lookup, `classify` (read/write/net/proc/fs/ipc).
//! - Live backends: current-syscall of a pid, strace -c on a command.
//!
//! Env: SIGMAOS_STRACE (default "strace"), SIGMAOS_PROC (default "/proc").

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

fn strace_bin() -> String {
    std::env::var("SIGMAOS_STRACE").unwrap_or_else(|_| "strace".into())
}
fn proc_root() -> PathBuf {
    std::env::var("SIGMAOS_PROC")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/proc"))
}

/// Syscall category for grouping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SyscallClass {
    Read,
    Write,
    Network,
    Process,
    FileSystem,
    Memory,
    Ipc,
    Time,
    Signal,
    Security,
    Other,
}

/// x86_64 syscall table (Linux kernel arch/x86/entry/syscalls/syscall_64.tbl).
/// Index = syscall number.
pub const SYSCALL_NAMES: &[&str] = &[
    "read",                   // 0
    "write",                  // 1
    "open",                   // 2
    "close",                  // 3
    "stat",                   // 4
    "fstat",                  // 5
    "lstat",                  // 6
    "poll",                   // 7
    "lseek",                  // 8
    "mmap",                   // 9
    "mprotect",               // 10
    "munmap",                 // 11
    "brk",                    // 12
    "rt_sigaction",           // 13
    "rt_sigprocmask",         // 14
    "rt_sigreturn",           // 15
    "ioctl",                  // 16
    "pread64",                // 17
    "pwrite64",               // 18
    "readv",                  // 19
    "writev",                 // 20
    "access",                 // 21
    "pipe",                   // 22
    "select",                 // 23
    "sched_yield",            // 24
    "mremap",                 // 25
    "msync",                  // 26
    "mincore",                // 27
    "madvise",                // 28
    "shmget",                 // 29
    "shmat",                  // 30
    "shmctl",                 // 31
    "dup",                    // 32
    "dup2",                   // 33
    "pause",                  // 34
    "nanosleep",              // 35
    "getitimer",              // 36
    "alarm",                  // 37
    "setitimer",              // 38
    "getpid",                 // 39
    "sendfile",               // 40
    "socket",                 // 41
    "connect",                // 42
    "accept",                 // 43
    "sendto",                 // 44
    "recvfrom",               // 45
    "sendmsg",                // 46
    "recvmsg",                // 47
    "shutdown",               // 48
    "bind",                   // 49
    "listen",                 // 50
    "getsockname",            // 51
    "getpeername",            // 52
    "socketpair",             // 53
    "setsockopt",             // 54
    "getsockopt",             // 55
    "clone",                  // 56
    "fork",                   // 57
    "vfork",                  // 58
    "execve",                 // 59
    "exit",                   // 60
    "wait4",                  // 61
    "kill",                   // 62
    "uname",                  // 63
    "semget",                 // 64
    "semop",                  // 65
    "semctl",                 // 66
    "shmdt",                  // 67
    "msgget",                 // 68
    "msgsnd",                 // 69
    "msgrcv",                 // 70
    "msgctl",                 // 71
    "fcntl",                  // 72
    "flock",                  // 73
    "fsync",                  // 74
    "fdatasync",              // 75
    "truncate",               // 76
    "ftruncate",              // 77
    "getdents",               // 78
    "getcwd",                 // 79
    "chdir",                  // 80
    "fchdir",                 // 81
    "rename",                 // 82
    "mkdir",                  // 83
    "rmdir",                  // 84
    "creat",                  // 85
    "link",                   // 86
    "unlink",                 // 87
    "symlink",                // 88
    "readlink",               // 89
    "chmod",                  // 90
    "fchmod",                 // 91
    "chown",                  // 92
    "fchown",                 // 93
    "lchown",                 // 94
    "umask",                  // 95
    "gettimeofday",           // 96
    "getrlimit",              // 97
    "getrusage",              // 98
    "sysinfo",                // 99
    "times",                  // 100
    "ptrace",                 // 101
    "getuid",                 // 102
    "syslog",                 // 103
    "getgid",                 // 104
    "setuid",                 // 105
    "setgid",                 // 106
    "geteuid",                // 107
    "getegid",                // 108
    "setpgid",                // 109
    "getppid",                // 110
    "getpgrp",                // 111
    "setsid",                 // 112
    "setreuid",               // 113
    "setregid",               // 114
    "getgroups",              // 115
    "setgroups",              // 116
    "setresuid",              // 117
    "getresuid",              // 118
    "setresgid",              // 119
    "getresgid",              // 120
    "getpgid",                // 121
    "setfsuid",               // 122
    "setfsgid",               // 123
    "getsid",                 // 124
    "capget",                 // 125
    "capset",                 // 126
    "rt_sigpending",          // 127
    "rt_sigtimedwait",        // 128
    "rt_sigqueueinfo",        // 129
    "rt_sigsuspend",          // 130
    "sigaltstack",            // 131
    "utime",                  // 132
    "mknod",                  // 133
    "uselib",                 // 134
    "personality",            // 135
    "ustat",                  // 136
    "statfs",                 // 137
    "fstatfs",                // 138
    "sysfs",                  // 139
    "getpriority",            // 140
    "setpriority",            // 141
    "sched_setparam",         // 142
    "sched_getparam",         // 143
    "sched_setscheduler",     // 144
    "sched_getscheduler",     // 145
    "sched_get_priority_max", // 146
    "sched_get_priority_min", // 147
    "sched_rr_get_interval",  // 148
    "mlock",                  // 149
    "munlock",                // 150
    "mlockall",               // 151
    "munlockall",             // 152
    "vhangup",                // 153
    "modify_ldt",             // 154
    "pivot_root",             // 155
    "_sysctl",                // 156
    "prctl",                  // 157
    "arch_prctl",             // 158
    "adjtimex",               // 159
    "setrlimit",              // 160
    "chroot",                 // 161
    "sync",                   // 162
    "acct",                   // 163
    "settimeofday",           // 164
    "mount",                  // 165
    "umount2",                // 166
    "swapon",                 // 167
    "swapoff",                // 168
    "reboot",                 // 169
    "sethostname",            // 170
    "setdomainname",          // 171
    "iopl",                   // 172
    "ioperm",                 // 173
    "create_module",          // 174
    "init_module",            // 175
    "delete_module",          // 176
    "get_kernel_syms",        // 177
    "query_module",           // 178
    "quotactl",               // 179
    "nfsservctl",             // 180
    "getpmsg",                // 181
    "putpmsg",                // 182
    "afs_syscall",            // 183
    "tuxcall",                // 184
    "security",               // 185
    "gettid",                 // 186
    "readahead",              // 187
    "setxattr",               // 188
    "lsetxattr",              // 189
    "fsetxattr",              // 190
    "getxattr",               // 191
    "lgetxattr",              // 192
    "fgetxattr",              // 193
    "listxattr",              // 194
    "llistxattr",             // 195
    "flistxattr",             // 196
    "removexattr",            // 197
    "lremovexattr",           // 198
    "fremovexattr",           // 199
    "tkill",                  // 200
    "time",                   // 201
    "futex",                  // 202
    "sched_setaffinity",      // 203
    "sched_getaffinity",      // 204
    "set_thread_area",        // 205
    "io_setup",               // 206
    "io_destroy",             // 207
    "io_getevents",           // 208
    "io_submit",              // 209
    "io_cancel",              // 210
    "get_thread_area",        // 211
    "lookup_dcookie",         // 212
    "epoll_create",           // 213
    "epoll_ctl_old",          // 214
    "epoll_wait_old",         // 215
    "remap_file_pages",       // 216
    "getdents64",             // 217
    "set_tid_address",        // 218
    "restart_syscall",        // 219
    "semtimedop",             // 220
    "fadvise64",              // 221
    "timer_create",           // 222
    "timer_settime",          // 223
    "timer_gettime",          // 224
    "timer_getoverrun",       // 225
    "timer_delete",           // 226
    "clock_settime",          // 227
    "clock_gettime",          // 228
    "clock_getres",           // 229
    "clock_nanosleep",        // 230
    "exit_group",             // 231
    "epoll_wait",             // 232
    "epoll_ctl",              // 233
    "tgkill",                 // 234
    "utimes",                 // 235
    "vserver",                // 236
    "mbind",                  // 237
    "set_mempolicy",          // 238
    "get_mempolicy",          // 239
    "mq_open",                // 240
    "mq_unlink",              // 241
    "mq_timedsend",           // 242
    "mq_timedreceive",        // 243
    "mq_notify",              // 244
    "mq_getsetattr",          // 245
    "kexec_load",             // 246
    "waitid",                 // 247
    "add_key",                // 248
    "request_key",            // 249
    "keyctl",                 // 250
    "ioprio_set",             // 251
    "ioprio_get",             // 252
    "inotify_init",           // 253
    "inotify_add_watch",      // 254
    "inotify_rm_watch",       // 255
    "migrate_pages",          // 256
    "openat",                 // 257
    "mkdirat",                // 258
    "mknodat",                // 259
    "fchownat",               // 260
    "futimesat",              // 261
    "newfstatat",             // 262
    "unlinkat",               // 263
    "renameat",               // 264
    "linkat",                 // 265
    "symlinkat",              // 266
    "readlinkat",             // 267
    "fchmodat",               // 268
    "faccessat",              // 269
    "pselect6",               // 270
    "ppoll",                  // 271
    "unshare",                // 272
    "set_robust_list",        // 273
    "get_robust_list",        // 274
    "splice",                 // 275
    "tee",                    // 276
    "sync_file_range",        // 277
    "vmsplice",               // 278
    "move_pages",             // 279
    "utimensat",              // 280
    "epoll_pwait",            // 281
    "signalfd",               // 282
    "timerfd_create",         // 283
    "eventfd",                // 284
    "fallocate",              // 285
    "timerfd_settime",        // 286
    "timerfd_gettime",        // 287
    "accept4",                // 288
    "signalfd4",              // 289
    "eventfd2",               // 290
    "epoll_create1",          // 291
    "dup3",                   // 292
    "pipe2",                  // 293
    "inotify_init1",          // 294
    "preadv",                 // 295
    "pwritev",                // 296
    "rt_tgsigqueueinfo",      // 297
    "perf_event_open",        // 298
    "recvmmsg",               // 299
    "fanotify_init",          // 300
    "fanotify_mark",          // 301
    "prlimit64",              // 302
    "name_to_handle_at",      // 303
    "open_by_handle_at",      // 304
    "clock_adjtime",          // 305
    "syncfs",                 // 306
    "sendmmsg",               // 307
    "setns",                  // 308
    "getcpu",                 // 309
    "process_vm_readv",       // 310
    "process_vm_writev",      // 311
    "kcmp",                   // 312
    "finit_module",           // 313
    "sched_setattr",          // 314
    "sched_getattr",          // 315
    "renameat2",              // 316
    "seccomp",                // 317
    "getrandom",              // 318
    "memfd_create",           // 319
    "kexec_file_load",        // 320
    "bpf",                    // 321
    "execveat",               // 322
    "userfaultfd",            // 323
    "membarrier",             // 324
    "mlock2",                 // 325
    "copy_file_range",        // 326
    "preadv2",                // 327
    "pwritev2",               // 328
    "pkey_mprotect",          // 329
    "pkey_alloc",             // 330
    "pkey_free",              // 331
    "statx",                  // 332
    "io_pgetevents",          // 333
    "rseq",                   // 334
];

/// Look up syscall name by number.
pub fn syscall_name(nr: u64) -> Option<&'static str> {
    SYSCALL_NAMES.get(nr as usize).copied()
}

/// Find syscall number by name.
pub fn syscall_number(name: &str) -> Option<u64> {
    SYSCALL_NAMES
        .iter()
        .position(|&n| n == name)
        .map(|i| i as u64)
}

/// Classify a syscall by name into a coarse category.
pub fn classify(name: &str) -> SyscallClass {
    match name {
        "read" | "pread64" | "readv" | "preadv" | "preadv2" | "recvfrom" | "recvmsg"
        | "recvmmsg" => SyscallClass::Read,
        "write" | "pwrite64" | "writev" | "pwritev" | "pwritev2" | "sendfile" | "sendto"
        | "sendmsg" | "sendmmsg" => SyscallClass::Write,
        "socket" | "connect" | "accept" | "accept4" | "bind" | "listen" | "shutdown"
        | "getsockname" | "getpeername" | "socketpair" | "setsockopt" | "getsockopt" => {
            SyscallClass::Network
        }
        "clone" | "fork" | "vfork" | "execve" | "execveat" | "exit" | "exit_group" | "wait4"
        | "waitid" | "kill" | "tkill" | "tgkill" | "getpid" | "gettid" | "getppid" | "getuid"
        | "getgid" | "geteuid" | "getegid" | "setuid" | "setgid" | "setpgid" | "setsid"
        | "ptrace" | "prctl" | "arch_prctl" | "set_tid_address" | "set_robust_list"
        | "get_robust_list" | "restart_syscall" | "unshare" | "setns" => SyscallClass::Process,
        "open" | "openat" | "creat" | "close" | "stat" | "fstat" | "lstat" | "newfstatat"
        | "statx" | "access" | "faccessat" | "truncate" | "ftruncate" | "rename" | "renameat"
        | "renameat2" | "mkdir" | "mkdirat" | "rmdir" | "unlink" | "unlinkat" | "link"
        | "linkat" | "symlink" | "symlinkat" | "readlink" | "readlinkat" | "chmod" | "fchmod"
        | "fchmodat" | "chown" | "fchown" | "fchownat" | "lchown" | "umask" | "getcwd"
        | "chdir" | "fchdir" | "mount" | "umount2" | "pivot_root" | "chroot" | "sync"
        | "syncfs" | "sync_file_range" | "fsync" | "fdatasync" | "statfs" | "fstatfs" | "ustat"
        | "quotactl" | "setxattr" | "lsetxattr" | "fsetxattr" | "getxattr" | "lgetxattr"
        | "fgetxattr" | "listxattr" | "llistxattr" | "flistxattr" | "removexattr"
        | "lremovexattr" | "fremovexattr" | "utime" | "utimes" | "utimensat" | "fallocate"
        | "name_to_handle_at" | "open_by_handle_at" | "fanotify_init" | "fanotify_mark"
        | "inotify_init" | "inotify_init1" | "inotify_add_watch" | "inotify_rm_watch"
        | "getdents" | "getdents64" => SyscallClass::FileSystem,
        "mmap" | "munmap" | "mprotect" | "mremap" | "msync" | "mincore" | "madvise" | "brk"
        | "mlock" | "munlock" | "mlockall" | "munlockall" | "mlock2" | "migrate_pages"
        | "move_pages" | "mbind" | "set_mempolicy" | "get_mempolicy" | "process_vm_readv"
        | "process_vm_writev" | "memfd_create" | "pkey_mprotect" | "pkey_alloc" | "pkey_free"
        | "userfaultfd" | "membarrier" => SyscallClass::Memory,
        "ioctl" | "fcntl" | "flock" | "poll" | "ppoll" | "select" | "pselect6" | "epoll_create"
        | "epoll_create1" | "epoll_ctl" | "epoll_wait" | "epoll_pwait" | "epoll_ctl_old"
        | "epoll_wait_old" | "eventfd" | "eventfd2" | "signalfd" | "signalfd4"
        | "timerfd_create" | "timerfd_settime" | "timerfd_gettime" | "io_setup" | "io_destroy"
        | "io_submit" | "io_cancel" | "io_getevents" | "io_pgetevents" | "splice" | "tee"
        | "vmsplice" | "copy_file_range" | "readahead" | "fadvise64" => SyscallClass::Ipc,
        "nanosleep" | "clock_nanosleep" | "clock_gettime" | "clock_getres" | "clock_settime"
        | "clock_adjtime" | "timer_create" | "timer_settime" | "timer_gettime"
        | "timer_getoverrun" | "timer_delete" | "gettimeofday" | "settimeofday" | "adjtimex"
        | "times" | "time" | "alarm" | "getitimer" | "setitimer" | "pause" => SyscallClass::Time,
        "rt_sigaction" | "rt_sigprocmask" | "rt_sigreturn" | "rt_sigpending"
        | "rt_sigtimedwait" | "rt_sigqueueinfo" | "rt_sigsuspend" | "sigaltstack" => {
            SyscallClass::Signal
        }
        "capget"
        | "capset"
        | "syslog"
        | "sysinfo"
        | "getrlimit"
        | "setrlimit"
        | "prlimit64"
        | "getrusage"
        | "getpriority"
        | "setpriority"
        | "sched_setparam"
        | "sched_getparam"
        | "sched_setscheduler"
        | "sched_getscheduler"
        | "sched_get_priority_max"
        | "sched_get_priority_min"
        | "sched_rr_get_interval"
        | "sched_setaffinity"
        | "sched_getaffinity"
        | "sched_setattr"
        | "sched_getattr"
        | "ioprio_set"
        | "ioprio_get"
        | "seccomp"
        | "personality"
        | "modify_ldt"
        | "iopl"
        | "ioperm"
        | "kexec_load"
        | "kexec_file_load"
        | "init_module"
        | "delete_module"
        | "finit_module"
        | "bpf"
        | "perf_event_open"
        | "lookup_dcookie"
        | "acct"
        | "swapon"
        | "swapoff"
        | "reboot"
        | "sethostname"
        | "setdomainname"
        | "uselib"
        | "create_module"
        | "get_kernel_syms"
        | "query_module"
        | "nfsservctl"
        | "vhangup"
        | "vserver"
        | "tuxcall"
        | "security"
        | "_sysctl"
        | "sysfs"
        | "getgroups"
        | "setgroups"
        | "getresuid"
        | "setresuid"
        | "getresgid"
        | "setresgid"
        | "setfsuid"
        | "setfsgid"
        | "getpgid"
        | "getsid"
        | "setreuid"
        | "setregid"
        | "semtimedop"
        | "mq_open"
        | "mq_unlink"
        | "mq_timedsend"
        | "mq_timedreceive"
        | "mq_notify"
        | "mq_getsetattr"
        | "shmget"
        | "shmat"
        | "shmctl"
        | "shmdt"
        | "msgget"
        | "msgsnd"
        | "msgrcv"
        | "msgctl"
        | "semget"
        | "semop"
        | "semctl"
        | "keyctl"
        | "add_key"
        | "request_key"
        | "kcmp"
        | "getcpu"
        | "rseq" => SyscallClass::Security,
        _ => SyscallClass::Other,
    }
}

/// A single syscall observation.
#[derive(Debug, Clone)]
pub struct SyscallEvent {
    pub nr: u64,
    pub name: Option<&'static str>,
    pub args: [u64; 6],
    pub sp: u64,
    pub pc: u64,
    /// true if the process was running (not blocked in syscall)
    pub running: bool,
}

/// Parse `/proc/<pid>/syscall` content.
/// Format: "<nr> <arg1> .. <arg6> <sp> <pc>" or "running".
pub fn parse_proc_syscall(text: &str) -> Option<SyscallEvent> {
    let t = text.trim();
    if t == "running" {
        return Some(SyscallEvent {
            nr: u64::MAX,
            name: None,
            args: [0; 6],
            sp: 0,
            pc: 0,
            running: true,
        });
    }
    let toks: Vec<&str> = t.split_whitespace().collect();
    if toks.len() < 9 {
        return None;
    }
    // /proc/*/syscall: nr is decimal, args/sp/pc are hex (0x...)
    fn num(t: &str) -> Option<u64> {
        if let Some(h) = t.strip_prefix("0x") {
            u64::from_str_radix(h, 16).ok()
        } else {
            t.parse().ok()
        }
    }
    let nr: u64 = toks[0].parse().ok()?;
    let mut args = [0u64; 6];
    for (i, slot) in args.iter_mut().enumerate() {
        *slot = toks.get(1 + i).and_then(|t| num(t)).unwrap_or(0);
    }
    let sp: u64 = toks.get(7).and_then(|t| num(t)).unwrap_or(0);
    let pc: u64 = toks.get(8).and_then(|t| num(t)).unwrap_or(0);
    Some(SyscallEvent {
        nr,
        name: syscall_name(nr),
        args,
        sp,
        pc,
        running: false,
    })
}

/// Read the current syscall of a pid (may need privileges for other uids).
pub fn current_syscall(pid: u32) -> Option<SyscallEvent> {
    let text = std::fs::read_to_string(proc_root().join(pid.to_string()).join("syscall")).ok()?;
    parse_proc_syscall(&text)
}

/// One row of `strace -c` output.
#[derive(Debug, Clone)]
pub struct StraceRow {
    pub pct_time: f64,
    pub seconds: f64,
    pub usecs_per_call: f64,
    pub calls: u64,
    pub errors: u64,
    pub syscall: String,
}

/// Parse `strace -c` summary table.
/// Format: `% time     seconds  usecs/call     calls    errors syscall`
/// then `------ ----------- ----------- --------- --------- ----------------`
/// then rows, then `100.00    0.001           1       1000         0 total`.
pub fn parse_strace_c(text: &str) -> Vec<StraceRow> {
    let mut rows = vec![];
    let mut in_table = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('%') && t.contains("time") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if t.starts_with('-') {
            continue; // separator
        }
        if t.is_empty() {
            continue;
        }
        // rows: " 11.11    0.000           0         10         0 read"
        // errors column is blank when 0 → 5 fields; nonzero → 6 fields.
        // total row ends with "total"
        let f: Vec<&str> = t.split_whitespace().collect();
        if f.len() < 5 {
            continue;
        }
        let pct: f64 = f[0].parse().unwrap_or(0.0);
        let secs: f64 = f[1].parse().unwrap_or(0.0);
        let usec: f64 = f[2].parse().unwrap_or(0.0);
        let calls: u64 = f[3].parse().unwrap_or(0);
        let (errors, name_start) = if f.len() >= 6 {
            (f[4].parse().unwrap_or(0), 5)
        } else {
            (0, 4)
        };
        let name = f[name_start..].join(" ");
        if name == "total" || name == "syscall" {
            continue;
        }
        rows.push(StraceRow {
            pct_time: pct,
            seconds: secs,
            usecs_per_call: usec,
            calls,
            errors,
            syscall: name,
        });
    }
    rows
}

/// Run `strace -c -f <cmd...>` and return parsed summary.
/// `strace -c` writes its summary table to stderr at process exit.
pub fn strace_summary(argv: &[String]) -> std::io::Result<Vec<StraceRow>> {
    let mut cmd = Command::new(strace_bin());
    cmd.args(["-c", "-f"]);
    cmd.args(argv);
    let out = cmd.output()?;
    let text = String::from_utf8_lossy(&out.stderr);
    Ok(parse_strace_c(&text))
}

/// Aggregate counts by syscall class.
pub fn class_totals(rows: &[StraceRow]) -> BTreeMap<SyscallClass, u64> {
    let mut m = BTreeMap::new();
    for r in rows {
        let cls = classify(&r.syscall);
        *m.entry(cls).or_insert(0) += r.calls;
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_lookup() {
        assert_eq!(syscall_name(0), Some("read"));
        assert_eq!(syscall_name(1), Some("write"));
        assert_eq!(syscall_name(257), Some("openat"));
        assert_eq!(syscall_name(334), Some("rseq"));
        assert_eq!(syscall_name(9999), None);
        assert_eq!(syscall_number("openat"), Some(257));
    }

    #[test]
    fn classify_common() {
        assert_eq!(classify("read"), SyscallClass::Read);
        assert_eq!(classify("socket"), SyscallClass::Network);
        assert_eq!(classify("mmap"), SyscallClass::Memory);
        assert_eq!(classify("openat"), SyscallClass::FileSystem);
        assert_eq!(classify("clone"), SyscallClass::Process);
        assert_eq!(classify("nanosleep"), SyscallClass::Time);
    }

    #[test]
    fn proc_syscall_parse() {
        let t =
            "0 0x3 0x75b613925000 0x20000 0x22 0x0 0x75b61399f440 0x7ffefd5d9c08 0x75b61371bcf1\n";
        let e = parse_proc_syscall(t).unwrap();
        assert_eq!(e.nr, 0);
        assert_eq!(e.name, Some("read"));
        assert_eq!(e.args[0], 3);
        assert_eq!(e.sp, 0x7ffefd5d9c08);
        assert!(!e.running);
    }

    #[test]
    fn proc_syscall_running() {
        let e = parse_proc_syscall("running\n").unwrap();
        assert!(e.running);
        assert_eq!(e.nr, u64::MAX);
    }

    #[test]
    fn strace_c_parse() {
        let t = "% time     seconds  usecs/call     calls    errors syscall\n\
                 ------ ----------- ----------- --------- --------- ----------------\n\
                  60.00    0.006           3      2000         0 read\n\
                  30.00    0.003           1      3000         5 write\n\
                  10.00    0.001           0      1000         0 close\n\
                 100.00    0.010           2      6000         5 total\n";
        let rows = parse_strace_c(t);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].syscall, "read");
        assert_eq!(rows[0].calls, 2000);
        assert_eq!(rows[1].errors, 5);
        let tot = class_totals(&rows);
        assert_eq!(tot[&SyscallClass::Read], 2000);
        assert_eq!(tot[&SyscallClass::Write], 3000);
    }
}
