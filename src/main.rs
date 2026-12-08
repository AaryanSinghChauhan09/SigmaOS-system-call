#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! sigmaos-system-call — syscall inspection tool.

use std::process::ExitCode;
use system_call as lib;

fn usage() -> ! {
    eprintln!("usage: sigmaos-system-call <cmd> [args]");
    eprintln!("  name <nr>             syscall name for number");
    eprintln!("  nr <name>             syscall number for name");
    eprintln!("  class <name|nr>       syscall class");
    eprintln!("  current <pid>         current syscall of a pid (/proc)");
    eprintln!("  trace <cmd...>        strace -c summary of a command");
    std::process::exit(2);
}

fn class_name(c: lib::SyscallClass) -> &'static str {
    match c {
        lib::SyscallClass::Read => "read",
        lib::SyscallClass::Write => "write",
        lib::SyscallClass::Network => "network",
        lib::SyscallClass::Process => "process",
        lib::SyscallClass::FileSystem => "filesystem",
        lib::SyscallClass::Memory => "memory",
        lib::SyscallClass::Ipc => "ipc",
        lib::SyscallClass::Time => "time",
        lib::SyscallClass::Signal => "signal",
        lib::SyscallClass::Security => "security",
        lib::SyscallClass::Other => "other",
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        usage();
    }
    match args[1].as_str() {
        "name" if args.len() == 3 => match args[2].parse::<u64>() {
            Ok(nr) => match lib::syscall_name(nr) {
                Some(n) => {
                    println!("{n}");
                    ExitCode::SUCCESS
                }
                None => ExitCode::FAILURE,
            },
            Err(_) => usage(),
        },
        "nr" if args.len() == 3 => match lib::syscall_number(&args[2]) {
            Some(n) => {
                println!("{n}");
                ExitCode::SUCCESS
            }
            None => ExitCode::FAILURE,
        },
        "class" if args.len() == 3 => {
            // accept syscall name or number
            let name = args[2]
                .parse::<u64>()
                .ok()
                .and_then(lib::syscall_name)
                .or_else(|| lib::syscall_number(&args[2]).and_then(lib::syscall_name));
            match name {
                Some(n) => {
                    println!("{}", class_name(lib::classify(n)));
                    ExitCode::SUCCESS
                }
                None => {
                    // maybe a class name already
                    println!("unknown syscall {}", args[2]);
                    ExitCode::FAILURE
                }
            }
        }
        "current" if args.len() == 3 => match args[2].parse::<u32>() {
            Ok(pid) => match lib::current_syscall(pid) {
                Some(e) if e.running => {
                    println!("pid {pid}: running (not in syscall)");
                    ExitCode::SUCCESS
                }
                Some(e) => {
                    println!(
                        "pid {pid}: nr={} name={} args={:?} pc={:#x}",
                        e.nr,
                        e.name.unwrap_or("?"),
                        e.args,
                        e.pc
                    );
                    ExitCode::SUCCESS
                }
                None => {
                    eprintln!("cannot read /proc/{pid}/syscall (permissions?)");
                    ExitCode::FAILURE
                }
            },
            Err(_) => usage(),
        },
        "trace" if args.len() >= 3 => {
            let argv: Vec<String> = args[2..].to_vec();
            match lib::strace_summary(&argv) {
                Ok(rows) => {
                    if rows.is_empty() {
                        println!("(no syscall summary captured)");
                    } else {
                        println!(
                            "{:>6} {:>10} {:>12} {:>8} {:>6}  syscall",
                            "%time", "seconds", "usecs/call", "calls", "errs"
                        );
                        for r in &rows {
                            println!(
                                "{:>6.2} {:>10.6} {:>12.1} {:>8} {:>6}  {}",
                                r.pct_time,
                                r.seconds,
                                r.usecs_per_call,
                                r.calls,
                                r.errors,
                                r.syscall
                            );
                        }
                        let totals = lib::class_totals(&rows);
                        println!("-- by class --");
                        for (c, n) in totals {
                            println!("  {:<12} {}", class_name(c), n);
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => usage(),
    }
}
