#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub fn wrap_with_systemd_run_args(session_id: &str, cmd: &[String]) -> Vec<String> {
    let mut args = vec![
        "--user".to_string(),
        "--scope".to_string(),
        "--quiet".to_string(),
        "--unit".to_string(),
        format!("zeroside-{session_id}"),
        "--".to_string(),
    ];
    args.extend(cmd.iter().cloned());
    args
}

pub fn build_wrap_command(
    session_id: &str,
    cmd: &[String],
    no_cgroup: bool,
) -> (String, Vec<String>, bool) {
    if cmd.is_empty() {
        return (String::new(), Vec::new(), false);
    }

    #[cfg(target_os = "linux")]
    {
        if !no_cgroup && systemd_user_scope_available() {
            return (
                "systemd-run".to_string(),
                wrap_with_systemd_run_args(session_id, cmd),
                true,
            );
        }
    }

    #[cfg(not(target_os = "linux"))]
    let _ = (session_id, no_cgroup);

    (cmd[0].clone(), cmd[1..].to_vec(), false)
}

#[cfg(target_os = "linux")]
pub fn systemd_user_scope_available() -> bool {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let Ok(mut child) = Command::new("systemd-run")
        .args(["--user", "--scope", "--quiet", "--", "true"])
        .env(zeroside_core::INTERNAL_ENV_KEY, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_with_systemd_run_args_formats_expected_scope_arguments() {
        let cmd = vec![
            "claude".to_string(),
            "--dangerously-skip-permissions".to_string(),
            "-p".to_string(),
            "hello".to_string(),
        ];
        let args = wrap_with_systemd_run_args("01JABCDEF", &cmd);
        assert_eq!(
            args,
            vec![
                "--user",
                "--scope",
                "--quiet",
                "--unit",
                "zeroside-01JABCDEF",
                "--",
                "claude",
                "--dangerously-skip-permissions",
                "-p",
                "hello",
            ]
        );
    }

    #[test]
    fn build_wrap_command_respects_no_cgroup_and_non_linux_fallback() {
        let cmd = vec!["echo".to_string(), "ok".to_string()];
        let (prog, args, used_cgroup) = build_wrap_command("sess-1", &cmd, true);
        assert_eq!(prog, "echo");
        assert_eq!(args, vec!["ok"]);
        assert!(!used_cgroup);

        #[cfg(not(target_os = "linux"))]
        {
            let (prog2, args2, used_cgroup2) = build_wrap_command("sess-1", &cmd, false);
            assert_eq!(prog2, "echo");
            assert_eq!(args2, vec!["ok"]);
            assert!(!used_cgroup2);
        }

        let (empty_prog, empty_args, empty_cgroup) = build_wrap_command("sess-1", &[], false);
        assert!(empty_prog.is_empty());
        assert!(empty_args.is_empty());
        assert!(!empty_cgroup);
    }

    #[test]
    fn systemd_run_args_and_cgroup_session_parser_roundtrip() {
        let cmd = vec![
            "node".to_string(),
            "--max-old-space-size=4096".to_string(),
            "server.js".to_string(),
            "--".to_string(),
            "--port".to_string(),
            "3000".to_string(),
        ];
        let args = wrap_with_systemd_run_args("01JUNITTEST", &cmd);
        assert_eq!(args[4], "zeroside-01JUNITTEST");
        assert_eq!(args[5], "--");
        assert_eq!(&args[6..], cmd.as_slice());

        let proc_cgroup = format!(
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/{}.scope\n",
            args[4]
        );
        assert_eq!(
            zeroside_providers::process::extract_zeroside_session_from_cgroup(&proc_cgroup)
                .as_deref(),
            Some("01JUNITTEST")
        );
    }
}
