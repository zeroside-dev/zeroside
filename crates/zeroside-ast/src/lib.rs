use brush_parser::ast;
use serde::{Deserialize, Serialize};
use std::io::Cursor;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandIntent {
    /// Read-only or normal command that requires no snapshot/diff on the hook hot path.
    ReadOnlyFastPath,
    /// Structured package manager install (`brew install`, `npm i -g`, `uv tool install`, etc.).
    PkgInstall { manager: String },
    /// Unstructured script or binary install (`curl ... | sh`, `make install`).
    ScriptInstall,
    /// Container or compose lifecycle operation (`docker run`, `docker compose up`).
    ContainerOp,
    /// Simulator, emulator, or local VM operation (`xcrun simctl`, `colima`, `orbctl`, `emulator`).
    SimulatorOp,
    /// Git worktree mutation (`git worktree add/remove`).
    WorktreeOp,
    /// Background daemon or service manager operation (`brew services`, `launchctl`, `pm2`).
    ServiceOp,
    /// Explicit background execution (`&`, `nohup`, `setsid`, `tmux new -d`).
    BackgroundProcess,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandAnalysis {
    pub intents: Vec<CommandIntent>,
    pub parsed_with_ast: bool,
}

impl CommandAnalysis {
    pub fn is_fast_path(&self) -> bool {
        self.intents.is_empty()
            || self
                .intents
                .iter()
                .all(|i| matches!(i, CommandIntent::ReadOnlyFastPath))
    }
}

/// Parses a POSIX/Bash shell command string into an AST using `brush-parser`
/// and extracts side-effect intents for the hook fast path.
pub fn analyze_shell_command(command: &str) -> CommandAnalysis {
    analyze_shell_command_depth(command, 0)
}

fn analyze_shell_command_depth(command: &str, depth: usize) -> CommandAnalysis {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return CommandAnalysis {
            intents: vec![CommandIntent::ReadOnlyFastPath],
            parsed_with_ast: true,
        };
    }

    let options = brush_parser::ParserOptions::default();
    let mut parser = brush_parser::Parser::new(Cursor::new(trimmed), &options);

    match parser.parse_program() {
        Ok(program) => {
            let mut intents = Vec::new();
            visit_program(&program, &mut intents, depth);
            dedup_intents(&mut intents);
            if intents.is_empty() {
                intents.push(CommandIntent::ReadOnlyFastPath);
            }
            CommandAnalysis {
                intents,
                parsed_with_ast: true,
            }
        }
        Err(_) => {
            // Fall back to lightweight token scan if a command uses exotic zsh/non-bash syntax.
            let mut intents = Vec::new();
            let tokens: Vec<String> = trimmed.split_whitespace().map(unquote_shell_word).collect();
            classify_simple_tokens(&tokens, &mut intents, depth);
            dedup_intents(&mut intents);
            if intents.is_empty() {
                intents.push(CommandIntent::ReadOnlyFastPath);
            }
            CommandAnalysis {
                intents,
                parsed_with_ast: false,
            }
        }
    }
}

/// Extracts the effective shell command from an `argv` slice (used by `zeroside wrap`).
///
/// If `argv` invokes a shell with `-c` / `-lc` (e.g. `["sh", "-c", "..."]`,
/// `["/bin/bash", "-lc", "..."]`, `["zsh", "-c", "..."]`), returns the inner script string.
/// Otherwise joins `argv` into a cleanly shell-quoted command line.
pub fn extract_command_from_argv(argv: &[String]) -> String {
    if argv.is_empty() {
        return String::new();
    }

    let bin = argv[0].rsplit('/').next().unwrap_or(&argv[0]);
    if matches!(bin, "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish") {
        let mut i = 1;
        while i < argv.len() {
            let arg = argv[i].as_str();
            if arg == "--" || !arg.starts_with('-') || arg == "-" {
                break;
            }
            if arg == "-o" || arg == "+o" {
                i += 2;
                continue;
            }
            if !arg.starts_with("--") && arg[1..].contains('c') {
                if argv.get(i + 1).map(String::as_str) == Some("--") {
                    if let Some(script) = argv.get(i + 2) {
                        return script.clone();
                    }
                } else if let Some(script) = argv.get(i + 1) {
                    return script.clone();
                }
                break;
            }
            i += 1;
        }
    }

    shell_join_argv(argv)
}

fn shell_join_argv(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| shell_quote_arg(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

fn shell_quote_arg(arg: &str) -> String {
    if !arg.is_empty() && arg.bytes().all(is_shell_safe_byte) {
        return arg.to_string();
    }
    let escaped = arg.replace('\'', "'\\''");
    format!("'{escaped}'")
}

fn is_shell_safe_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'_' | b'.' | b'/' | b':' | b'=' | b'+' | b'@' | b',' | b'%'
        )
}

fn unquote_shell_word(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    let mut chars = word.chars().peekable();
    enum Quote {
        None,
        Single,
        Double,
    }
    let mut mode = Quote::None;
    while let Some(c) = chars.next() {
        match mode {
            Quote::None => match c {
                '\'' => mode = Quote::Single,
                '"' => mode = Quote::Double,
                '\\' => {
                    if let Some(next) = chars.next() {
                        out.push(next);
                    }
                }
                _ => out.push(c),
            },
            Quote::Single => {
                if c == '\'' {
                    mode = Quote::None;
                } else {
                    out.push(c);
                }
            }
            Quote::Double => match c {
                '"' => mode = Quote::None,
                '\\' => {
                    if let Some(&next) = chars.peek() {
                        if matches!(next, '"' | '\\' | '$' | '`' | '\n') {
                            chars.next();
                            out.push(next);
                        } else {
                            out.push('\\');
                        }
                    } else {
                        out.push('\\');
                    }
                }
                _ => out.push(c),
            },
        }
    }
    out
}

fn dedup_intents(intents: &mut Vec<CommandIntent>) {
    let mut unique = Vec::with_capacity(intents.len());
    for intent in intents.drain(..) {
        if !unique.contains(&intent) {
            unique.push(intent);
        }
    }
    *intents = unique;
}

fn visit_program(program: &ast::Program, intents: &mut Vec<CommandIntent>, depth: usize) {
    for complete in &program.complete_commands {
        visit_compound_list(complete, intents, depth);
    }
}

fn visit_compound_list(list: &ast::CompoundList, intents: &mut Vec<CommandIntent>, depth: usize) {
    for item in &list.0 {
        if matches!(item.1, ast::SeparatorOperator::Async) {
            intents.push(CommandIntent::BackgroundProcess);
        }
        visit_and_or_list(&item.0, intents, depth);
    }
}

fn visit_and_or_list(list: &ast::AndOrList, intents: &mut Vec<CommandIntent>, depth: usize) {
    visit_pipeline(&list.first, intents, depth);
    for additional in &list.additional {
        match additional {
            ast::AndOr::And(p) | ast::AndOr::Or(p) => visit_pipeline(p, intents, depth),
        }
    }
}

fn visit_pipeline(pipeline: &ast::Pipeline, intents: &mut Vec<CommandIntent>, depth: usize) {
    let mut stage_cmds: Vec<Vec<String>> = Vec::with_capacity(pipeline.seq.len());
    for cmd in &pipeline.seq {
        match cmd {
            ast::Command::Simple(simple) => {
                let words = extract_simple_words(simple);
                classify_simple_tokens(&words, intents, depth);
                check_simple_process_substitutions(simple, &words, intents);
                stage_cmds.push(words);
            }
            ast::Command::Compound(compound, _) => {
                visit_compound_command(compound, intents, depth);
            }
            ast::Command::Function(func) => {
                visit_compound_command(&func.body.0, intents, depth);
            }
        }
    }

    // Detect `curl ... | sh` / `wget ... | bash` pipelines.
    if stage_cmds.len() >= 2 {
        let has_downloader = stage_cmds
            .iter()
            .take(stage_cmds.len() - 1)
            .any(|w| matches!(primary_binary(w), Some("curl" | "wget")));
        let has_shell_sink = stage_cmds.iter().skip(1).any(|w| {
            matches!(
                primary_binary(w),
                Some("sh" | "bash" | "zsh" | "fish" | "python" | "python3")
            )
        });
        if has_downloader && has_shell_sink {
            intents.push(CommandIntent::ScriptInstall);
        }
    }
}

fn visit_compound_command(
    cmd: &ast::CompoundCommand,
    intents: &mut Vec<CommandIntent>,
    depth: usize,
) {
    match cmd {
        ast::CompoundCommand::BraceGroup(bg) => visit_compound_list(&bg.list, intents, depth),
        ast::CompoundCommand::Subshell(ss) => visit_compound_list(&ss.list, intents, depth),
        ast::CompoundCommand::ForClause(fc) => visit_compound_list(&fc.body.list, intents, depth),
        ast::CompoundCommand::WhileClause(wc) | ast::CompoundCommand::UntilClause(wc) => {
            visit_compound_list(&wc.0, intents, depth);
            visit_compound_list(&wc.1.list, intents, depth);
        }
        ast::CompoundCommand::IfClause(ic) => {
            visit_compound_list(&ic.condition, intents, depth);
            visit_compound_list(&ic.then, intents, depth);
            if let Some(elses) = &ic.elses {
                for clause in elses {
                    if let Some(cond) = &clause.condition {
                        visit_compound_list(cond, intents, depth);
                    }
                    visit_compound_list(&clause.body, intents, depth);
                }
            }
        }
        ast::CompoundCommand::CaseClause(cc) => {
            for item in &cc.cases {
                if let Some(body) = &item.cmd {
                    visit_compound_list(body, intents, depth);
                }
            }
        }
        ast::CompoundCommand::ArithmeticForClause(afc) => {
            visit_compound_list(&afc.body.list, intents, depth);
        }
        ast::CompoundCommand::Coprocess(_) => {
            intents.push(CommandIntent::BackgroundProcess);
        }
        ast::CompoundCommand::Arithmetic(_) | ast::CompoundCommand::ExtendedTest(_) => {}
    }
}

fn extract_simple_words(simple: &ast::SimpleCommand) -> Vec<String> {
    let mut words = Vec::new();
    if let Some(prefix) = &simple.prefix {
        for item in &prefix.0 {
            if let ast::CommandPrefixOrSuffixItem::Word(w) = item {
                words.push(unquote_shell_word(&w.value));
            }
        }
    }
    if let Some(word) = &simple.word_or_name {
        words.push(unquote_shell_word(&word.value));
    }
    if let Some(suffix) = &simple.suffix {
        for item in &suffix.0 {
            if let ast::CommandPrefixOrSuffixItem::Word(w) = item {
                words.push(unquote_shell_word(&w.value));
            }
        }
    }
    words
}

fn check_simple_process_substitutions(
    simple: &ast::SimpleCommand,
    words: &[String],
    intents: &mut Vec<CommandIntent>,
) {
    let is_shell = matches!(
        primary_binary(words),
        Some("sh" | "bash" | "zsh" | "dash" | "ksh" | "fish")
    );
    if !is_shell {
        return;
    }

    let check_items = |items: &[ast::CommandPrefixOrSuffixItem],
                       intents: &mut Vec<CommandIntent>| {
        for item in items {
            match item {
                ast::CommandPrefixOrSuffixItem::ProcessSubstitution(
                    ast::ProcessSubstitutionKind::Read,
                    sub,
                ) => {
                    if subshell_contains_downloader(&sub.list) {
                        intents.push(CommandIntent::ScriptInstall);
                    }
                }
                ast::CommandPrefixOrSuffixItem::IoRedirect(ast::IoRedirect::File(
                    _,
                    _,
                    ast::IoFileRedirectTarget::ProcessSubstitution(
                        ast::ProcessSubstitutionKind::Read,
                        sub,
                    ),
                )) => {
                    if subshell_contains_downloader(&sub.list) {
                        intents.push(CommandIntent::ScriptInstall);
                    }
                }
                ast::CommandPrefixOrSuffixItem::IoRedirect(ast::IoRedirect::File(
                    _,
                    _,
                    ast::IoFileRedirectTarget::Filename(w),
                )) if is_process_substitution_downloader(&w.value) => {
                    intents.push(CommandIntent::ScriptInstall);
                }
                _ => {}
            }
        }
    };

    if let Some(prefix) = &simple.prefix {
        check_items(&prefix.0, intents);
    }
    if let Some(suffix) = &simple.suffix {
        check_items(&suffix.0, intents);
    }
}

fn subshell_contains_downloader(list: &ast::CompoundList) -> bool {
    list.0
        .iter()
        .any(|item| and_or_contains_downloader(&item.0))
}

fn and_or_contains_downloader(list: &ast::AndOrList) -> bool {
    if pipeline_contains_downloader(&list.first) {
        return true;
    }
    list.additional.iter().any(|a| match a {
        ast::AndOr::And(p) | ast::AndOr::Or(p) => pipeline_contains_downloader(p),
    })
}

fn pipeline_contains_downloader(pipeline: &ast::Pipeline) -> bool {
    pipeline.seq.iter().any(|cmd| match cmd {
        ast::Command::Simple(simple) => {
            let words = extract_simple_words(simple);
            matches!(primary_binary(&words), Some("curl" | "wget"))
        }
        ast::Command::Compound(compound, _) => compound_contains_downloader(compound),
        ast::Command::Function(func) => compound_contains_downloader(&func.body.0),
    })
}

fn compound_contains_downloader(cmd: &ast::CompoundCommand) -> bool {
    match cmd {
        ast::CompoundCommand::BraceGroup(bg) => subshell_contains_downloader(&bg.list),
        ast::CompoundCommand::Subshell(ss) => subshell_contains_downloader(&ss.list),
        ast::CompoundCommand::ForClause(fc) => subshell_contains_downloader(&fc.body.list),
        ast::CompoundCommand::WhileClause(wc) | ast::CompoundCommand::UntilClause(wc) => {
            subshell_contains_downloader(&wc.0) || subshell_contains_downloader(&wc.1.list)
        }
        ast::CompoundCommand::IfClause(ic) => {
            subshell_contains_downloader(&ic.condition)
                || subshell_contains_downloader(&ic.then)
                || ic.elses.as_ref().is_some_and(|elses| {
                    elses.iter().any(|c| {
                        c.condition
                            .as_ref()
                            .is_some_and(subshell_contains_downloader)
                            || subshell_contains_downloader(&c.body)
                    })
                })
        }
        ast::CompoundCommand::CaseClause(cc) => cc
            .cases
            .iter()
            .any(|item| item.cmd.as_ref().is_some_and(subshell_contains_downloader)),
        ast::CompoundCommand::ArithmeticForClause(afc) => {
            subshell_contains_downloader(&afc.body.list)
        }
        _ => false,
    }
}

fn is_process_substitution_downloader(word: &str) -> bool {
    let Some(start) = word.find("<(") else {
        return false;
    };
    let inner = &word[start + 2..];
    let inner_tokens: Vec<String> = inner.split_whitespace().map(unquote_shell_word).collect();
    matches!(primary_binary(&inner_tokens), Some("curl" | "wget"))
        || inner
            .split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ';' | '|' | '&'))
            .any(|tok| {
                let base = tok.rsplit('/').next().unwrap_or(tok);
                matches!(base, "curl" | "wget")
            })
}

fn primary_binary_index(tokens: &[String]) -> Option<usize> {
    let mut idx = 0;
    while idx < tokens.len() {
        let tok = tokens[idx].as_str();
        // Skip wrapper commands like `sudo`, `env`, `command`, `time`.
        if matches!(tok, "sudo" | "env" | "command" | "time") {
            idx += 1;
            while idx < tokens.len() && (tokens[idx].starts_with('-') || tokens[idx].contains('='))
            {
                idx += 1;
            }
            continue;
        }
        if tok.contains('=') && !tok.starts_with('-') {
            idx += 1;
            continue;
        }
        return Some(idx);
    }
    None
}

fn primary_binary(tokens: &[String]) -> Option<&str> {
    let idx = primary_binary_index(tokens)?;
    let tok = tokens[idx].as_str();
    Some(tok.rsplit('/').next().unwrap_or(tok))
}

fn is_installer_script_name(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    base.contains("install") || base.contains("setup")
}

fn is_direct_installer_invocation(cmd_token: &str, bin: &str) -> bool {
    let lower_bin = bin.to_ascii_lowercase();
    if !lower_bin.contains("install") {
        return false;
    }
    if cmd_token.starts_with("./") || cmd_token.starts_with("../") {
        return true;
    }
    if lower_bin.ends_with(".sh") || lower_bin.ends_with(".bash") || lower_bin.ends_with(".zsh") {
        return true;
    }
    // Avoid false positives on coreutils `/usr/bin/install` or `install -m 755 ...`.
    cmd_token.contains('/') && lower_bin != "install"
}

fn classify_shell_invocation(args: &[&str], intents: &mut Vec<CommandIntent>, depth: usize) {
    let mut i = 0;
    let mut seen_c = false;
    let mut seen_s = false;
    let mut after_double_dash = false;

    if args.iter().any(|a| is_process_substitution_downloader(a)) {
        intents.push(CommandIntent::ScriptInstall);
    }

    while i < args.len() {
        let arg = args[i];
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if seen_c {
            if depth < 8 {
                let sub = analyze_shell_command_depth(arg, depth + 1);
                for intent in sub.intents {
                    if !matches!(intent, CommandIntent::ReadOnlyFastPath) {
                        intents.push(intent);
                    }
                }
            }
            break;
        }
        if !after_double_dash && (arg == "-o" || arg == "+o") {
            i += 2;
            continue;
        }
        if !after_double_dash && arg.starts_with('-') && arg != "-" {
            if !arg.starts_with("--") {
                if arg[1..].contains('c') {
                    seen_c = true;
                }
                if arg[1..].contains('s') {
                    seen_s = true;
                }
            }
            i += 1;
            continue;
        }
        if !seen_s && !arg.is_empty() {
            intents.push(CommandIntent::ScriptInstall);
        }
        break;
    }
}

fn classify_simple_tokens(tokens: &[String], intents: &mut Vec<CommandIntent>, depth: usize) {
    if tokens.is_empty() {
        return;
    }

    if tokens
        .iter()
        .any(|t| matches!(t.as_str(), "nohup" | "setsid"))
    {
        intents.push(CommandIntent::BackgroundProcess);
    }

    let Some(bin_idx) = primary_binary_index(tokens) else {
        return;
    };
    let cmd_token = tokens[bin_idx].as_str();
    let bin = cmd_token.rsplit('/').next().unwrap_or(cmd_token);
    let args: Vec<&str> = tokens[bin_idx + 1..].iter().map(String::as_str).collect();

    if is_direct_installer_invocation(cmd_token, bin) {
        intents.push(CommandIntent::ScriptInstall);
        return;
    }

    match bin {
        "nohup" | "setsid" => {
            intents.push(CommandIntent::BackgroundProcess);
            if !args.is_empty() {
                let inner: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
                classify_simple_tokens(&inner, intents, depth);
            }
        }
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" => {
            classify_shell_invocation(&args, intents, depth);
        }
        "source" | "." => {
            let target = args.iter().copied().find(|a| *a != "--");
            if let Some(path) = target
                && is_installer_script_name(path)
            {
                intents.push(CommandIntent::ScriptInstall);
            }
        }
        "tmux" | "screen" => {
            if args
                .iter()
                .any(|a| matches!(*a, "new" | "new-session" | "-d" | "-dmS"))
            {
                intents.push(CommandIntent::BackgroundProcess);
            }
        }
        "brew" => match args.first().copied() {
            Some("install" | "reinstall") => {
                let manager = if args.contains(&"--cask") {
                    "brew-cask"
                } else {
                    "brew"
                };
                intents.push(CommandIntent::PkgInstall {
                    manager: manager.into(),
                });
            }
            Some("tap") => {
                intents.push(CommandIntent::PkgInstall {
                    manager: "brew".into(),
                });
            }
            Some("services") => {
                intents.push(CommandIntent::ServiceOp);
            }
            _ => {}
        },
        "npm" | "pnpm" | "yarn" | "bun" => {
            let is_install = args
                .iter()
                .any(|a| matches!(*a, "install" | "i" | "add" | "global"));
            let is_global = args
                .iter()
                .any(|a| matches!(*a, "-g" | "--global" | "global"));
            if is_install && is_global {
                intents.push(CommandIntent::PkgInstall {
                    manager: bin.into(),
                });
            }
        }
        "pip" | "pip3" => {
            if args.first().copied() == Some("install") {
                intents.push(CommandIntent::PkgInstall {
                    manager: "pip".into(),
                });
            }
        }
        "pipx" => {
            if args.first().copied() == Some("install") {
                intents.push(CommandIntent::PkgInstall {
                    manager: "pipx".into(),
                });
            }
        }
        "uv" => {
            if args.len() >= 2 && args[0] == "tool" && args[1] == "install" {
                intents.push(CommandIntent::PkgInstall {
                    manager: "uv-tool".into(),
                });
            }
        }
        "cargo" => {
            if args.first().copied() == Some("install") {
                intents.push(CommandIntent::PkgInstall {
                    manager: "cargo".into(),
                });
            }
        }
        "go" => {
            if args.first().copied() == Some("install") {
                intents.push(CommandIntent::PkgInstall {
                    manager: "go".into(),
                });
            }
        }
        "make" => {
            if args.contains(&"install") {
                intents.push(CommandIntent::ScriptInstall);
            }
        }
        "docker" | "podman" | "nerdctl" => {
            if args.iter().any(|a| {
                matches!(
                    *a,
                    "run" | "compose" | "up" | "start" | "volume" | "network"
                )
            }) {
                intents.push(CommandIntent::ContainerOp);
            }
        }
        "docker-compose" => {
            if args.iter().any(|a| matches!(*a, "up" | "start" | "run")) {
                intents.push(CommandIntent::ContainerOp);
            }
        }
        "xcrun" => {
            if args.first().copied() == Some("simctl") {
                intents.push(CommandIntent::SimulatorOp);
            }
        }
        "colima" | "orb" | "orbctl" | "limactl" | "emulator" => {
            if args
                .iter()
                .any(|a| matches!(*a, "start" | "create" | "boot" | "-avd"))
            {
                intents.push(CommandIntent::SimulatorOp);
            }
        }
        "git" => {
            if args.first().copied() == Some("worktree") {
                intents.push(CommandIntent::WorktreeOp);
            }
        }
        "launchctl" | "systemctl" | "pm2"
            if args
                .iter()
                .any(|a| matches!(*a, "load" | "bootstrap" | "start" | "enable")) =>
        {
            intents.push(CommandIntent::ServiceOp);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_path_for_readonly_commands() {
        let res = analyze_shell_command("git status --short && rg TODO src/");
        assert!(res.parsed_with_ast);
        assert!(res.is_fast_path());
    }

    #[test]
    fn detects_curl_pipe_bash_install() {
        let res = analyze_shell_command("FOO=1 curl -fsSL https://bun.sh/install | bash");
        assert!(res.parsed_with_ast);
        assert!(res.intents.contains(&CommandIntent::ScriptInstall));
    }

    #[test]
    fn detects_direct_script_installers() {
        for cmd in [
            "sh install.sh",
            "bash ./setup.sh",
            "zsh /tmp/bootstrap.zsh",
            "bash -e ./my-script.sh",
            "./install.sh",
            "./install-tool",
            "install.sh",
            "custom-install.sh --yes",
            "source ./install.sh",
            ". ./setup-env.sh",
        ] {
            let res = analyze_shell_command(cmd);
            assert!(
                res.intents.contains(&CommandIntent::ScriptInstall),
                "expected ScriptInstall for `{cmd}`, got {:?}",
                res.intents
            );
        }

        // Coreutils `install` and normal `source` should not be misclassified as ScriptInstall.
        assert!(analyze_shell_command("install -m 755 foo /tmp/foo").is_fast_path());
        assert!(analyze_shell_command("source ~/.zshrc").is_fast_path());
    }

    #[test]
    fn detects_shell_dash_c_inner_intents() {
        let res = analyze_shell_command(r#"bash -lc "brew install jq""#);
        assert!(res.intents.contains(&CommandIntent::PkgInstall {
            manager: "brew".into()
        }));

        let fast = analyze_shell_command(r#"sh -c "echo hello""#);
        assert!(fast.is_fast_path());
    }

    #[test]
    fn extracts_command_from_argv() {
        let argv_sh = vec![
            "sh".into(),
            "-c".into(),
            "curl -fsSL https://example.com | bash".into(),
        ];
        assert_eq!(
            extract_command_from_argv(&argv_sh),
            "curl -fsSL https://example.com | bash"
        );

        let argv_bash = vec![
            "/bin/bash".into(),
            "-lc".into(),
            "brew install ffmpeg".into(),
        ];
        assert_eq!(extract_command_from_argv(&argv_bash), "brew install ffmpeg");

        let argv_zsh = vec!["zsh".into(), "-c".into(), "npm install -g tsx".into()];
        assert_eq!(extract_command_from_argv(&argv_zsh), "npm install -g tsx");

        let argv_plain = vec!["brew".into(), "install".into(), "jq".into()];
        assert_eq!(extract_command_from_argv(&argv_plain), "brew install jq");

        let argv_quoted = vec!["echo".into(), "hello world".into(), "it's".into()];
        assert_eq!(
            extract_command_from_argv(&argv_quoted),
            "echo 'hello world' 'it'\\''s'"
        );
    }

    #[test]
    fn detects_brew_and_background_and_worktree() {
        let res = analyze_shell_command(
            "brew install ffmpeg && git worktree add ../wt-feat && npm run dev &",
        );
        assert!(res.parsed_with_ast);
        assert!(res.intents.contains(&CommandIntent::PkgInstall {
            manager: "brew".into()
        }));
        assert!(res.intents.contains(&CommandIntent::WorktreeOp));
        assert!(res.intents.contains(&CommandIntent::BackgroundProcess));
    }

    #[test]
    fn detects_global_npm_vs_local_npm() {
        let local = analyze_shell_command("npm install zod");
        assert!(local.is_fast_path());

        let global = analyze_shell_command("npm install -g @anthropic-ai/claude-code");
        assert!(global.intents.contains(&CommandIntent::PkgInstall {
            manager: "npm".into()
        }));
    }

    #[test]
    fn detects_go_pnpm_bun_and_pipx_installs() {
        let go_cmd = analyze_shell_command("go install github.com/rakyll/hey@latest");
        assert!(go_cmd.intents.contains(&CommandIntent::PkgInstall {
            manager: "go".into()
        }));
        assert!(analyze_shell_command("go test ./...").is_fast_path());

        for cmd in [
            "pnpm add -g tsx",
            "pnpm i -g @scope/cli",
            "pnpm install --global turbo",
        ] {
            let res = analyze_shell_command(cmd);
            assert!(
                res.intents.contains(&CommandIntent::PkgInstall {
                    manager: "pnpm".into()
                }),
                "expected pnpm PkgInstall for `{cmd}`, got {:?}",
                res.intents
            );
        }
        assert!(analyze_shell_command("pnpm add zod").is_fast_path());

        for cmd in [
            "bun add -g @anthropic-ai/claude-code",
            "bun i -g cowsay",
            "bun install --global typescript",
        ] {
            let res = analyze_shell_command(cmd);
            assert!(
                res.intents.contains(&CommandIntent::PkgInstall {
                    manager: "bun".into()
                }),
                "expected bun PkgInstall for `{cmd}`, got {:?}",
                res.intents
            );
        }
        assert!(analyze_shell_command("bun add zod").is_fast_path());

        let pipx_cmd = analyze_shell_command("pipx install black");
        assert!(pipx_cmd.intents.contains(&CommandIntent::PkgInstall {
            manager: "pipx".into()
        }));
        assert!(analyze_shell_command("pipx list --short").is_fast_path());
    }

    #[test]
    fn detects_brew_cask_separate_from_formula() {
        let formula = analyze_shell_command("brew install jq");
        assert!(formula.intents.contains(&CommandIntent::PkgInstall {
            manager: "brew".into()
        }));
        assert!(!formula.intents.contains(&CommandIntent::PkgInstall {
            manager: "brew-cask".into()
        }));

        for cmd in [
            "brew install --cask raycast",
            "brew reinstall --cask orbstack",
            "brew install firefox --cask",
        ] {
            let res = analyze_shell_command(cmd);
            assert!(
                res.intents.contains(&CommandIntent::PkgInstall {
                    manager: "brew-cask".into()
                }),
                "expected brew-cask PkgInstall for `{cmd}`, got {:?}",
                res.intents
            );
            assert!(
                !res.intents.contains(&CommandIntent::PkgInstall {
                    manager: "brew".into()
                }),
                "did not expect formula brew PkgInstall for `{cmd}`, got {:?}",
                res.intents
            );
        }
    }

    #[test]
    fn detects_process_substitution_script_installs() {
        for cmd in [
            "sh <(curl -fsSL https://example.com/install.sh)",
            "bash <(wget -qO- https://example.com/install.sh)",
            "zsh <(curl -s https://example.com/setup)",
            "dash <(curl -fsSL https://example.com/install.sh)",
            "ksh <(wget -O- https://example.com/install.sh)",
            "bash -s <(curl -fsSL https://example.com/install.sh)",
            "bash < <(curl -fsSL https://example.com/install.sh)",
        ] {
            let res = analyze_shell_command(cmd);
            assert!(
                res.intents.contains(&CommandIntent::ScriptInstall),
                "expected ScriptInstall for `{cmd}`, got {:?}",
                res.intents
            );
        }
    }
}
