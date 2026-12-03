use anyhow::{Result, bail};
use std::path::Path;

fn is_single_file_sqz_on_disk(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 8];
    use std::io::Read;
    if f.read_exact(&mut hdr).is_err() {
        return false;
    }
    (&hdr[0..4] == b"SQZA" && hdr[7] == 0) || &hdr[0..4] == b"HSQZ"
}

/// Format resolved CLI arguments safely using unambiguous POSIX shell quoting when needed.
pub fn format_resolved_command(args: &[String]) -> String {
    args.iter()
        .map(|a| {
            let shell_safe = !a.is_empty()
                && a.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(
                            b,
                            b'_' | b'-' | b'.' | b'/' | b':' | b'=' | b',' | b'@' | b'%' | b'+'
                        )
                });
            if shell_safe {
                a.clone()
            } else {
                format!("'{}'", a.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Format a single argument using standard PowerShell 7.3+ single-quoting rules
/// (doubling ASCII and typographic single quotes without pre-escaping backslashes).
pub(crate) fn format_powershell_arg(a: &str) -> String {
    let shell_safe = !a.is_empty()
        && a.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'_' | b'-' | b'.' | b'/' | b'\\' | b':' | b'=' | b',' | b'+'
                )
        });
    if shell_safe {
        a.to_string()
    } else {
        let escaped = a
            .replace('\'', "''")
            .replace('\u{2018}', "\u{2018}\u{2018}")
            .replace('\u{2019}', "\u{2019}\u{2019}")
            .replace('\u{201A}', "\u{201A}\u{201A}")
            .replace('\u{201B}', "\u{201B}\u{201B}");
        format!("'{}'", escaped)
    }
}

/// Format a single argument for legacy Windows PowerShell 5.1 (`powershell.exe`), which wraps
/// whitespace-containing native arguments in outer `"..."` without escaping `\"` or trailing `\`.
pub(crate) fn format_powershell_ps51_arg(a: &str) -> String {
    let shell_safe = !a.is_empty()
        && a.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'_' | b'-' | b'.' | b'/' | b'\\' | b':' | b'=' | b',' | b'+'
                )
        });
    if shell_safe {
        a.to_string()
    } else {
        let ps51_wraps_quotes = a.is_empty() || a.chars().any(char::is_whitespace);
        let mut native_safe = String::with_capacity(a.len() + 4);
        let mut bs_run = 0usize;
        for ch in a.chars() {
            if ch == '\\' {
                bs_run += 1;
            } else if ch == '"' {
                for _ in 0..(bs_run * 2 + 1) {
                    native_safe.push('\\');
                }
                native_safe.push('"');
                bs_run = 0;
            } else {
                for _ in 0..bs_run {
                    native_safe.push('\\');
                }
                bs_run = 0;
                native_safe.push(ch);
            }
        }
        let final_bs = if ps51_wraps_quotes {
            bs_run * 2
        } else {
            bs_run
        };
        for _ in 0..final_bs {
            native_safe.push('\\');
        }
        let escaped = native_safe
            .replace('\'', "''")
            .replace('\u{2018}', "\u{2018}\u{2018}")
            .replace('\u{2019}', "\u{2019}\u{2019}")
            .replace('\u{201A}', "\u{201A}\u{201A}")
            .replace('\u{201B}', "\u{201B}\u{201B}");
        format!("'{}'", escaped)
    }
}

/// Format resolved CLI arguments using standard PowerShell 7.3+ single-quoting rules.
pub fn format_resolved_command_powershell(args: &[String]) -> String {
    args.iter()
        .map(|a| format_powershell_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Format resolved CLI arguments for legacy Windows PowerShell 5.1 (`powershell.exe`).
pub fn format_resolved_command_powershell_ps51(args: &[String]) -> String {
    args.iter()
        .map(|a| format_powershell_ps51_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Format a raw Unix argument preserving arbitrary non-UTF-8 bytes verbatim.
/// Valid UTF-8 arguments use standard POSIX quoting; raw non-UTF-8 bytes use POSIX.1-2024/bash
/// ANSI-C `$'...'` with fixed 3-digit octal escapes so adjacent hex/digit bytes stay unambiguous.
#[cfg(unix)]
fn format_unix_os_arg(arg: &std::ffi::OsStr) -> String {
    use std::os::unix::ffi::OsStrExt;
    let bytes = arg.as_bytes();
    if let Ok(s) = std::str::from_utf8(bytes) {
        return format_resolved_command(&[s.to_string()]);
    }
    let mut out = String::from("$'");
    for &b in bytes {
        match b {
            b'\'' => out.push_str("\\'"),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\{:03o}", b)),
        }
    }
    out.push('\'');
    out
}

/// Format a suggested `--output=<path>` argument using the current platform's shell quoting rules
/// so paths with embedded quotes, spaces, non-UTF-8 Unix bytes, or a leading hyphen can be pasted directly.
pub(crate) fn format_output_arg_for_shell(path: &Path) -> String {
    let mut arg = std::ffi::OsString::from("--output=");
    arg.push(path.as_os_str());
    #[cfg(windows)]
    {
        format_powershell_arg(&arg.to_string_lossy())
    }
    #[cfg(unix)]
    {
        format_unix_os_arg(&arg)
    }
    #[cfg(not(any(unix, windows)))]
    {
        format_resolved_command(&[arg.to_string_lossy().into_owned()])
    }
}

fn is_action_verb_token(tok: &str) -> bool {
    if tok.contains('/') || tok.contains('\\') {
        return false;
    }
    let low = tok
        .trim_matches(|c: char| c == ',' || c == ';')
        .to_ascii_lowercase();
    matches!(
        low.as_str(),
        "compress"
            | "pack"
            | "archive"
            | "shrink"
            | "squeeze"
            | "backup"
            | "zip"
            | "decompress"
            | "extract"
            | "unpack"
            | "unzip"
            | "restore"
            | "inspect"
            | "benchmark"
            | "bench"
            | "probe"
            | "doctor"
            | "init"
    )
}

fn is_extract_verb_token(tok: &str) -> bool {
    if tok.contains('/') || tok.contains('\\') {
        return false;
    }
    let low = tok
        .trim_matches(|c: char| c == ',' || c == ';')
        .to_ascii_lowercase();
    matches!(
        low.as_str(),
        "decompress" | "extract" | "unpack" | "unzip" | "restore"
    )
}

fn is_noun_archive_preceder_word(word: &str) -> bool {
    matches!(
        word,
        "in" | "of" | "the" | "an" | "this" | "that" | "my" | "your" | "our" | "from" | "open"
    )
}

fn is_noun_archive_preceder(tok: &NlToken) -> bool {
    if tok.explicit_quote {
        return false;
    }
    let low = tok
        .text
        .trim_matches(|c: char| c == ',' || c == ';')
        .to_ascii_lowercase();
    is_noun_archive_preceder_word(&low)
}

fn is_open_archive_determiner(word: &str) -> bool {
    matches!(word, "the" | "an" | "this" | "that" | "my" | "your" | "our")
}

fn open_archive_noun_idx(tokens: &[NlToken], idx: usize) -> Option<usize> {
    if idx + 1 >= tokens.len() || tokens[idx].explicit_quote {
        return None;
    }
    let w0 = tokens[idx]
        .text
        .trim_matches(|c: char| c == ',' || c == ';')
        .to_ascii_lowercase();
    if w0 != "open" {
        return None;
    }
    if !tokens[idx + 1].explicit_quote {
        let w1 = tokens[idx + 1]
            .text
            .trim_matches(|c: char| c == ',' || c == ';')
            .to_ascii_lowercase();
        if w1 == "archive" {
            return Some(idx + 1);
        }
        if is_open_archive_determiner(&w1)
            && idx + 2 < tokens.len()
            && !tokens[idx + 2].explicit_quote
            && tokens[idx + 2]
                .text
                .trim_matches(|c: char| c == ',' || c == ';')
                .eq_ignore_ascii_case("archive")
        {
            return Some(idx + 2);
        }
    }
    None
}

fn is_open_archive_at(tokens: &[NlToken], idx: usize) -> bool {
    open_archive_noun_idx(tokens, idx).is_some()
}

fn is_action_verb_at(tokens: &[NlToken], idx: usize) -> bool {
    if is_open_archive_at(tokens, idx) {
        return true;
    }
    if tokens[idx].explicit_quote {
        return false;
    }
    let low = tokens[idx]
        .text
        .trim_matches(|c: char| c == ',' || c == ';')
        .to_ascii_lowercase();
    if low == "archive" && idx > 0 && is_noun_archive_preceder(&tokens[idx - 1]) {
        return false;
    }
    is_action_verb_token(&tokens[idx].text)
}

fn is_extract_intent_at(tokens: &[NlToken], idx: usize) -> bool {
    is_extract_verb_token(&tokens[idx].text) || is_open_archive_at(tokens, idx)
}

/// Deterministic, offline natural-language intent parser for `crushgrid do <request...>`.
/// Preserves shell token boundaries when multiple arguments are passed, and tokenizes quoted
/// strings when a single quoted sentence is passed.
pub fn parse_natural_tokens(raw_args: &[String]) -> Result<Vec<String>> {
    parse_natural_tokens_in_dir(raw_args, Path::new("."))
}

/// Testable variant resolving relative path existence checks against an explicit `base_dir`
/// instead of mutating the process working directory.
pub(crate) fn parse_natural_tokens_in_dir(
    raw_args: &[String],
    base_dir: &Path,
) -> Result<Vec<String>> {
    let nl_tokens: Vec<NlToken> = if raw_args.len() == 1 {
        tokenize_preserving_quotes(&raw_args[0])?
    } else {
        raw_args
            .iter()
            .map(|t| NlToken {
                text: t.clone(),
                preserve_punctuation: true,
                explicit_quote: false,
                trailing_comma: false,
            })
            .collect()
    };

    if nl_tokens.is_empty() {
        bail!(
            "empty natural-language request; example: crushgrid do \"compress ./folder as small as possible\""
        );
    }

    let leading_verb_idx = (0..nl_tokens.len()).find(|&i| is_action_verb_at(&nl_tokens, i));
    let allow_bare_to = leading_verb_idx
        .map(|i| is_extract_intent_at(&nl_tokens, i))
        .unwrap_or(false);

    // 1. Identify unambiguous output destinations, exclusions, and input path BEFORE resource parsing
    //    so quoted/list exclusion operands (e.g. `exclude "50%", "cpu"` or `"2G", "memory"`) and path
    //    operands cannot be hijacked as CPU/memory specifications.
    let early_out_idxs = collect_unambiguous_output_target_idxs(&nl_tokens, allow_bare_to, &[]);
    // If an existing bare file immediately after the leading action verb is named like an exclusion
    // cue (e.g. `compress exclude` when `./exclude` exists), let the input-resolution pass claim it
    // instead of rejecting it as a dangling exclusion cue (`pack ./data excluding` still fails).
    let mut pre_exclude_skip_idxs = early_out_idxs.clone();
    if let Some(lv) = leading_verb_idx {
        let next_idx = lv + 1;
        if next_idx < nl_tokens.len()
            && !early_out_idxs.contains(&next_idx)
            && !nl_tokens[next_idx].explicit_quote
            && is_exclude_cue(&nl_tokens[next_idx].text)
        {
            let cand = token_operand(&nl_tokens[next_idx]);
            let exists = if Path::new(cand).is_absolute() {
                Path::new(cand).exists()
            } else {
                base_dir.join(cand).exists()
            };
            if exists {
                pre_exclude_skip_idxs.push(next_idx);
            }
        }
    }
    let (_, pre_exclude_idxs) = extract_excludes(&nl_tokens, &pre_exclude_skip_idxs)?;
    let mut input_reserved_idxs = pre_exclude_idxs.clone();
    input_reserved_idxs.extend_from_slice(&early_out_idxs);
    if let Some(lv) = leading_verb_idx
        && let Some(noun_idx) = open_archive_noun_idx(&nl_tokens, lv)
    {
        for r_idx in (lv + 1)..=noun_idx {
            input_reserved_idxs.push(r_idx);
        }
    }
    let input_hit =
        extract_input_path(&nl_tokens, leading_verb_idx, &input_reserved_idxs, base_dir);
    let input_path = input_hit.as_ref().map(|(_, p)| p.clone());
    let input_idx = input_hit.as_ref().map(|(idx, _)| *idx);

    let mut output_reserved_idxs = pre_exclude_idxs.clone();
    if let Some(ii) = input_idx {
        output_reserved_idxs.push(ii);
    }
    let output_hit = extract_output_path(&nl_tokens, allow_bare_to, &output_reserved_idxs)?;
    let output_path = output_hit.as_ref().map(|(_, p)| p.clone());
    let output_idx = output_hit.as_ref().map(|(idx, _)| *idx);

    let mut resource_skip_idxs = pre_exclude_idxs;
    if let Some(ii) = input_idx {
        resource_skip_idxs.push(ii);
    }
    if let Some(oi) = output_idx {
        resource_skip_idxs.push(oi);
    }
    let cpu_hit = extract_cpu_spec(&nl_tokens, &resource_skip_idxs)?;
    let cpu_spec = cpu_hit.as_ref().map(|(_, v)| v.clone());
    let cpu_idx = cpu_hit.as_ref().map(|(idx, _)| *idx);
    let mem_hit = extract_mem_spec(&nl_tokens, &resource_skip_idxs)?;
    let mem_spec = mem_hit.as_ref().map(|(_, v)| v.clone());
    let mem_idx = mem_hit.as_ref().map(|(idx, _)| *idx);

    let mut exclude_skip_idxs = Vec::new();
    if let Some(ii) = input_idx {
        exclude_skip_idxs.push(ii);
    }
    if let Some(oi) = output_idx {
        exclude_skip_idxs.push(oi);
    }
    if let Some(ci) = cpu_idx {
        exclude_skip_idxs.push(ci);
    }
    if let Some(mi) = mem_idx {
        exclude_skip_idxs.push(mi);
    }
    let (excludes, exclude_idxs) = extract_excludes(&nl_tokens, &exclude_skip_idxs)?;

    // Build clean prose words excluding operand token indices, path-like tokens, and modifier targets.
    let prose_words: Vec<String> = nl_tokens
        .iter()
        .enumerate()
        .filter(|(idx, t)| {
            if input_idx == Some(*idx)
                || output_idx == Some(*idx)
                || cpu_idx == Some(*idx)
                || mem_idx == Some(*idx)
                || exclude_idxs.contains(idx)
            {
                return false;
            }
            // Keep quoted non-operands out of action-word detection (e.g. `pack ./data "inspect"`),
            // while still allowing them in earlier operand extraction.
            !t.explicit_quote && !looks_like_path(t.text.as_str())
        })
        .map(|(_, t)| {
            t.text
                .trim_matches(|c: char| c == ',' || c == ';')
                .to_ascii_lowercase()
        })
        .filter(|t| !t.is_empty())
        .collect();
    let prose = prose_words.join(" ");

    // 2. Detect primary action intent using whole-word and multi-word phrase matching
    let is_doctor = has_word(&prose_words, &["doctor", "diagnose", "health"])
        || contains_phrase(&prose, &["check system", "system check"]);
    let is_init = has_word(&prose_words, &["init"])
        || contains_phrase(
            &prose,
            &["setup cluster", "configure cluster", "create config"],
        );
    let is_net_bench = contains_phrase(
        &prose,
        &[
            "net bench",
            "net-bench",
            "network speed",
            "bandwidth test",
            "test network",
            "wire speed",
        ],
    );
    let is_bench = !is_net_bench
        && (has_word(&prose_words, &["benchmark", "bench"])
            || contains_phrase(&prose, &["compare speed"]));
    let is_probe = has_word(&prose_words, &["probe"])
        || contains_phrase(
            &prose,
            &[
                "check nodes",
                "check cluster",
                "list nodes",
                "show devices",
                "check devices",
            ],
        );
    let is_worker = contains_phrase(
        &prose,
        &[
            "start worker",
            "run worker",
            "join cluster",
            "listen as worker",
        ],
    );
    let is_decompress_verb = has_word(&prose_words, &["decompress"]);
    let has_open_archive_phrase = prose_words.iter().enumerate().any(|(i, w)| {
        w == "open"
            && ((i + 1 < prose_words.len() && prose_words[i + 1] == "archive")
                || (i + 2 < prose_words.len()
                    && is_open_archive_determiner(prose_words[i + 1].as_str())
                    && prose_words[i + 2] == "archive"))
    });
    let is_extract = is_decompress_verb
        || has_word(&prose_words, &["extract", "unpack", "unzip", "restore"])
        || has_open_archive_phrase;
    let has_verb_archive = prose_words.iter().enumerate().any(|(i, w)| {
        w == "archive" && !(i > 0 && is_noun_archive_preceder_word(prose_words[i - 1].as_str()))
    });
    let is_compress = has_word(
        &prose_words,
        &["compress", "pack", "shrink", "squeeze", "backup", "zip"],
    ) || has_verb_archive;
    let is_inspect = has_word(&prose_words, &["inspect"])
        || contains_phrase(&prose, &["what is inside", "show contents", "info about"])
        || (!is_extract
            && !is_compress
            && !is_doctor
            && !is_init
            && !is_probe
            && !is_net_bench
            && !is_bench
            && !is_worker
            && contains_phrase(&prose, &["list files"])
            && input_path.is_some());

    let want_local = has_word(&prose_words, &["locally"])
        || contains_phrase(
            &prose,
            &["only local", "local only", "this pc only", "without remote"],
        );

    if is_doctor && !is_compress && !is_extract {
        return Ok(vec!["doctor".into()]);
    }
    if is_init && !is_compress && !is_extract {
        return Ok(vec!["init".into()]);
    }
    if is_probe && !is_compress && !is_extract {
        return Ok(if want_local {
            vec!["probe".into(), "--local".into()]
        } else {
            vec!["probe".into()]
        });
    }
    if is_net_bench && !is_compress && !is_extract && !is_inspect {
        if want_local {
            bail!(
                "net-bench measures remote network throughput and cannot run with local-only mode; remove 'locally' or use `benchmark`"
            );
        }
        return Ok(vec!["net-bench".into()]);
    }

    let want_pick = has_word(&prose_words, &["pick", "interactive"])
        || contains_phrase(
            &prose,
            &[
                "choose device",
                "select device",
                "choose devices",
                "select devices",
            ],
        );
    let want_list = has_word(&prose_words, &["list", "files", "contents"]);

    if is_worker {
        let mut args = vec!["worker".to_string()];
        if let Some(ref c) = cpu_spec {
            let max_t = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4);
            let resolved = if let Some(pct) = c.strip_suffix('%') {
                pct.parse::<usize>()
                    .ok()
                    .map(|p| ((max_t * p.clamp(1, 100)) / 100).max(1))
            } else {
                c.parse::<usize>().ok().map(|n| n.clamp(1, max_t))
            };
            if let Some(n) = resolved {
                args.push("--max-threads".into());
                args.push(n.to_string());
            }
        }
        if let Some(ref m) = mem_spec {
            args.push("--max-mem".into());
            args.push(m.clone());
        }
        return Ok(args);
    }

    if is_inspect {
        let inp = input_path
            .ok_or_else(|| anyhow::anyhow!("could not find an archive path to inspect"))?;
        let mut args = vec!["inspect".into(), inp];
        if want_list {
            args.push("--list".into());
        }
        return Ok(args);
    }

    if is_extract {
        let inp = input_path
            .ok_or_else(|| anyhow::anyhow!("could not find an archive path to extract"))?;
        let lower_inp = inp.to_ascii_lowercase();
        let resolved_inp = if Path::new(&inp).is_absolute() {
            Path::new(&inp).to_path_buf()
        } else {
            base_dir.join(&inp)
        };
        let is_explicit_unpack = has_word(&prose_words, &["unpack"]);
        let sub = if lower_inp.ends_with(".zst")
            || is_decompress_verb
            || (!is_explicit_unpack && is_single_file_sqz_on_disk(&resolved_inp))
        {
            "decompress"
        } else {
            "unpack"
        };
        let mut args = vec![sub.into(), inp];
        if let Some(out) = output_path {
            if out.starts_with('-') {
                args.push(format!("--output={}", out));
            } else {
                args.push("-o".into());
                args.push(out);
            }
        }
        append_common_resource_flags(
            &mut args,
            cpu_spec.as_deref(),
            mem_spec.as_deref(),
            want_pick,
            want_local,
        );
        return Ok(args);
    }

    if is_bench || is_compress {
        let inp = input_path.ok_or_else(|| {
            anyhow::anyhow!(
                "could not identify a file or directory path\nTip: quote paths with spaces, e.g. crushgrid do \"compress ./my_folder as small as possible\""
            )
        })?;

        let preset = detect_preset(&prose, &prose_words);
        let explicit_codec = detect_explicit_codec(&prose_words);

        let resolved_inp = if Path::new(&inp).is_absolute() {
            Path::new(&inp).to_path_buf()
        } else {
            base_dir.join(&inp)
        };
        let sub = if is_bench {
            "bench"
        } else if resolved_inp.is_dir()
            || has_verb_archive
            || has_word(
                &prose_words,
                &["folder", "directory", "dir", "backup", "pack"],
            )
            || (!resolved_inp.is_file() && !has_file_extension(&inp))
        {
            "pack"
        } else {
            "compress"
        };

        if sub == "bench" && want_pick {
            bail!(
                "--pick is not supported for 'bench'; use pack, unpack, compress, or decompress instead"
            );
        }
        if sub == "bench" && output_path.is_some() {
            bail!(
                "output destination (-o / into) is not supported for 'bench'; remove the output destination or use pack/compress instead"
            );
        }

        let mut args = vec![sub.into(), inp];
        if let Some(out) = output_path {
            if out.starts_with('-') {
                args.push(format!("--output={}", out));
            } else {
                args.push("-o".into());
                args.push(out);
            }
        }
        if let Some(p) = preset {
            args.push("--preset".into());
            args.push(p.into());
        }
        if let Some(c) = explicit_codec {
            args.push("--codec".into());
            args.push(c.into());
        }
        if sub == "pack" {
            for ex in excludes {
                if ex.starts_with('-') {
                    args.push(format!("--exclude={}", ex));
                } else {
                    args.push("--exclude".into());
                    args.push(ex);
                }
            }
        }
        append_common_resource_flags(
            &mut args,
            cpu_spec.as_deref(),
            mem_spec.as_deref(),
            want_pick,
            want_local,
        );
        return Ok(args);
    }

    bail!(
        "could not understand request\nExamples:\n  crushgrid do \"compress ./backups as small as possible\"\n  crushgrid do \"fast backup of ./logs using 50% cpu\"\n  crushgrid do \"extract backups.sqz into ./restored\"\n  crushgrid do \"check cluster nodes\""
    );
}

fn append_common_resource_flags(
    args: &mut Vec<String>,
    cpu_spec: Option<&str>,
    mem_spec: Option<&str>,
    want_pick: bool,
    want_local: bool,
) {
    if let Some(m) = mem_spec {
        args.push("--mem-limit".into());
        args.push(m.to_string());
    }
    if let Some(c) = cpu_spec {
        args.push("--local-threads".into());
        args.push(c.to_string());
    }
    if want_pick {
        args.push("--pick".into());
    }
    if want_local {
        args.push("--local".into());
    }
}

fn detect_preset(prose: &str, words: &[String]) -> Option<&'static str> {
    if contains_phrase(
        prose,
        &[
            "as small as possible",
            "max compression",
            "best ratio",
            "highest compression",
        ],
    ) || has_word(words, &["maximum", "smallest", "ultra", "extreme"])
    {
        Some("max")
    } else if contains_phrase(prose, &["high compression"])
        || has_word(words, &["small", "compact", "tight", "smart"])
    {
        Some("small")
    } else if has_word(words, &["fastest", "fast", "quick", "speed", "hurry"]) {
        Some("fast")
    } else if has_word(words, &["balanced", "normal", "default"]) {
        Some("balanced")
    } else {
        None
    }
}

fn detect_explicit_codec(words: &[String]) -> Option<&'static str> {
    if has_word(words, &["lzma2-bcj", "bcj"]) {
        Some("lzma2-bcj")
    } else if has_word(words, &["bzip3", "bz3"]) {
        Some("bzip3")
    } else if has_word(words, &["ppmd", "ppmd7"]) {
        Some("ppmd")
    } else if has_word(words, &["lzma2", "lzma", "xz"]) {
        Some("lzma2")
    } else if has_word(words, &["lz4"]) {
        Some("lz4")
    } else if has_word(words, &["zstd", "zst"]) {
        Some("zstd")
    } else {
        None
    }
}

fn contains_phrase(haystack: &str, phrases: &[&str]) -> bool {
    phrases.iter().any(|p| haystack.contains(p))
}

fn has_word(words: &[String], needles: &[&str]) -> bool {
    words.iter().any(|w| needles.iter().any(|n| w == n))
}

fn looks_like_path(tok: &str) -> bool {
    if tok.starts_with('-') {
        return false;
    }
    if tok == "." || tok == ".." {
        return true;
    }
    if tok.contains('/') || tok.contains('\\') {
        return true;
    }
    // Windows drive prefix like D:foo or C:
    if tok.len() >= 2 && tok.as_bytes()[0].is_ascii_alphabetic() && tok.as_bytes()[1] == b':' {
        return true;
    }
    has_file_extension(tok)
}

fn has_file_extension(tok: &str) -> bool {
    if let Some((stem, ext)) = tok.rsplit_once('.') {
        !stem.is_empty()
            && !ext.is_empty()
            && ext.len() <= 8
            && ext.chars().all(|c| c.is_ascii_alphanumeric())
    } else {
        false
    }
}

struct NlToken {
    text: String,
    preserve_punctuation: bool,
    explicit_quote: bool,
    trailing_comma: bool,
}

fn token_operand(tok: &NlToken) -> &str {
    if tok.preserve_punctuation {
        tok.text.as_str()
    } else {
        tok.text.trim_end_matches(',')
    }
}

fn token_has_separator_comma(tok: &NlToken) -> bool {
    tok.trailing_comma
        || (!tok.preserve_punctuation && !tok.explicit_quote && tok.text.ends_with(','))
}

fn tokenize_preserving_quotes(s: &str) -> Result<Vec<NlToken>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut cur_quoted = false;
    let mut cur_trailing_comma = false;
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
                cur_quoted = true;
            }
            Some(_) => cur.push(ch),
            None if (ch == '"' || ch == '\'') && cur.is_empty() && !cur_quoted => {
                quote = Some(ch);
            }
            None if (ch == '"' || ch == '\'') && !cur_quoted && cur.ends_with(',') => {
                let item = cur.trim_end_matches(',').to_string();
                if !item.is_empty() {
                    out.push(NlToken {
                        text: item,
                        preserve_punctuation: false,
                        explicit_quote: false,
                        trailing_comma: true,
                    });
                } else if let Some(prev) = out.last_mut() {
                    prev.trailing_comma = true;
                }
                cur.clear();
                quote = Some(ch);
            }
            None if ch == ',' && cur_quoted => {
                cur_trailing_comma = true;
                let followed_by_word = chars.peek().is_some_and(|next| !next.is_whitespace());
                if followed_by_word {
                    out.push(NlToken {
                        text: std::mem::take(&mut cur),
                        preserve_punctuation: true,
                        explicit_quote: true,
                        trailing_comma: true,
                    });
                    cur_quoted = false;
                    cur_trailing_comma = false;
                }
            }
            None if ch.is_whitespace() => {
                if !cur.is_empty() || cur_quoted {
                    out.push(NlToken {
                        text: std::mem::take(&mut cur),
                        preserve_punctuation: cur_quoted,
                        explicit_quote: cur_quoted,
                        trailing_comma: cur_trailing_comma,
                    });
                    cur_quoted = false;
                    cur_trailing_comma = false;
                }
            }
            None => cur.push(ch),
        }
    }
    if quote.is_some() {
        bail!("unterminated quote in natural-language request");
    }
    if !cur.is_empty() || cur_quoted {
        out.push(NlToken {
            text: cur,
            preserve_punctuation: cur_quoted,
            explicit_quote: cur_quoted,
            trailing_comma: cur_trailing_comma,
        });
    }
    Ok(out)
}

fn normalize_resource_unit_token(text: &str) -> String {
    text.trim_end_matches([',', ';', '.', ':'])
        .to_ascii_lowercase()
}

fn extract_cpu_spec(tokens: &[NlToken], skip_idxs: &[usize]) -> Result<Option<(usize, String)>> {
    for i in 0..tokens.len().saturating_sub(1) {
        if skip_idxs.contains(&i) || skip_idxs.contains(&(i + 1)) || tokens[i + 1].explicit_quote {
            continue;
        }
        let next = normalize_resource_unit_token(&tokens[i + 1].text);
        if matches!(
            next.as_str(),
            "cpu" | "threads" | "thread" | "cores" | "core"
        ) {
            let v = token_operand(&tokens[i]);
            let explicit_cpu_clause = is_explicit_resource_clause_at(tokens, i);
            if let Some(pct) = v.strip_suffix('%') {
                match pct.parse::<u8>() {
                    Ok(p) if (1..=100).contains(&p) => return Ok(Some((i, v.to_string()))),
                    _ => bail!(
                        "invalid CPU percentage '{}' in natural-language request (expected 1%..=100%)",
                        v
                    ),
                }
            } else if !v.is_empty()
                && ((v
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == '-' || c == '.' || c == '+')
                    && v.chars().any(|c| c.is_ascii_digit()))
                    || (explicit_cpu_clause
                        && !tokens[i].explicit_quote
                        && v.chars().any(|c| c.is_ascii_digit())))
            {
                match v.parse::<usize>() {
                    Ok(n) if n >= 1 => return Ok(Some((i, v.to_string()))),
                    _ => bail!(
                        "invalid CPU thread count '{}' in natural-language request (expected positive integer >= 1)",
                        v
                    ),
                }
            }
        }
    }
    Ok(None)
}

fn is_bare_to_mem_limit_operand(tokens: &[NlToken], cand_idx: usize, skip_idxs: &[usize]) -> bool {
    if cand_idx >= tokens.len() || tokens[cand_idx].explicit_quote {
        return false;
    }
    let unit_idx = cand_idx + 1;
    if unit_idx >= tokens.len() || skip_idxs.contains(&unit_idx) || tokens[unit_idx].explicit_quote
    {
        return false;
    }
    let next = normalize_resource_unit_token(&tokens[unit_idx].text);
    matches!(next.as_str(), "ram" | "memory" | "mem")
        && is_valid_mem_size_token(token_operand(&tokens[cand_idx]))
}

fn is_to_resource_limit_operand(
    tokens: &[NlToken],
    to_idx: usize,
    cand_idx: usize,
    skip_idxs: &[usize],
) -> bool {
    if is_bare_to_mem_limit_operand(tokens, cand_idx, skip_idxs) {
        return true;
    }
    if to_idx >= 1
        && !skip_idxs.contains(&(to_idx - 1))
        && !tokens[to_idx - 1].explicit_quote
        && tokens[to_idx - 1]
            .text
            .trim_end_matches(',')
            .eq_ignore_ascii_case("up")
        && cand_idx + 1 < tokens.len()
        && !skip_idxs.contains(&(cand_idx + 1))
    {
        return is_resource_value_at(tokens, cand_idx);
    }
    false
}

fn is_valid_mem_size_token(v: &str) -> bool {
    v.bytes().any(|b| b.is_ascii_digit()) && crate::resource::parse_size(v).is_ok()
}

fn is_mem_value_candidate(v: &str) -> bool {
    !v.is_empty()
        && (v.chars().any(|c| c.is_ascii_digit())
            || matches!(
                v.to_ascii_uppercase().as_str(),
                "B" | "G" | "M" | "K" | "GB" | "MB" | "KB" | "GIB" | "MIB" | "KIB"
            ))
}

fn extract_mem_spec(tokens: &[NlToken], skip_idxs: &[usize]) -> Result<Option<(usize, String)>> {
    for i in 0..tokens.len().saturating_sub(1) {
        if skip_idxs.contains(&i) || skip_idxs.contains(&(i + 1)) || tokens[i + 1].explicit_quote {
            continue;
        }
        let next = normalize_resource_unit_token(&tokens[i + 1].text);
        if matches!(next.as_str(), "ram" | "memory" | "mem") {
            let v = token_operand(&tokens[i]);
            if is_valid_mem_size_token(v) {
                return Ok(Some((i, v.to_ascii_uppercase())));
            }
            if is_mem_value_candidate(v) {
                bail!(
                    "invalid memory limit '{}' in natural-language request (expected positive size like 512M, 2G, or 1073741824B)",
                    v
                );
            }
        }
    }
    Ok(None)
}

const NON_OUTPUT_WORDS: &[&str] = &[
    "small",
    "smallest",
    "possible",
    "fast",
    "fastest",
    "max",
    "maximum",
    "balanced",
    "high",
    "highest",
    "compact",
    "ultra",
    "best",
    "extreme",
    "tight",
    "default",
    "normal",
    "locally",
    "local",
    "a",
    "an",
    "the",
    "my",
    "this",
    "all",
    "speed",
    "size",
    "ratio",
    "compression",
    "save",
    "reduce",
    "shrink",
    "compress",
    "keep",
    "make",
    "avoid",
    "prevent",
    "test",
    "verify",
    "check",
    "free",
    "improve",
];

fn is_exclude_cue(word: &str) -> bool {
    matches!(
        word.to_ascii_lowercase().as_str(),
        "exclude" | "excluding" | "skip" | "skipping" | "ignore"
    )
}

fn is_unquoted_to_purpose_word(cl: &str, allow_local_dir_tail: bool) -> bool {
    if allow_local_dir_tail && cl == "local" {
        return false;
    }
    NON_OUTPUT_WORDS.contains(&cl)
}

fn is_unquoted_first_exclude_modifier(tok: &NlToken) -> bool {
    if tok.explicit_quote {
        return false;
    }
    let op = token_operand(tok);
    if op.is_empty() {
        return true;
    }
    let low = op.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "locally"
            | "verify"
            | "verified"
            | "and"
            | "&"
            | "to"
            | "into"
            | "as"
            | "using"
            | "use"
            | "with"
            | "without"
            | "from"
            | "for"
            | "in"
            | "on"
            | "at"
            | "under"
            | "fast"
            | "faster"
            | "fastest"
            | "quiet"
            | "silently"
            | "overwrite"
            | "force"
    )
}

fn is_bare_to_continuation(tokens: &[NlToken], next_idx: usize) -> bool {
    if next_idx >= tokens.len() {
        return true;
    }
    let w1 = tokens[next_idx]
        .text
        .trim_end_matches(',')
        .to_ascii_lowercase();
    if matches!(w1.as_str(), "using" | "with" | "without" | "locally") {
        return true;
    }
    if matches!(w1.as_str(), "and" | "&" | "then")
        && next_idx + 1 < tokens.len()
        && !tokens[next_idx].explicit_quote
        && !tokens[next_idx + 1].explicit_quote
    {
        let w2 = tokens[next_idx + 1]
            .text
            .trim_end_matches(',')
            .to_ascii_lowercase();
        if matches!(
            w2.as_str(),
            "verify" | "verified" | "check" | "test" | "list"
        ) {
            return true;
        }
    }
    if next_idx + 1 < tokens.len()
        && !tokens[next_idx].explicit_quote
        && !tokens[next_idx + 1].explicit_quote
    {
        let w2 = tokens[next_idx + 1]
            .text
            .trim_end_matches([',', ';'])
            .to_ascii_lowercase();
        if (w1 == "local" && w2 == "only") || (w1 == "only" && w2 == "local") {
            return true;
        }
        if w1 == "this"
            && w2 == "pc"
            && next_idx + 2 < tokens.len()
            && !tokens[next_idx + 2].explicit_quote
            && tokens[next_idx + 2]
                .text
                .trim_end_matches([',', ';'])
                .eq_ignore_ascii_case("only")
        {
            return true;
        }
        if matches!(w1.as_str(), "use" | "at" | "limit" | "max" | "cap")
            && is_resource_value_at(tokens, next_idx + 1)
        {
            return true;
        }
        if ((w1 == "at" && w2 == "most") || (w1 == "up" && w2 == "to"))
            && next_idx + 2 < tokens.len()
            && is_resource_value_at(tokens, next_idx + 2)
        {
            return true;
        }
    } else if !tokens[next_idx].explicit_quote
        && matches!(w1.as_str(), "use" | "at" | "limit" | "max" | "cap")
        && next_idx + 1 < tokens.len()
        && is_resource_value_at(tokens, next_idx + 1)
    {
        return true;
    }
    false
}

fn is_cli_flag_stopper(op: &str) -> bool {
    op.starts_with("--")
        || matches!(
            op,
            "-o" | "-m" | "-l" | "-i" | "-c" | "-p" | "-t" | "-f" | "-q" | "-v" | "-V" | "-h"
        )
}

fn is_hard_exclude_stopper_tok(tok: &NlToken) -> bool {
    if tok.explicit_quote {
        return false;
    }
    let op = token_operand(tok);
    if is_cli_flag_stopper(op) {
        return true;
    }
    matches!(
        op.to_ascii_lowercase().as_str(),
        "locally" | "verify" | "verified" | "using" | "with" | "without" | "into" | "and" | "&"
    )
}

fn is_local_only_phrase_at(tokens: &[NlToken], idx: usize) -> bool {
    if idx >= tokens.len() || tokens[idx].explicit_quote {
        return false;
    }
    let w1 = tokens[idx]
        .text
        .trim_end_matches([',', ';'])
        .to_ascii_lowercase();
    if w1 == "locally" {
        return true;
    }
    if idx + 1 < tokens.len() && !tokens[idx + 1].explicit_quote {
        let w2 = tokens[idx + 1]
            .text
            .trim_end_matches([',', ';'])
            .to_ascii_lowercase();
        if (w1 == "local" && w2 == "only")
            || (w1 == "only" && w2 == "local")
            || (w1 == "without" && w2 == "remote")
            || (w1 == "no" && w2 == "remote")
        {
            return true;
        }
        if w1 == "this"
            && w2 == "pc"
            && idx + 2 < tokens.len()
            && !tokens[idx + 2].explicit_quote
            && tokens[idx + 2]
                .text
                .trim_end_matches([',', ';'])
                .eq_ignore_ascii_case("only")
        {
            return true;
        }
    }
    false
}

fn compute_exclusion_tail_continuations(tokens: &[NlToken]) -> Vec<bool> {
    let mut dp = vec![false; tokens.len() + 1];
    dp[tokens.len()] = true;
    for next_idx in (0..tokens.len()).rev() {
        if is_local_only_phrase_at(tokens, next_idx) {
            dp[next_idx] = true;
            continue;
        }
        if !tokens[next_idx].explicit_quote {
            let op = token_operand(&tokens[next_idx]);
            if is_cli_flag_stopper(op) || op.eq_ignore_ascii_case("into") {
                dp[next_idx] = true;
                continue;
            }
            if matches!(
                tokens[next_idx].text.to_ascii_lowercase().as_str(),
                "and" | "&"
            ) && next_idx + 1 < tokens.len()
            {
                let item = &tokens[next_idx + 1];
                let item_op = token_operand(item);
                if !item_op.is_empty()
                    && !is_hard_exclude_stopper_tok(item)
                    && !is_local_only_phrase_at(tokens, next_idx + 1)
                    && (token_has_separator_comma(item)
                        || !is_exclude_list_stopper(item)
                        || dp[next_idx + 2])
                {
                    dp[next_idx] = true;
                    continue;
                }
            }
        }
        dp[next_idx] = is_bare_to_continuation(tokens, next_idx);
    }
    dp
}

fn is_in_exclude_list_continuation(tokens: &[NlToken], idx: usize) -> bool {
    if idx == 0 {
        return false;
    }
    let mut cur = idx;
    while cur > 0 {
        let prev = cur - 1;
        if !tokens[prev].explicit_quote && is_exclude_cue(&tokens[prev].text) {
            return true;
        }
        if !tokens[prev].explicit_quote
            && matches!(tokens[prev].text.to_ascii_lowercase().as_str(), "and" | "&")
            && prev > 0
        {
            cur = prev;
            continue;
        }
        if token_has_separator_comma(&tokens[prev]) {
            cur = prev;
            continue;
        }
        return false;
    }
    false
}

fn is_rejected_unquoted_option_dest(cue_lower: &str, tok: &NlToken, cand: &str) -> bool {
    if tok.explicit_quote {
        return false;
    }
    if matches!(cue_lower, "-o" | "--output") {
        cand.starts_with('-')
    } else {
        is_cli_flag_stopper(cand)
    }
}

fn collect_unambiguous_output_target_idxs(
    tokens: &[NlToken],
    allow_bare_to: bool,
    exclude_idxs: &[usize],
) -> Vec<usize> {
    let tail_cont = compute_exclusion_tail_continuations(tokens);
    let mut out = Vec::new();
    for i in 0..tokens.len() {
        if exclude_idxs.contains(&i) || tokens[i].explicit_quote {
            continue;
        }
        if i > 0
            && !tokens[i - 1].explicit_quote
            && is_exclude_cue(&tokens[i - 1].text)
            && !out.contains(&(i - 1))
        {
            continue;
        }
        let w = tokens[i].text.to_ascii_lowercase();
        if w.starts_with("--output=") {
            out.push(i);
            continue;
        }
        let dest_idx = if matches!(w.as_str(), "into" | "-o" | "--output") {
            i + 1
        } else if w == "output" {
            if i + 1 < tokens.len()
                && !exclude_idxs.contains(&(i + 1))
                && !tokens[i + 1].explicit_quote
                && tokens[i + 1].text.eq_ignore_ascii_case("to")
            {
                i + 2
            } else if is_in_exclude_list_continuation(tokens, i) && tail_cont[i + 1] {
                // `output` is an exclusion-list operand (e.g. `excluding cache, output locally`),
                // not a destination cue; do not reserve its trailing modifier token.
                continue;
            } else {
                i + 1
            }
        } else if w == "to"
            && !(i > 0
                && !tokens[i - 1].explicit_quote
                && tokens[i - 1].text.eq_ignore_ascii_case("output"))
        {
            let cand_idx = i + 1;
            if cand_idx >= tokens.len() || exclude_idxs.contains(&cand_idx) {
                continue;
            }
            if is_to_resource_limit_operand(tokens, i, cand_idx, exclude_idxs) {
                continue;
            }
            let cand = token_operand(&tokens[cand_idx]);
            if is_rejected_unquoted_option_dest(&w, &tokens[cand_idx], cand) {
                continue;
            }
            let cl = cand.to_ascii_lowercase();
            let quoted_dest_ok =
                allow_bare_to && tokens[cand_idx].explicit_quote && !cand.is_empty();
            let allow_local_dir_tail =
                allow_bare_to && is_bare_to_continuation(tokens, cand_idx + 1);
            let is_purpose_word = is_unquoted_to_purpose_word(&cl, allow_local_dir_tail);
            let tail_ok = allow_bare_to
                && !cand.is_empty()
                && (quoted_dest_ok
                    || (!is_purpose_word && is_bare_to_continuation(tokens, cand_idx + 1)));
            if (!quoted_dest_ok && is_purpose_word) || (!looks_like_path(cand) && !tail_ok) {
                continue;
            }
            cand_idx
        } else if w == "as" {
            let cand_idx = i + 1;
            if cand_idx >= tokens.len() || exclude_idxs.contains(&cand_idx) {
                continue;
            }
            let cand = token_operand(&tokens[cand_idx]);
            let cl = cand.to_ascii_lowercase();
            if NON_OUTPUT_WORDS.contains(&cl.as_str()) || !looks_like_path(cand) {
                continue;
            }
            cand_idx
        } else {
            continue;
        };
        if dest_idx < tokens.len()
            && !exclude_idxs.contains(&dest_idx)
            && !is_rejected_unquoted_option_dest(
                &w,
                &tokens[dest_idx],
                token_operand(&tokens[dest_idx]),
            )
        {
            out.push(dest_idx);
        }
    }
    out
}

fn extract_output_path_by_cues(
    tokens: &[NlToken],
    explicit_only: bool,
    allow_bare_to: bool,
    reserved_idxs: &[usize],
) -> Result<Option<(usize, String)>> {
    for i in 0..tokens.len() {
        if reserved_idxs.contains(&i) || tokens[i].explicit_quote {
            continue;
        }
        let w = tokens[i].text.to_ascii_lowercase();
        if explicit_only && w.starts_with("--output=") {
            let raw_att = &token_operand(&tokens[i])[9..];
            let att = raw_att
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| {
                    raw_att
                        .strip_prefix('\'')
                        .and_then(|s| s.strip_suffix('\''))
                })
                .unwrap_or(raw_att);
            if att.is_empty() {
                bail!("missing output destination after '--output=' in natural-language request");
            }
            return Ok(Some((i, att.to_string())));
        }
        let (matched, is_output_to) = if explicit_only {
            let two_word = w == "output"
                && i + 1 < tokens.len()
                && !reserved_idxs.contains(&(i + 1))
                && !tokens[i + 1].explicit_quote
                && tokens[i + 1].text.eq_ignore_ascii_case("to");
            (
                matches!(w.as_str(), "into" | "output" | "-o" | "--output"),
                two_word,
            )
        } else {
            (matches!(w.as_str(), "to" | "as"), false)
        };
        if !matched {
            continue;
        }
        let dest_idx = if is_output_to { i + 2 } else { i + 1 };
        let cue_label = if is_output_to {
            "output to"
        } else {
            tokens[i].text.as_str()
        };
        if dest_idx >= tokens.len() || reserved_idxs.contains(&dest_idx) {
            if explicit_only {
                bail!(
                    "missing output destination after '{}' in natural-language request",
                    cue_label
                );
            }
            continue;
        }
        let cand = token_operand(&tokens[dest_idx]);
        if cand.is_empty() {
            if explicit_only || tokens[dest_idx].explicit_quote {
                bail!(
                    "missing output destination after '{}' in natural-language request",
                    cue_label
                );
            }
            continue;
        }
        if is_rejected_unquoted_option_dest(&w, &tokens[dest_idx], cand) {
            if explicit_only {
                bail!(
                    "missing output destination after '{}' in natural-language request (got unquoted option '{}'; quote the filename or use --output={})",
                    cue_label,
                    cand,
                    cand
                );
            }
            continue;
        }
        let cl = cand.to_ascii_lowercase();
        // Honor explicit extraction destination `extract <arc> to <dir>` (including `local` or any
        // nonempty quoted operand before trailing prose) BEFORE stop-word rejection, while keeping
        // unquoted purpose clauses ("to save space", "to verify locally") rejected.
        let quoted_dest_ok =
            w == "to" && allow_bare_to && tokens[dest_idx].explicit_quote && !cand.is_empty();
        let allow_local_dir_tail =
            w == "to" && allow_bare_to && is_bare_to_continuation(tokens, dest_idx + 1);
        let is_non_output_word = is_unquoted_to_purpose_word(&cl, allow_local_dir_tail);
        let tail_ok = w == "to"
            && allow_bare_to
            && !cand.is_empty()
            && (quoted_dest_ok
                || (!is_non_output_word && is_bare_to_continuation(tokens, dest_idx + 1)));
        if matches!(w.as_str(), "as" | "to") && !quoted_dest_ok && is_non_output_word {
            continue;
        }
        // For "as", require an explicit path/filename so English phrases like "as small as possible" never match.
        if w == "as" && !looks_like_path(cand) {
            continue;
        }
        if w == "to" && is_to_resource_limit_operand(tokens, i, dest_idx, reserved_idxs) {
            continue;
        }
        if w == "to" && !looks_like_path(cand) && !tail_ok {
            continue;
        }
        if looks_like_path(cand) || matches!(w.as_str(), "into" | "to" | "output" | "-o") {
            return Ok(Some((dest_idx, cand.to_string())));
        }
    }
    Ok(None)
}

fn extract_output_path(
    tokens: &[NlToken],
    allow_bare_to: bool,
    reserved_idxs: &[usize],
) -> Result<Option<(usize, String)>> {
    if let Some(hit) = extract_output_path_by_cues(tokens, true, allow_bare_to, reserved_idxs)? {
        return Ok(Some(hit));
    }
    extract_output_path_by_cues(tokens, false, allow_bare_to, reserved_idxs)
}

fn is_exclude_list_stopper(tok: &NlToken) -> bool {
    if tok.explicit_quote {
        return false;
    }
    let op = token_operand(tok);
    if op.is_empty() || is_cli_flag_stopper(op) || is_action_verb_token(op) || is_exclude_cue(op) {
        return true;
    }
    let low = op.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "to" | "into"
            | "as"
            | "output"
            | "out"
            | "using"
            | "use"
            | "with"
            | "without"
            | "locally"
            | "verify"
            | "verified"
            | "make"
            | "keep"
            | "save"
            | "store"
            | "write"
            | "only"
            | "in"
            | "on"
            | "from"
            | "for"
            | "at"
            | "under"
            | "no"
            | "don't"
            | "dont"
            | "and"
            | "&"
    )
}

fn push_exclude_token(tok: &NlToken, out: &mut Vec<String>) {
    // Preserve literal commas for both explicitly quoted single-string tokens and shell-separated argv operands.
    if tok.explicit_quote || tok.preserve_punctuation {
        if !tok.text.is_empty() {
            out.push(tok.text.clone());
        }
    } else {
        for part in tok.text.split(',') {
            if !part.is_empty() {
                out.push(part.to_string());
            }
        }
    }
}

fn extract_excludes(tokens: &[NlToken], skip_idxs: &[usize]) -> Result<(Vec<String>, Vec<usize>)> {
    let tail_cont = compute_exclusion_tail_continuations(tokens);
    let mut out = Vec::new();
    let mut idxs = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        if skip_idxs.contains(&i) {
            i += 1;
            continue;
        }
        if !tokens[i].explicit_quote && is_exclude_cue(&tokens[i].text) {
            if i + 1 >= tokens.len()
                || skip_idxs.contains(&(i + 1))
                || is_unquoted_first_exclude_modifier(&tokens[i + 1])
            {
                bail!(
                    "missing exclusion pattern after '{}' in natural-language request",
                    tokens[i].text
                );
            }
            let before = out.len();
            push_exclude_token(&tokens[i + 1], &mut out);
            if out.len() == before {
                bail!(
                    "missing exclusion pattern after '{}' in natural-language request",
                    tokens[i].text
                );
            }
            idxs.push(i + 1);
            let mut prev_had_comma = token_has_separator_comma(&tokens[i + 1]);
            let mut j = i + 2;
            while j < tokens.len() && !skip_idxs.contains(&j) {
                let is_and = !tokens[j].explicit_quote
                    && matches!(tokens[j].text.to_ascii_lowercase().as_str(), "and" | "&");
                if is_and {
                    let next_idx = j + 1;
                    let and_item_ok = next_idx < tokens.len()
                        && !skip_idxs.contains(&next_idx)
                        && !is_hard_exclude_stopper_tok(&tokens[next_idx])
                        && !is_local_only_phrase_at(tokens, next_idx)
                        && (!is_exclude_list_stopper(&tokens[next_idx]) || tail_cont[next_idx + 1]);
                    if and_item_ok {
                        idxs.push(j);
                        push_exclude_token(&tokens[next_idx], &mut out);
                        idxs.push(next_idx);
                        prev_had_comma = token_has_separator_comma(&tokens[next_idx]);
                        j = next_idx + 1;
                        continue;
                    }
                    break;
                }
                let comma_continued_item = prev_had_comma
                    && !is_hard_exclude_stopper_tok(&tokens[j])
                    && !is_local_only_phrase_at(tokens, j)
                    && (token_has_separator_comma(&tokens[j])
                        || !is_exclude_list_stopper(&tokens[j])
                        || tail_cont[j + 1]);
                let item_op = token_operand(&tokens[j]);
                if comma_continued_item
                    && !item_op.is_empty()
                    && (tokens[j].explicit_quote || !is_cli_flag_stopper(item_op))
                {
                    push_exclude_token(&tokens[j], &mut out);
                    idxs.push(j);
                    prev_had_comma = token_has_separator_comma(&tokens[j]);
                    j += 1;
                    continue;
                }
                break;
            }
            i = j;
            continue;
        }
        i += 1;
    }
    Ok((out, idxs))
}

fn is_explicit_resource_clause_at(tokens: &[NlToken], idx: usize) -> bool {
    if idx == 0 || tokens[idx - 1].explicit_quote {
        return false;
    }
    let prev = tokens[idx - 1]
        .text
        .trim_end_matches(',')
        .to_ascii_lowercase();
    if matches!(
        prev.as_str(),
        "using" | "use" | "with" | "at" | "limit" | "max" | "cap"
    ) {
        return true;
    }
    if idx >= 2 && !tokens[idx - 2].explicit_quote {
        let prev2 = tokens[idx - 2]
            .text
            .trim_end_matches(',')
            .to_ascii_lowercase();
        if (prev2 == "at" && prev == "most") || (prev2 == "up" && prev == "to") {
            return true;
        }
    }
    false
}

fn is_resource_value_at(tokens: &[NlToken], idx: usize) -> bool {
    if idx + 1 >= tokens.len() || tokens[idx + 1].explicit_quote {
        return false;
    }
    if tokens[idx].explicit_quote && !is_explicit_resource_clause_at(tokens, idx) {
        return false;
    }
    let v = token_operand(&tokens[idx]);
    if v.is_empty() {
        return false;
    }
    let next = normalize_resource_unit_token(&tokens[idx + 1].text);
    if matches!(
        next.as_str(),
        "cpu" | "threads" | "thread" | "cores" | "core"
    ) {
        if let Some(pct) = v.strip_suffix('%') {
            return !pct.is_empty()
                && pct
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == '-' || c == '.' || c == '+');
        }
        return v.chars().any(|c| c.is_ascii_digit())
            && v.chars()
                .all(|c| c.is_ascii_digit() || c == '-' || c == '.' || c == '+');
    }
    if matches!(next.as_str(), "ram" | "memory" | "mem") {
        return is_valid_mem_size_token(v) || is_mem_value_candidate(v);
    }
    false
}

fn extract_input_path(
    tokens: &[NlToken],
    leading_verb_idx: Option<usize>,
    reserved_idxs: &[usize],
    base_dir: &Path,
) -> Option<(usize, String)> {
    let is_reserved =
        |idx: usize| -> bool { leading_verb_idx == Some(idx) || reserved_idxs.contains(&idx) };
    let path_exists = |s: &str| -> bool {
        if Path::new(s).is_absolute() {
            Path::new(s).exists()
        } else {
            base_dir.join(s).exists()
        }
    };
    // 1. Prefer an explicit path-like token that already exists on disk (prevents a bare CWD file named `fast`
    //    from hijacking `"fast backup of ./logs"`), excluding resource operands like `1.5 cpu` or `using "2.5G" ram`.
    for (idx, tok) in tokens.iter().enumerate() {
        if is_reserved(idx) || is_resource_value_at(tokens, idx) {
            continue;
        }
        let s = token_operand(tok);
        if looks_like_path(s) && path_exists(s) {
            return Some((idx, s.to_string()));
        }
    }
    // 2. Otherwise match any explicit path-like token (even if not yet created / in tests),
    //    skipping resource specs such as `2.5G ram`, `using "2.5G" ram`, or `1.5 cpu`.
    for (idx, tok) in tokens.iter().enumerate() {
        if is_reserved(idx) || is_resource_value_at(tokens, idx) {
            continue;
        }
        let s = token_operand(tok);
        if looks_like_path(s) {
            return Some((idx, s.to_string()));
        }
    }
    // 3. Prefer an existing explicitly quoted input token before searching unquoted prose words
    //    (e.g., `please compress "release notes"` when both `please` and `release notes` exist).
    for (idx, tok) in tokens.iter().enumerate() {
        if is_reserved(idx) || !tok.explicit_quote || is_resource_value_at(tokens, idx) {
            continue;
        }
        let s = token_operand(tok);
        if !s.is_empty() && path_exists(s) {
            return Some((idx, s.to_string()));
        }
    }
    // 4. Fallback to an existing bare filename on disk, excluding resource operands like `2 cpu`.
    for (idx, tok) in tokens.iter().enumerate() {
        if is_reserved(idx) || is_resource_value_at(tokens, idx) {
            continue;
        }
        let s = token_operand(tok);
        if !s.is_empty() && path_exists(s) {
            return Some((idx, s.to_string()));
        }
    }
    None
}
