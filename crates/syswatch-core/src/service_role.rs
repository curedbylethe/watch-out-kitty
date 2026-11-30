//! Recognition of a small, closed set of development-server roles.
//!
//! The classifier reads only a bounded prefix of the argument tail and retains
//! a closed role plus an optional port hint. No argument string, path, or full
//! command line is retained, logged, or serialized. This table is the single
//! extension point: a new role needs a runtime gate entry here, and consumers
//! must not widen the set on their own.
/// Maximum number of argument-tail tokens inspected.
pub const MAX_INSPECTED_ARGS: usize = 8;
/// Maximum total bytes of argument-tail tokens inspected.
pub const MAX_INSPECTED_BYTES: usize = 512;
const NODE_TOKENS: [&str; 6] = [
    "http-server",
    "serve",
    "vite",
    "webpack",
    "nodemon",
    "next-server",
];
/// Closed role vocabulary from program label and bounded arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRole {
    Unknown,
    PythonHttpServer,
    NodeDevServer,
    DenoDevServer,
    PhpDevServer,
    RubyHttpd,
}

impl std::fmt::Display for ServiceRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unknown => "unrecognized",
            Self::PythonHttpServer => "python http",
            Self::NodeDevServer => "node dev",
            Self::DenoDevServer => "deno dev",
            Self::PhpDevServer => "php dev",
            Self::RubyHttpd => "ruby httpd",
        })
    }
}

/// Result of one classification. `Unknown` with no port means inspected but unrecognized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceRoleHint {
    pub role: ServiceRole,
    pub port_hint: Option<u16>,
}
/// Whether an argument tail may be inspected for this program label.
pub fn is_known_runtime(program: &str) -> bool {
    is_python(program) || matches!(program, "node" | "nodejs" | "deno" | "php" | "ruby" | "bun")
}
/// Classifies a program label and its argument tail (arguments only, no program).
pub fn classify(program: &str, args: &[String]) -> ServiceRoleHint {
    if !is_known_runtime(program) {
        return ServiceRoleHint {
            role: ServiceRole::Unknown,
            port_hint: None,
        };
    }
    let mut inspected: Vec<&str> = Vec::with_capacity(args.len().min(MAX_INSPECTED_ARGS));
    let mut budget = MAX_INSPECTED_BYTES;
    for arg in args.iter().take(MAX_INSPECTED_ARGS) {
        let len = arg.len();
        if len > budget {
            break;
        }
        budget -= len;
        inspected.push(arg.as_str());
    }
    let role = if is_python(program) {
        inspected
            .contains(&"http.server")
            .then_some(ServiceRole::PythonHttpServer)
    } else if matches!(program, "node" | "nodejs") {
        match first_non_flag(&inspected) {
            Some((_, token)) if NODE_TOKENS.contains(&token) => Some(ServiceRole::NodeDevServer),
            Some((index, "next")) if inspected.get(index + 1) == Some(&"dev") => {
                Some(ServiceRole::NodeDevServer)
            }
            _ => None,
        }
    } else if program == "deno" {
        (first_non_flag(&inspected).is_some_and(|(_, token)| token == "serve"))
            .then_some(ServiceRole::DenoDevServer)
    } else if program == "php" {
        inspected
            .contains(&"-S")
            .then_some(ServiceRole::PhpDevServer)
    } else if program == "ruby" {
        inspected
            .contains(&"-run")
            .then_some(ServiceRole::RubyHttpd)
    } else {
        None
    };
    let role = role.unwrap_or(ServiceRole::Unknown);
    let port_hint = (role != ServiceRole::Unknown)
        .then(|| port_hint(&inspected))
        .flatten();
    ServiceRoleHint { role, port_hint }
}
fn is_python(program: &str) -> bool {
    program == "python" || program == "python3" || program.starts_with("python3.")
}
fn first_non_flag<'a>(args: &[&'a str]) -> Option<(usize, &'a str)> {
    args.iter()
        .copied()
        .enumerate()
        .find(|(_, arg)| !arg.starts_with('-'))
}
fn port_hint(args: &[&str]) -> Option<u16> {
    let mut iter = args.iter().copied();
    while let Some(arg) = iter.next() {
        if let Some(value) = arg.strip_prefix("--port=") {
            if let Some(port) = decimal_port(value) {
                return Some(port);
            }
        } else if arg == "--port" {
            if let Some(port) = iter.next().and_then(decimal_port) {
                return Some(port);
            }
        }
    }
    args.iter().copied().find_map(decimal_port)
}
fn decimal_port(token: &str) -> Option<u16> {
    if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    token
        .parse::<u32>()
        .ok()
        .and_then(|value| u16::try_from(value).ok())
        .filter(|port| *port > 0)
}
#[cfg(test)]
mod tests {
    use super::{
        MAX_INSPECTED_ARGS, MAX_INSPECTED_BYTES, ServiceRole, ServiceRoleHint, classify,
        is_known_runtime,
    };
    fn hint(program: &str, args: &[&str]) -> ServiceRoleHint {
        let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
        classify(program, &args)
    }
    #[test]
    fn recognition_table() {
        let cases: &[(&str, &[&str], ServiceRole)] = &[
            (
                "python",
                &["-m", "http.server"],
                ServiceRole::PythonHttpServer,
            ),
            (
                "python3",
                &["-m", "http.server", "3099"],
                ServiceRole::PythonHttpServer,
            ),
            (
                "python3.11",
                &["http.server"],
                ServiceRole::PythonHttpServer,
            ),
            ("node", &["http-server"], ServiceRole::NodeDevServer),
            ("node", &["serve"], ServiceRole::NodeDevServer),
            ("node", &["vite"], ServiceRole::NodeDevServer),
            ("node", &["webpack"], ServiceRole::NodeDevServer),
            ("node", &["nodemon"], ServiceRole::NodeDevServer),
            ("node", &["next-server"], ServiceRole::NodeDevServer),
            ("node", &["next", "dev"], ServiceRole::NodeDevServer),
            ("nodejs", &["vite"], ServiceRole::NodeDevServer),
            ("node", &["--inspect", "vite"], ServiceRole::NodeDevServer),
            ("deno", &["serve"], ServiceRole::DenoDevServer),
            ("php", &["-S", "localhost:3099"], ServiceRole::PhpDevServer),
            ("ruby", &["-run", "webrick"], ServiceRole::RubyHttpd),
        ];
        for (program, args, expected) in cases {
            assert_eq!(hint(program, args).role, *expected, "{program} {args:?}");
        }
    }
    #[test]
    fn unknown_program_is_never_recognized() {
        assert_eq!(
            hint("zsh", &["-m", "http.server"]).role,
            ServiceRole::Unknown
        );
        assert!(!is_known_runtime("zsh"));
        assert!(is_known_runtime("bun"));
    }
    #[test]
    fn runtime_without_matching_arguments_is_inspected_but_unknown() {
        let result = hint("python3", &["script.py"]);
        assert_eq!(
            result,
            ServiceRoleHint {
                role: ServiceRole::Unknown,
                port_hint: None
            }
        );
    }
    #[test]
    fn port_hint_from_positional_and_port_flags() {
        assert_eq!(
            hint("python3", &["-m", "http.server", "3099"]).port_hint,
            Some(3099)
        );
        assert_eq!(
            hint("node", &["vite", "--port", "5173"]).port_hint,
            Some(5173)
        );
        assert_eq!(
            hint("deno", &["serve", "--port=8000"]).port_hint,
            Some(8000)
        );
    }
    #[test]
    fn port_flag_wins_over_an_earlier_numeric_argument() {
        assert_eq!(
            hint("node", &["vite", "--workers", "4", "--port", "5173"]).port_hint,
            Some(5173)
        );
        assert_eq!(
            hint("python3", &["-m", "http.server", "123", "--port=3099"]).port_hint,
            Some(3099)
        );
    }
    #[test]
    fn no_port_hint_for_invalid_values() {
        for invalid in ["0", "65536", "abc", "-1"] {
            let result = hint("python3", &["-m", "http.server", invalid]);
            assert_eq!(result.port_hint, None, "{invalid}");
            assert_eq!(result.role, ServiceRole::PythonHttpServer);
        }
    }
    #[test]
    fn arguments_beyond_the_count_cap_are_not_inspected() {
        let short: Vec<&str> = ["-m", "http.server"]
            .iter()
            .copied()
            .chain(std::iter::repeat_n("x", MAX_INSPECTED_ARGS))
            .collect();
        assert_eq!(hint("python3", &short).role, ServiceRole::PythonHttpServer);
        let long: Vec<&str> = ["-m"]
            .iter()
            .copied()
            .chain(std::iter::repeat_n("x", MAX_INSPECTED_ARGS - 1))
            .chain(["http.server"])
            .collect();
        assert_eq!(hint("python3", &long).role, ServiceRole::Unknown);
    }
    #[test]
    fn arguments_beyond_the_byte_cap_are_not_inspected() {
        let long = "x".repeat(MAX_INSPECTED_BYTES - 1);
        let args = ["-m", long.as_str(), "http.server"];
        assert_eq!(hint("python3", &args).role, ServiceRole::Unknown);
    }
    #[test]
    fn port_beyond_the_count_cap_is_not_a_hint() {
        let args: Vec<&str> = ["-m", "http.server"]
            .iter()
            .copied()
            .chain(std::iter::repeat_n("x", MAX_INSPECTED_ARGS - 2))
            .chain(["3099"])
            .collect();
        assert_eq!(hint("python3", &args).port_hint, None);
    }
}
