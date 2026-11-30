//! Sanitized executable-family identification.
//!
//! The only input is a collected executable path. Every retained string is a
//! capped, lossy-decoded basename: no full path is retained, returned, or
//! formatted, and no argv element beyond the executable path is read. Link
//! walking follows at most [`MAX_LINK_HOPS`] `read_link` calls and never uses
//! unbounded canonicalization.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

const MAX_BASENAME_BYTES: usize = 64;
const MAX_VERSION_BYTES: usize = 32;
const MAX_LINK_HOPS: u8 = 8;
const RESOLVE_CACHE_CAP: usize = 1024;

/// A path-free identity for one executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutableFamily {
    /// Capped basename of the canonical executable.
    pub program_key: String,
    /// Capped basename of the installation directory, when one is present.
    pub install_key: Option<String>,
    /// Version recognized only from a strict `X.Y.Z` directory segment.
    pub version: Option<ExeVersion>,
    /// Role from canonical basename tokens, never from argv or evidence.
    pub role: ExecutableRole,
    /// Result of the bounded link walk.
    pub link_state: LinkState,
}

impl ExecutableFamily {
    /// Stable grouping key built from basenames only.
    pub fn family_key(&self) -> String {
        match &self.install_key {
            Some(install) => format!("{}|{install}|{}", install.len(), self.program_key),
            None => self.program_key.clone(),
        }
    }
}

/// A version recognized from a directory segment matching `X.Y.Z`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExeVersion(pub String);

/// Closed role vocabulary from canonical basename tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutableRole {
    Daemon,
    Worker,
    Helper,
    Spare,
    Unknown,
}

/// Outcome of the bounded symlink walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    Direct,
    Symlink { hops: u8 },
    Unresolved,
}

/// One observation of an executable path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutableObservation {
    pub family: ExecutableFamily,
    /// One cached `metadata` check reports the canonical path as absent.
    pub missing: bool,
    /// Family key or version differs from the caller-supplied previous view.
    pub replaced: bool,
}

#[derive(Clone)]
struct CachedResolution {
    canonical: PathBuf,
    link_state: LinkState,
    exists: bool,
}

#[derive(Default)]
struct CacheState {
    entries: HashMap<PathBuf, CachedResolution>,
    order: VecDeque<PathBuf>,
}

/// Fixed-capacity, per-scan cache of canonical paths and metadata checks.
///
/// The caller clears it at the start of each scan.
pub struct ResolveCache {
    state: RefCell<CacheState>,
}

impl Default for ResolveCache {
    fn default() -> Self {
        Self {
            state: RefCell::new(CacheState::default()),
        }
    }
}

impl ResolveCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drops all cached resolutions and metadata checks.
    pub fn clear(&self) {
        let mut state = self.state.borrow_mut();
        state.entries.clear();
        state.order.clear();
    }

    /// Observes a path with no previous view to compare against.
    pub fn observe(&self, path: &Path) -> ExecutableObservation {
        self.observe_inner(path, None)
    }

    /// Observes a path against the caller-supplied previous observation.
    pub fn observe_with_previous(
        &self,
        path: &Path,
        previous: &ExecutableObservation,
    ) -> ExecutableObservation {
        self.observe_inner(path, Some(previous))
    }

    fn observe_inner(
        &self,
        path: &Path,
        previous: Option<&ExecutableObservation>,
    ) -> ExecutableObservation {
        let (family, missing) = if path.as_os_str().is_empty() || !path.is_absolute() {
            (
                ExecutableFamily {
                    program_key: String::new(),
                    install_key: None,
                    version: None,
                    role: ExecutableRole::Unknown,
                    link_state: LinkState::Unresolved,
                },
                true,
            )
        } else {
            let (canonical, link_state, exists) = self.cached_resolution(path);
            if link_state == LinkState::Unresolved {
                (
                    ExecutableFamily {
                        program_key: String::new(),
                        install_key: None,
                        version: None,
                        role: ExecutableRole::Unknown,
                        link_state,
                    },
                    true,
                )
            } else {
                (family_from(&canonical, link_state), !exists)
            }
        };
        let replaced = previous.is_some_and(|previous| {
            previous.family.family_key() != family.family_key()
                || previous.family.version != family.version
        });
        ExecutableObservation {
            family,
            missing,
            replaced,
        }
    }

    fn cached_resolution(&self, path: &Path) -> (PathBuf, LinkState, bool) {
        {
            let state = self.state.borrow();
            if let Some(cached) = state.entries.get(path) {
                return (cached.canonical.clone(), cached.link_state, cached.exists);
            }
        }

        let (canonical, hops, resolved, exists) = bounded_resolve(path);
        let resolved = resolved && canonical.file_name().is_some();
        let canonical = if resolved {
            canonical
        } else {
            path.to_path_buf()
        };
        let link_state = if !resolved {
            LinkState::Unresolved
        } else if hops == 0 {
            LinkState::Direct
        } else {
            LinkState::Symlink { hops }
        };
        let exists = resolved && exists;

        let mut state = self.state.borrow_mut();
        if state.entries.len() >= RESOLVE_CACHE_CAP
            && let Some(oldest) = state.order.pop_front()
        {
            state.entries.remove(&oldest);
        }
        state.order.push_back(path.to_path_buf());
        state.entries.insert(
            path.to_path_buf(),
            CachedResolution {
                canonical: canonical.clone(),
                link_state,
                exists,
            },
        );
        (canonical, link_state, exists)
    }

    #[cfg(test)]
    fn entry_count(&self) -> usize {
        self.state.borrow().entries.len()
    }
}

#[derive(Clone)]
enum Step {
    Root(OsString),
    Parent,
    Normal(OsString),
}

fn steps(path: &Path) -> VecDeque<Step> {
    path.components()
        .filter_map(|component| match component {
            Component::RootDir => Some(Step::Root(component.as_os_str().to_os_string())),
            Component::ParentDir => Some(Step::Parent),
            Component::CurDir => None,
            Component::Normal(part) => Some(Step::Normal(part.to_os_string())),
            Component::Prefix(prefix) => Some(Step::Normal(prefix.as_os_str().to_os_string())),
        })
        .collect()
}

/// Resolves each component in order, following symlinks with a hard hop bound.
/// The boolean says whether the walk completed within the bound.
fn bounded_resolve(path: &Path) -> (PathBuf, u8, bool, bool) {
    let mut pending = steps(path);
    let mut resolved = PathBuf::new();
    let mut hops = 0u8;
    let mut exists = false;
    let mut last_was_parent = false;

    while let Some(step) = pending.pop_front() {
        match step {
            Step::Root(root) => {
                resolved.push(root);
                last_was_parent = false;
            }
            Step::Parent => {
                resolved.pop();
                last_was_parent = true;
            }
            Step::Normal(part) => {
                resolved.push(&part);
                last_was_parent = false;
                match fs::symlink_metadata(&resolved) {
                    Ok(metadata) => {
                        exists = true;
                        if metadata.file_type().is_symlink() {
                            hops += 1;
                            if hops > MAX_LINK_HOPS {
                                return (resolved, hops, false, exists);
                            }
                            match fs::read_link(&resolved) {
                                Ok(target) => {
                                    resolved.pop();
                                    if target.is_absolute() {
                                        resolved.clear();
                                    }
                                    for step in steps(&target).into_iter().rev() {
                                        pending.push_front(step);
                                    }
                                }
                                Err(_) => return (resolved, hops, false, exists),
                            }
                        }
                    }
                    Err(error) => {
                        exists = !matches!(
                            error.kind(),
                            ErrorKind::NotFound | ErrorKind::NotADirectory
                        );
                    }
                }
            }
        }
    }
    if last_was_parent {
        exists = path_exists(&resolved);
    }
    (resolved, hops, true, exists)
}

fn path_exists(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(error) => !matches!(
            error.kind(),
            ErrorKind::NotFound | ErrorKind::NotADirectory
        ),
    }
}

fn capped_basename(name: &OsStr) -> Option<String> {
    let text = name.to_string_lossy();
    let mut capped = String::new();
    for character in text.chars() {
        if capped.len() + character.len_utf8() > MAX_BASENAME_BYTES {
            break;
        }
        capped.push(character);
    }
    (!capped.is_empty()).then_some(capped)
}

fn parse_version(segment: &OsStr) -> Option<ExeVersion> {
    let text = segment.to_string_lossy();
    if text.len() > MAX_VERSION_BYTES {
        return None;
    }
    let mut parts = text.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    let patch = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let numeric = [major, minor, patch].iter().all(|part| {
        !part.is_empty()
            && !(part.len() > 1 && part.starts_with('0'))
            && part.parse::<u64>().is_ok()
    });
    numeric.then(|| ExeVersion(text.into_owned()))
}

/// Returns the index of a `X.Y.Z` directory whose parent is the program key.
fn version_index(segments: &[&OsStr], program_key: &str) -> Option<usize> {
    if program_key.is_empty() {
        return None;
    }
    (1..segments.len().saturating_sub(1)).rfind(|&index| {
        capped_basename(segments[index - 1]).as_deref() == Some(program_key)
            && parse_version(segments[index]).is_some()
    })
}

fn role_from(name: &OsStr) -> ExecutableRole {
    let text = name.to_string_lossy().to_ascii_lowercase();
    for token in text.split(|character: char| !character.is_ascii_alphanumeric()) {
        match token {
            "daemon" => return ExecutableRole::Daemon,
            "worker" => return ExecutableRole::Worker,
            "helper" => return ExecutableRole::Helper,
            "spare" => return ExecutableRole::Spare,
            _ => {}
        }
    }
    ExecutableRole::Unknown
}

fn family_from(canonical: &Path, link_state: LinkState) -> ExecutableFamily {
    let segments: Vec<&OsStr> = canonical
        .components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part),
            _ => None,
        })
        .collect();
    let program_key = segments
        .last()
        .and_then(|name| capped_basename(name))
        .unwrap_or_default();
    let version_at = version_index(&segments, &program_key);
    let version = version_at.and_then(|index| parse_version(segments[index]));
    let install_index = match version_at {
        Some(index) => index.checked_sub(2),
        None => segments.len().checked_sub(2),
    };
    let install_key = install_index
        .and_then(|index| segments.get(index))
        .and_then(|name| capped_basename(name));
    let role = segments
        .last()
        .map_or(ExecutableRole::Unknown, |name| role_from(name));
    ExecutableFamily {
        program_key,
        install_key,
        version,
        role,
        link_state,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct TempTree {
        root: PathBuf,
    }

    impl TempTree {
        fn new() -> Self {
            let base =
                fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
            let root = base.join(format!(
                "wok-exe-family-{}-{}",
                std::process::id(),
                NEXT_ID.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&root).unwrap();
            Self { root }
        }

        fn path(&self, relative: &str) -> PathBuf {
            self.root.join(relative)
        }

        fn file(&self, relative: &str) -> PathBuf {
            let path = self.path(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, b"exe").unwrap();
            path
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[cfg(unix)]
    fn symlink(target: &Path, link_path: &Path) {
        std::os::unix::fs::symlink(target, link_path).unwrap();
    }

    #[test]
    fn family_uses_install_directory_for_identity() {
        let cache = ResolveCache::new();
        let alpha = cache.observe(Path::new("/opt/alpha/x/2.1.330/x"));
        let beta = cache.observe(Path::new("/opt/beta/x/2.1.330/x"));
        assert_eq!(alpha.family.program_key, "x");
        assert_eq!(alpha.family.install_key.as_deref(), Some("alpha"));
        assert_eq!(beta.family.install_key.as_deref(), Some("beta"));
        assert_eq!(alpha.family.version, Some(ExeVersion("2.1.330".into())));
        assert_ne!(alpha.family.family_key(), beta.family.family_key());
        assert!(alpha.missing && beta.missing);
    }

    #[cfg(unix)]
    #[test]
    fn unresolved_links_and_root_have_no_family() {
        let tree = TempTree::new();
        let target = tree.file("real/daemon/2.0.0/daemon");
        let mut next = target;
        for i in 0..9 {
            let link = tree.path(&format!("link{i}"));
            symlink(&next, &link);
            next = link;
        }
        let cycle = tree.path("cycle");
        symlink(&cycle, &cycle);
        for path in [&next, &cycle, Path::new("/")] {
            let observation = ResolveCache::new().observe(path);
            assert_eq!(observation.family.link_state, LinkState::Unresolved);
            assert!(observation.family.program_key.is_empty());
            assert!(observation.missing);
        }
    }

    #[cfg(unix)]
    #[test]
    fn relative_and_dangling_links_resolve_to_their_target_basename() {
        let tree = TempTree::new();
        tree.file("real/worker/2.0.0/worker");
        let relative = tree.path("worker-link");
        symlink(Path::new("real/worker/2.0.0/worker"), &relative);
        let observed = ResolveCache::new().observe(&relative);
        assert_eq!(observed.family.program_key, "worker");
        assert_eq!(observed.family.version, Some(ExeVersion("2.0.0".into())));
        assert_eq!(observed.family.link_state, LinkState::Symlink { hops: 1 });
        assert!(!observed.missing);

        let dangling = tree.path("dangling");
        symlink(Path::new("real/worker/2.0.0/missing"), &dangling);
        let observed = ResolveCache::new().observe(&dangling);
        assert_eq!(observed.family.program_key, "missing");
        assert_eq!(observed.family.link_state, LinkState::Symlink { hops: 1 });
        assert!(observed.missing);
    }

    #[test]
    fn family_key_is_stable_across_users() {
        let cache = ResolveCache::new();
        let alice = cache.observe(Path::new("/home/alice/bin/x/2.1.330/x"));
        let bob = cache.observe(Path::new("/home/bob/bin/x/2.1.330/x"));
        assert_eq!(alice.family.install_key.as_deref(), Some("bin"));
        assert_eq!(alice.family.family_key(), bob.family.family_key());
        assert_eq!(alice.family.version, bob.family.version);
    }

    #[test]
    fn unrecognized_layout_has_no_version() {
        let observed = ResolveCache::new().observe(Path::new("/usr/local/bin/wok"));
        assert_eq!(observed.family.version, None);
        assert_eq!(observed.family.install_key.as_deref(), Some("bin"));
        assert_eq!(observed.family.program_key, "wok");
        assert_eq!(observed.family.role, ExecutableRole::Unknown);
    }

    #[test]
    fn version_requires_a_numeric_directory_segment() {
        let cache = ResolveCache::new();
        let valid = cache.observe(Path::new("/opt/x/2.1.330/x"));
        assert_eq!(valid.family.version, Some(ExeVersion("2.1.330".into())));
        for segment in [
            "v2.1.330",
            "alpha",
            "2.1",
            "2.1.330.4",
            "2.1.330-rc1",
            "00.1.330",
            "2.1.99999999999999999999",
            "2.1.000000000000000000000000000000000",
        ] {
            let observed = cache.observe(Path::new(&format!("/opt/x/{segment}/x")));
            assert_eq!(observed.family.version, None, "{segment}");
        }
    }

    #[test]
    fn nested_program_segments_use_the_closest_version() {
        let observed = ResolveCache::new().observe(Path::new("/opt/x/2.1.330/x/2.1.331/x"));
        assert_eq!(observed.family.version, Some(ExeVersion("2.1.331".into())));
    }

    #[test]
    fn version_parent_compares_capped_basenames() {
        let long = "a".repeat(70);
        let observed = ResolveCache::new().observe(Path::new(&format!("/opt/{long}/1.2.3/{long}")));
        assert_eq!(observed.family.program_key.len(), MAX_BASENAME_BYTES);
        assert_eq!(observed.family.version, Some(ExeVersion("1.2.3".into())));
    }

    #[test]
    fn family_key_separates_install_and_program_basenames() {
        let family = |install: &str, program: &str| ExecutableFamily {
            program_key: program.into(),
            install_key: Some(install.into()),
            version: None,
            role: ExecutableRole::Unknown,
            link_state: LinkState::Direct,
        };
        assert_ne!(
            family("a", "b|c").family_key(),
            family("a|b", "c").family_key()
        );
    }

    #[test]
    fn filename_version_is_not_a_directory_version() {
        let cache = ResolveCache::new();
        let in_name = cache.observe(Path::new("/opt/x/tool-2.1.330"));
        assert_eq!(in_name.family.version, None);
        let wrong_parent = cache.observe(Path::new("/opt/y/2.1.330/tool-2.1.330"));
        assert_eq!(wrong_parent.family.version, None);
    }

    #[test]
    fn version_requires_the_program_key_as_parent() {
        let observed = ResolveCache::new().observe(Path::new("/opt/other/2.1.330/x"));
        assert_eq!(observed.family.version, None);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_alias_resolves_to_the_same_family() {
        let tree = TempTree::new();
        let target = tree.file("install/x/2.1.330/x");
        let alias = tree.path("alias");
        symlink(&target, &alias);

        let cache = ResolveCache::new();
        let direct = cache.observe(&target);
        let linked = cache.observe(&alias);
        assert_eq!(direct.family.program_key, linked.family.program_key);
        assert_eq!(direct.family.install_key, linked.family.install_key);
        assert_eq!(direct.family.version, linked.family.version);
        assert_eq!(direct.family.role, linked.family.role);
        assert_eq!(linked.family.version, Some(ExeVersion("2.1.330".into())));
        assert_eq!(direct.family.link_state, LinkState::Direct);
        assert_eq!(linked.family.link_state, LinkState::Symlink { hops: 1 });
        assert!(!direct.missing && !linked.missing);
    }

    #[cfg(unix)]
    #[test]
    fn role_comes_from_the_canonical_basename() {
        let tree = TempTree::new();
        let cases = [
            ("daemon", ExecutableRole::Daemon),
            ("worker", ExecutableRole::Worker),
            ("helper", ExecutableRole::Helper),
            ("spare", ExecutableRole::Spare),
            ("wok", ExecutableRole::Unknown),
        ];
        let cache = ResolveCache::new();
        for (index, (name, expected)) in cases.iter().enumerate() {
            let target = tree.file(&format!("bin/{name}"));
            let alias = tree.path(&format!("alias-{index}"));
            symlink(&target, &alias);
            let observed = cache.observe(&alias);
            assert_eq!(observed.family.role, *expected, "{name}");
            assert_eq!(observed.family.program_key, *name);
        }
    }

    #[test]
    fn basenames_are_capped_at_64_bytes() {
        let name = "a".repeat(80);
        let observed = ResolveCache::new().observe(&Path::new("/opt/install").join(&name));
        assert_eq!(observed.family.program_key.len(), MAX_BASENAME_BYTES);
        assert!(!observed.family.program_key.contains('/'));
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_basenames_are_decoded_lossily() {
        use std::os::unix::ffi::OsStringExt;

        let name = OsString::from_vec(b"wok\xff".to_vec());
        let path = Path::new("/opt/install").join(name);
        let observed = ResolveCache::new().observe(&path);
        assert_eq!(observed.family.program_key, "wok\u{fffd}");
        assert!(observed.family.program_key.len() <= MAX_BASENAME_BYTES);
    }

    #[test]
    fn debug_output_contains_no_full_path() {
        let observed = ResolveCache::new().observe(Path::new("/opt/alpha/x/2.1.330/x"));
        let debug = format!("{observed:?}");
        assert!(!debug.contains('/'));
        assert!(!debug.contains("/opt/alpha"));
    }

    #[cfg(unix)]
    #[test]
    fn link_hops_are_bounded_and_overflow_is_unresolved() {
        let tree = TempTree::new();
        let target = tree.file("target");
        let mut current = target;
        for hop in 0..MAX_LINK_HOPS {
            let next = tree.path(&format!("link-{hop}"));
            symlink(&current, &next);
            current = next;
        }
        let cache = ResolveCache::new();
        let at_limit = cache.observe(&current);
        assert_eq!(
            at_limit.family.link_state,
            LinkState::Symlink {
                hops: MAX_LINK_HOPS
            }
        );
        assert!(!at_limit.missing);

        let overflow = tree.path("overflow");
        symlink(&current, &overflow);
        let observed = cache.observe(&overflow);
        assert_eq!(observed.family.link_state, LinkState::Unresolved);
    }

    #[test]
    fn missing_path_is_reported_missing() {
        let observed = ResolveCache::new().observe(Path::new("/nonexistent/wok-test/x"));
        assert!(observed.missing);
        assert_eq!(observed.family.program_key, "x");
        assert_eq!(observed.family.link_state, LinkState::Direct);
        assert!(!observed.replaced);
    }

    #[test]
    fn relative_and_empty_paths_are_unresolved() {
        let cache = ResolveCache::new();
        let empty = cache.observe(Path::new(""));
        let relative = cache.observe(Path::new("relative/x"));
        assert!(empty.family.program_key.is_empty());
        assert_eq!(empty.family.link_state, LinkState::Unresolved);
        assert!(empty.missing);
        assert_eq!(relative.family.link_state, LinkState::Unresolved);
        assert!(relative.missing);
    }

    #[test]
    fn replaced_flag_reflects_the_previous_observation() {
        let cache = ResolveCache::new();
        let first = cache.observe(Path::new("/opt/alpha/x/2.1.330/x"));
        let same = cache.observe_with_previous(Path::new("/opt/alpha/x/2.1.330/x"), &first);
        let moved = cache.observe_with_previous(Path::new("/opt/beta/x/2.1.330/x"), &first);
        let newer = cache.observe_with_previous(Path::new("/opt/alpha/x/2.1.332/x"), &first);
        let other = cache.observe_with_previous(Path::new("/opt/alpha/y/2.1.330/y"), &first);
        assert!(!same.replaced);
        assert!(moved.replaced);
        assert!(newer.replaced);
        assert!(other.replaced);
    }

    #[test]
    fn resolve_cache_is_bounded_and_clear_discards_entries() {
        let cache = ResolveCache::new();
        for index in 0..=RESOLVE_CACHE_CAP {
            cache.observe(&Path::new("/nonexistent/wok-cache").join(index.to_string()));
        }
        assert_eq!(cache.entry_count(), RESOLVE_CACHE_CAP);
        cache.clear();
        assert_eq!(cache.entry_count(), 0);
    }
}
