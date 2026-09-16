//! Native repository-maintenance entry points for library embedders.
//!
//! This module deliberately does not invoke the `sley` CLI (or a system Git
//! binary).  It wires the GC engine's presentation callbacks to the file
//! ref/object/commit-graph implementations so servers can run `gc --auto
//! --quiet` without spawning a child process.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sley_config::GitConfig;
use sley_core::{GitError, ObjectFormat, ObjectId, Result};
use sley_formats::{CommitGraph, CommitGraphWriteEntry, SharedRepositoryPermissions};
use sley_object::{Commit, ObjectType, Tag};
use sley_odb::{FileObjectDatabase, ObjectReader, collect_reachable_object_ids_tolerating_missing};
use sley_refs::{FileRefStore, PackRefDecision, refname_pattern_matches_case};

use crate::gc::{
    GcOptions, gc_acquire_pid_lock, gc_auto_mode, gc_recent_log_blocks_auto, gc_run_locked,
};
use crate::{
    GcServices, common_git_dir_for_git_dir, current_unix_seconds, repack::repack_traversal_roots,
    repo_object_format,
};

/// Run the equivalent of `git gc --auto --quiet` for `git_dir`.
///
/// A missing/held auto-GC lock is a successful no-op, matching Git's
/// best-effort automatic maintenance. Errors from actual maintenance are
/// returned to the embedder for logging or metrics.
pub fn run_auto(git_dir: &Path) -> Result<()> {
    let common_git_dir = common_git_dir_for_git_dir(git_dir)?;
    let format = repo_object_format(&common_git_dir)?;
    let config = crate::read_repo_config(&common_git_dir)?;
    let Some(auto_mode) = gc_auto_mode(&common_git_dir, format, &config)? else {
        return Ok(());
    };
    if gc_recent_log_blocks_auto(&common_git_dir, &config)? {
        return Ok(());
    }
    if matches!(
        gc_acquire_pid_lock(&common_git_dir)?,
        crate::gc::GcPidLock::Held
    ) {
        return Ok(());
    }

    let pid_path = common_git_dir.join("gc.pid");
    let result = (|| -> Result<()> {
        if !run_pre_auto_gc_hook(&common_git_dir, &config) {
            return Ok(());
        }

        let mut pack_refs = || pack_refs_all_prune(git_dir, &common_git_dir, format, &config);
        let mut reflog_expire =
            |args: &[String]| expire_reflogs(git_dir, &common_git_dir, format, &config, args);
        let mut commit_graph = |progress: bool| {
            write_reachable_commit_graph(git_dir, &common_git_dir, format, &config, progress)
        };
        let mut update_server_info = || update_server_info(&common_git_dir, format);
        let mut services = GcServices {
            git_trace_line: &trace_line,
            replace_objects: true,
            pack_refs_all_prune: &mut pack_refs,
            reflog_expire: &mut reflog_expire,
            commit_graph_write_reachable: &mut commit_graph,
            update_server_info: &mut update_server_info,
            pre_auto_gc_hook_ok: None,
            reftable_lock_timeout: config
                .get("reftable", None, "lockTimeout")
                .and_then(|value| value.parse::<u64>().ok()),
            has_promisor_remote: None,
            hydrate_promisor_remotes: None,
        };
        let options = GcOptions {
            quiet: true,
            auto: true,
            ..GcOptions::default()
        };
        gc_run_locked(
            &mut services,
            git_dir,
            &common_git_dir,
            format,
            &config,
            &options,
            config.get_bool("gc", None, "cruftPacks").unwrap_or(true),
            Some(
                config
                    .get("gc", None, "pruneExpire")
                    .unwrap_or("2.weeks.ago")
                    .to_string(),
            ),
            auto_mode,
        )
    })();
    if let Err(error) = &result {
        let log_path = common_git_dir.join("gc.log");
        let lock_path = common_git_dir.join("gc.log.lock");
        if let Err(log_error) = fs::write(&lock_path, format!("native gc failed: {error}\n"))
            .and_then(|()| fs::rename(&lock_path, &log_path))
        {
            let _ = fs::remove_file(&lock_path);
            tracing::warn!(%log_error, "could not record native gc failure");
        }
    }
    let _ = fs::remove_file(pid_path);
    result
}

fn trace_line(file_line: &str, message: &str) {
    tracing::trace!(file_line = file_line, detail = message, "native gc");
}

fn pack_refs_all_prune(
    git_dir: &Path,
    _common_git_dir: &Path,
    format: ObjectFormat,
    config: &GitConfig,
) -> Result<()> {
    let timeout = config
        .get("core", None, "packedRefsTimeout")
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(1000);
    let store = FileRefStore::new(git_dir, format).with_reftable_lock_timeout_millis(
        config
            .get("reftable", None, "lockTimeout")
            .and_then(|value| value.parse::<u64>().ok()),
    );
    if store.uses_reftable()? {
        if store.reftable_table_count()? <= 2 {
            return Ok(());
        }
        store.compact_reftable_stack()?;
        return Ok(());
    }
    let db = FileObjectDatabase::from_git_dir(git_dir, format);
    store.pack_refs_selected_with_timeout(
        true,
        false,
        timeout,
        |_| true,
        |_, oid| match peeled_oid(&db, format, oid) {
            Ok(peeled) => Ok(PackRefDecision::Pack { peeled }),
            Err(GitError::NotFound(_)) => Ok(PackRefDecision::Skip),
            Err(error) => Err(error),
        },
    )?;
    Ok(())
}
fn peeled_oid(
    db: &FileObjectDatabase,
    format: ObjectFormat,
    oid: &ObjectId,
) -> Result<Option<ObjectId>> {
    let mut current = *oid;
    let mut peeled = false;
    for _ in 0..16 {
        let object = db.read_object(&current)?;
        if object.object_type != ObjectType::Tag {
            return Ok(peeled.then_some(current));
        }
        let tag = Tag::parse_ref(format, &object.body)?;
        let target = db.read_object(&tag.object)?;
        if target.object_type != tag.object_type {
            return Ok(None);
        }
        current = tag.object;
        peeled = true;
    }
    Ok(None)
}

/// Reflog retention configuration shared by native GC and the CLI.
///
/// The first matching pattern wins. Later values for that same pattern replace
/// earlier values. Unset fields in a matching pattern never expire; explicit
/// command-line cutoffs take precedence over both configured fields.
#[derive(Debug)]
pub struct ReflogExpirePolicy<'config> {
    expire: i64,
    unreachable: i64,
    patterns: Vec<ReflogExpirePattern<'config>>,
}

#[derive(Debug)]
struct ReflogExpirePattern<'config> {
    pattern: &'config str,
    expire: Option<i64>,
    unreachable: Option<i64>,
}

impl<'config> ReflogExpirePolicy<'config> {
    pub fn new(config: &'config GitConfig) -> Result<Self> {
        let now = current_unix_seconds();
        let expire = config
            .get("gc", None, "reflogExpire")
            .map(|value| crate::parse_reflog_expire_time(value, "gc.reflogExpire"))
            .transpose()?
            .unwrap_or_else(|| now.saturating_sub(90 * 24 * 60 * 60));
        let unreachable = config
            .get("gc", None, "reflogExpireUnreachable")
            .map(|value| crate::parse_reflog_expire_time(value, "gc.reflogExpireUnreachable"))
            .transpose()?
            .unwrap_or_else(|| now.saturating_sub(30 * 24 * 60 * 60));
        let mut patterns = Vec::<ReflogExpirePattern<'config>>::new();
        let mut indices = HashMap::new();
        for section in &config.sections {
            if !section.name.eq_ignore_ascii_case("gc") {
                continue;
            }
            let Some(pattern) = section.subsection.as_deref() else {
                continue;
            };
            for entry in &section.entries {
                let total = entry.key.eq_ignore_ascii_case("reflogExpire");
                if !total && !entry.key.eq_ignore_ascii_case("reflogExpireUnreachable") {
                    continue;
                }
                let Some(value) = entry.value.as_deref() else {
                    continue;
                };
                let cutoff = crate::parse_reflog_expire_time(
                    value,
                    if total {
                        "gc.*.reflogExpire"
                    } else {
                        "gc.*.reflogExpireUnreachable"
                    },
                )?;
                let index = *indices.entry(pattern).or_insert_with(|| {
                    patterns.push(ReflogExpirePattern {
                        pattern,
                        expire: None,
                        unreachable: None,
                    });
                    patterns.len() - 1
                });
                if total {
                    patterns[index].expire = Some(cutoff);
                } else {
                    patterns[index].unreachable = Some(cutoff);
                }
            }
        }
        Ok(Self {
            expire,
            unreachable,
            patterns,
        })
    }

    pub fn expiration_for(
        &self,
        reference: &str,
        explicit_expire: Option<i64>,
        explicit_unreachable: Option<i64>,
    ) -> (i64, i64) {
        let (mut expire, mut unreachable) = if reference == "refs/stash" {
            (i64::MIN, i64::MIN)
        } else {
            (self.expire, self.unreachable)
        };
        if let Some(pattern) = self
            .patterns
            .iter()
            .find(|pattern| refname_pattern_matches_case(pattern.pattern, reference, false))
        {
            expire = pattern.expire.unwrap_or(i64::MIN);
            unreachable = pattern.unreachable.unwrap_or(i64::MIN);
        }
        (
            explicit_expire.unwrap_or(expire),
            explicit_unreachable.unwrap_or(unreachable),
        )
    }
}

fn expire_reflogs(
    git_dir: &Path,
    common_git_dir: &Path,
    format: ObjectFormat,
    config: &GitConfig,
    args: &[String],
) -> Result<()> {
    let policy = ReflogExpirePolicy::new(config)?;
    let explicit_expire = args
        .iter()
        .rev()
        .find_map(|arg| arg.strip_prefix("--expire="))
        .map(|value| crate::parse_reflog_expire_time(value, "--expire"))
        .transpose()?;
    let explicit_unreachable = args
        .iter()
        .rev()
        .find_map(|arg| arg.strip_prefix("--expire-unreachable="))
        .map(|value| crate::parse_reflog_expire_time(value, "--expire-unreachable"))
        .transpose()?;
    let store = FileRefStore::new(git_dir, format);
    let db = FileObjectDatabase::from_git_dir(common_git_dir, format);
    let mut walker = sley_rev::CommitReachability::new(git_dir, format, &db);
    for name in store.list_reflog_names()? {
        let (expire, unreachable) =
            policy.expiration_for(&name, explicit_expire, explicit_unreachable);
        let reachable = if unreachable > expire {
            let mut roots = Vec::new();
            if name == "HEAD" {
                for reference in store.list_refs()? {
                    if let Some(oid) = crate::resolve_ref_to_oid(&store, &reference.name)? {
                        roots.push(oid);
                    }
                }
            } else if let Some(oid) = crate::resolve_ref_to_oid(&store, &name)? {
                roots.push(oid);
            }
            let mut commits = Vec::with_capacity(roots.len());
            for oid in roots {
                match db.read_object_header(&oid)? {
                    Some((ObjectType::Commit, _)) => commits.push(oid),
                    Some((ObjectType::Tag, _)) => {
                        let peeled = sley_rev::peel_tags(&db, format, &oid)?;
                        if matches!(
                            db.read_object_header(&peeled)?,
                            Some((ObjectType::Commit, _))
                        ) {
                            commits.push(peeled);
                        }
                    }
                    _ => {}
                }
            }
            walker.reachable_oids(commits, false)?
        } else {
            HashSet::new()
        };
        store.expire_reflog_file(&name, expire, Some(unreachable), true, |oid| {
            Ok(match db.read_object_header(oid)? {
                Some((ObjectType::Commit, _)) => reachable.contains(oid),
                Some(_) => true,
                None => false,
            })
        })?;
    }
    Ok(())
}

fn write_reachable_commit_graph(
    git_dir: &Path,
    common_git_dir: &Path,
    format: ObjectFormat,
    config: &GitConfig,
    _progress: bool,
) -> Result<()> {
    if config.get_bool("core", None, "commitGraph") == Some(false) {
        return Ok(());
    }
    let db = FileObjectDatabase::from_git_dir(common_git_dir, format);
    let roots = repack_traversal_roots(git_dir, common_git_dir, format, true)?;
    let reachable =
        collect_reachable_object_ids_tolerating_missing(&db, format, roots.iter().copied())?;
    let mut commits = HashMap::<ObjectId, CommitGraphWriteEntry>::new();
    for oid in reachable {
        let object = match db.read_object(&oid) {
            Ok(object) if object.object_type == ObjectType::Commit => object,
            Ok(_) => continue,
            Err(GitError::NotFound(_)) => continue,
            Err(error) => return Err(error),
        };
        let commit = Commit::parse_ref(format, &object.body)?;
        commits.insert(
            oid,
            CommitGraphWriteEntry {
                oid,
                tree: commit.tree,
                parents: commit.parents,
                generation: 1,
                commit_time: commit_time(commit.committer),
                bloom_filter: None,
            },
        );
    }
    if commits.is_empty() {
        return Ok(());
    }
    let mut remaining = HashMap::<ObjectId, usize>::new();
    let mut children = HashMap::<ObjectId, Vec<ObjectId>>::new();
    let mut ready = VecDeque::new();
    for (oid, commit) in &commits {
        remaining.insert(*oid, commit.parents.len());
        if commit.parents.is_empty() {
            ready.push_back(*oid);
        }
        for parent in &commit.parents {
            if !commits.contains_key(parent) {
                return Err(GitError::InvalidObject(format!(
                    "cannot write commit graph: commit {oid} has missing parent {parent}"
                )));
            }
            children.entry(*parent).or_default().push(*oid);
        }
    }
    let mut processed = 0;
    while let Some(oid) = ready.pop_front() {
        processed += 1;
        let generation = commits[&oid].generation.saturating_add(1).min(0x3fff_ffff);
        for child in children.remove(&oid).into_iter().flatten() {
            let entry = commits.get_mut(&child).expect("known child commit");
            entry.generation = entry.generation.max(generation);
            let count = remaining.get_mut(&child).expect("known child parent count");
            *count -= 1;
            if *count == 0 {
                ready.push_back(child);
            }
        }
    }
    if processed != commits.len() {
        return Err(GitError::InvalidObject("cyclic commit graph".into()));
    }
    let entries = commits.into_values().collect::<Vec<_>>();
    let bytes = CommitGraph::write(format, &entries)?;
    let info = common_git_dir.join("objects/info");
    fs::create_dir_all(&info)?;
    atomic_write(&info.join("commit-graph"), &bytes)?;
    Ok(())
}

fn commit_time(committer: &[u8]) -> u64 {
    let text = String::from_utf8_lossy(committer);
    text.split_whitespace()
        .rev()
        .nth(1)
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|value| *value >= 0)
        .map(|value| value as u64)
        .unwrap_or(0)
}

fn update_server_info(common_git_dir: &Path, format: ObjectFormat) -> Result<()> {
    let store = FileRefStore::new(common_git_dir, format);
    let db = FileObjectDatabase::from_git_dir(common_git_dir, format);
    let mut refs = Vec::new();
    for reference in store.list_refs()? {
        let Some(oid) = crate::resolve_ref_to_oid(&store, &reference.name)? else {
            continue;
        };
        refs.push(format!("{}\t{}\n", oid.to_hex(), reference.name));
        match peeled_oid(&db, format, &oid) {
            Ok(Some(peeled)) => {
                refs.push(format!("{}\t{}^{{}}\n", peeled.to_hex(), reference.name));
            }
            Ok(None) | Err(GitError::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
    }
    let mut packs = Vec::new();
    let pack_dir = sley_odb::repository_objects_dir(common_git_dir).join("pack");
    if pack_dir.exists() {
        for entry in fs::read_dir(&pack_dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let Some(hash) = name
                .strip_prefix("pack-")
                .and_then(|name| name.strip_suffix(".pack"))
            else {
                continue;
            };
            if hash.len() == format.hex_len()
                && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                && path.with_extension("idx").is_file()
            {
                packs.push(format!("P {name}\n"));
            }
        }
    }
    packs.sort();
    packs.push("\n".to_string());
    let permissions = SharedRepositoryPermissions::from_git_dir(common_git_dir);
    let info = common_git_dir.join("info");
    permissions.create_dir_all(&info)?;
    write_info_file(&info.join("refs"), refs.concat().as_bytes(), &permissions)?;
    let object_info = sley_odb::repository_objects_dir(common_git_dir).join("info");
    permissions.create_dir_all(&object_info)?;
    write_info_file(
        &object_info.join("packs"),
        packs.concat().as_bytes(),
        &permissions,
    )?;
    Ok(())
}

fn write_info_file(
    path: &Path,
    bytes: &[u8],
    permissions: &SharedRepositoryPermissions,
) -> Result<()> {
    if !fs::read(path).is_ok_and(|existing| existing == bytes) {
        atomic_write(path, bytes)?;
    }
    permissions.adjust_file(path)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| GitError::InvalidPath(format!("path has no parent: {}", path.display())))?;
    let temp = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("file"),
        std::process::id()
    ));
    fs::write(&temp, bytes)?;
    fs::rename(&temp, path).or_else(|error| {
        let _ = fs::remove_file(&temp);
        Err(error)
    })?;
    Ok(())
}

fn run_pre_auto_gc_hook(common_git_dir: &Path, config: &GitConfig) -> bool {
    let hook_dir = config
        .get("core", None, "hooksPath")
        .map(PathBuf::from)
        .map(|path| {
            if path.is_absolute() {
                path
            } else {
                common_git_dir.join(path)
            }
        })
        .unwrap_or_else(|| common_git_dir.join("hooks"));
    let hook = hook_dir.join("pre-auto-gc");
    if !hook.is_file() {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(&hook)
            .ok()
            .is_none_or(|metadata| metadata.permissions().mode() & 0o111 == 0)
        {
            return true;
        }
    }
    Command::new(&hook)
        .current_dir(common_git_dir)
        .env("GIT_DIR", common_git_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reflog_policy_preserves_first_pattern_order_and_last_values() {
        let config = GitConfig::parse(
            br#"[gc]
    reflogExpire = all
    reflogExpireUnreachable = all
[gc "refs/heads/keep"]
    reflogExpire = all
[gc "refs/heads/*"]
    reflogExpire = all
    reflogExpireUnreachable = all
[gc "refs/heads/keep"]
    reflogExpire = never
"#,
        )
        .expect("parse retention policy");
        let policy = ReflogExpirePolicy::new(&config).expect("load retention policy");
        assert_eq!(
            policy.expiration_for("refs/heads/keep", None, None),
            (i64::MIN, i64::MIN)
        );
        assert_eq!(
            policy.expiration_for("refs/heads/other", None, None),
            (i64::MAX, i64::MAX)
        );
        assert_eq!(
            policy.expiration_for("refs/tags/release", None, None),
            (i64::MAX, i64::MAX)
        );
        assert_eq!(
            policy.expiration_for("refs/heads/keep", Some(50), None),
            (50, i64::MIN)
        );
    }

    #[test]
    fn reflog_policy_preserves_stash_unless_a_pattern_or_explicit_cutoff_overrides_it() {
        let config = GitConfig::parse(b"[gc]\nreflogExpire = all\nreflogExpireUnreachable = all\n")
            .expect("parse global policy");
        let policy = ReflogExpirePolicy::new(&config).expect("load global policy");
        assert_eq!(
            policy.expiration_for("refs/stash", None, None),
            (i64::MIN, i64::MIN)
        );
        assert_eq!(
            policy.expiration_for("refs/stash", None, Some(50)),
            (i64::MIN, 50)
        );

        let config = GitConfig::parse(
            br#"[gc]
    reflogExpire = all
    reflogExpireUnreachable = all
[gc "refs/stash"]
    reflogExpire = all
"#,
        )
        .expect("parse stash policy");
        let policy = ReflogExpirePolicy::new(&config).expect("load stash policy");
        assert_eq!(
            policy.expiration_for("refs/stash", None, None),
            (i64::MAX, i64::MIN)
        );
    }
}
