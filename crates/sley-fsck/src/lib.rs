use sley_config::{GitConfig, read_repo_config};
use sley_core::{CancelFlag, GitError, ObjectFormat, ObjectId, Result, cancelled_io_error};
use sley_formats::{CommitGraph, CommitGraphEntry};
use sley_index::{CacheTree, read_repository_index, repository_index_path};
use sley_object::{Commit, EncodedObject, ObjectType, Tag, TreeEntries};
use sley_odb::{FileObjectDatabase, LooseObjectStore, ObjectReader, repository_common_dir};
use sley_pack::{
    MultiPackIndex, PackIndex, PackMtimes, PackReadLimits, PackReadSource, PackReverseIndex,
    verify_pack_source,
};
use sley_refs::{FileRefStore, RawRef, Ref, RefTarget};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

mod connectivity;
pub mod content;

pub use connectivity::{
    ConnectivityOptions, FsckFinding, FsckFindings, FsckRef, FsckRefTarget, FsckSeverity,
    check_connectivity, check_refs, check_refs_with_cancel,
};
pub use content::SeverityConfig;

/// Config namespace whose fsck policy is being resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsckConfigKind {
    Standalone,
    Fetch,
    Receive,
}

impl FsckConfigKind {
    const fn section(self) -> &'static str {
        match self {
            Self::Standalone => "fsck",
            Self::Fetch => "fetch.fsck",
            Self::Receive => "receive.fsck",
        }
    }

    const fn config_location(self) -> (&'static str, Option<&'static str>) {
        match self {
            Self::Standalone => ("fsck", None),
            Self::Fetch => ("fetch", Some("fsck")),
            Self::Receive => ("receive", Some("fsck")),
        }
    }
}

/// Fully resolved fsck policy shared by standalone fsck, fetch and receive.
#[derive(Debug, Clone)]
pub struct FsckPolicy {
    pub enabled: bool,
    pub severity: SeverityConfig,
    pub skip_objects: HashSet<ObjectId>,
    /// Git-compatible non-fatal configuration diagnostics, emitted by the
    /// caller on the command's normal diagnostics stream.
    pub diagnostics: Vec<String>,
}

impl FsckPolicy {
    pub fn from_config(
        config: &GitConfig,
        kind: FsckConfigKind,
        format: ObjectFormat,
        skip_list_base: &Path,
        strict: bool,
    ) -> Result<Self> {
        let enabled = match kind {
            FsckConfigKind::Standalone => true,
            FsckConfigKind::Fetch => config
                .get_bool("fetch", None, "fsckObjects")
                .or_else(|| config.get_bool("transfer", None, "fsckObjects"))
                .unwrap_or(false),
            FsckConfigKind::Receive => config
                .get_bool("receive", None, "fsckObjects")
                .or_else(|| config.get_bool("transfer", None, "fsckObjects"))
                .unwrap_or(false),
        };
        let mut policy = Self {
            enabled,
            severity: SeverityConfig::new(strict),
            skip_objects: HashSet::new(),
            diagnostics: Vec::new(),
        };
        let (section, subsection) = kind.config_location();
        for (key, value) in config.section_entries_with_subsection(section, subsection) {
            if key.eq_ignore_ascii_case("skipList") {
                let Some(value) = value else {
                    return Err(GitError::InvalidFormat(format!(
                        "fatal: unable to parse '{}.skiplist' from command-line config",
                        kind.section()
                    )));
                };
                policy.read_skip_list(format, skip_list_base, &value)?;
                continue;
            }
            let lower = key.to_ascii_lowercase();
            let Some(message) = content::MsgId::from_config_name(&key) else {
                match kind {
                    FsckConfigKind::Standalone => {
                        return Err(GitError::InvalidFormat(format!(
                            "fatal: Unhandled message id: {lower}"
                        )));
                    }
                    FsckConfigKind::Fetch => policy
                        .diagnostics
                        .push(format!("warning: Skipping unknown msg id '{lower}'")),
                    FsckConfigKind::Receive => policy
                        .diagnostics
                        .push(format!("warning: skipping unknown msg id '{lower}'")),
                }
                continue;
            };
            let value = value.unwrap_or_else(|| "true".to_string());
            if message.cannot_demote() && !value.trim().eq_ignore_ascii_case("error") {
                return Err(GitError::InvalidFormat(format!(
                    "fatal: Cannot demote {}",
                    message.camel().to_ascii_lowercase()
                )));
            }
            policy.severity.set(message.camel(), &value);
        }
        Ok(policy)
    }

    fn read_skip_list(
        &mut self,
        format: ObjectFormat,
        base: &Path,
        configured_path: &str,
    ) -> Result<()> {
        let raw_path = Path::new(configured_path);
        let path = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            base.join(raw_path)
        };
        let text = fs::read_to_string(&path).map_err(|_| {
            GitError::InvalidFormat(format!(
                "fatal: could not open object name list: {configured_path}"
            ))
        })?;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let oid_text = line
                .split(|ch: char| ch.is_ascii_whitespace() || ch == '#')
                .next()
                .unwrap_or_default();
            let oid = ObjectId::from_hex(format, oid_text).map_err(|_| {
                GitError::InvalidFormat(format!("fatal: invalid object name: {oid_text}"))
            })?;
            self.skip_objects.insert(oid);
        }
        Ok(())
    }

    pub fn fsck_options(&self, check_content: bool) -> FsckOptions {
        FsckOptions {
            severity: self.severity.clone(),
            skip_objects: self.skip_objects.clone(),
            check_content,
            ..FsckOptions::default()
        }
    }
}

// Re-exported below: IssueSeverity, IssueStream, FsckIssue (declared here).

/// Whether an issue is a hard error (fails fsck, exit 1) or a warning (printed
/// but does not by itself fail the check).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueSeverity {
    Error,
    Warning,
}

/// Which stream an issue prints on, matching builtin/fsck.c. Connectivity
/// complaints (`broken link`, `missing`, type-mismatch) print on stdout
/// alongside `dangling`/`unreachable` notices; object-content findings
/// (`error in`/`warning in`) print on stderr.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueStream {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsckIssue {
    pub message: String,
    pub severity: IssueSeverity,
    pub stream: IssueStream,
}

impl FsckIssue {
    /// A hard-error connectivity issue (broken link, missing object, type
    /// mismatch) — printed on stdout.
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            severity: IssueSeverity::Error,
            stream: IssueStream::Stdout,
        }
    }

    /// A hard-error content finding — printed on stderr.
    pub fn content_error(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            severity: IssueSeverity::Error,
            stream: IssueStream::Stderr,
        }
    }

    /// A warning content finding (does not fail fsck) — printed on stderr.
    pub fn content_warning(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            severity: IssueSeverity::Warning,
            stream: IssueStream::Stderr,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsckNotice {
    pub message: String,
}

/// git's fsck exit-code bits (builtin/fsck.c). The process exit status is the
/// OR of these.
pub const ERROR_OBJECT: i32 = 0o1; // a content/object problem
pub const ERROR_REACHABLE: i32 = 0o2; // a missing/broken reachability link
pub const ERROR_REFS: i32 = 0o10; // a ref points at an incomplete object

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FsckReport {
    pub notices: Vec<FsckNotice>,
    pub issues: Vec<FsckIssue>,
    /// Accumulated git exit-code bits (see `ERROR_*`).
    pub error_bits: i32,
}

/// Files materialized by [`write_lost_found`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LostFoundOutcome {
    pub written_paths: Vec<PathBuf>,
}

/// Discover and materialize dangling tips under `<git-dir>/lost-found`,
/// matching `git fsck --lost-found`.
///
/// Commit, tree, and tag files contain their object id plus a newline. Blob
/// files contain the exact blob body, which makes the recovered payload useful
/// without a second object-database lookup.
pub fn write_lost_found<R: ObjectReader>(
    reader: &R,
    format: ObjectFormat,
    git_dir: &Path,
    roots: &[ObjectId],
    object_ids: &[ObjectId],
) -> Result<LostFoundOutcome> {
    let mut outcome = LostFoundOutcome::default();
    for (oid, object_type, _) in dangling_objects(reader, format, roots, object_ids) {
        let class = if object_type == ObjectType::Commit {
            "commit"
        } else {
            "other"
        };
        let path = git_dir.join("lost-found").join(class).join(oid.to_hex());
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if object_type == ObjectType::Blob {
            let object = reader.read_object(&oid)?;
            fs::write(&path, &object.body)?;
        } else {
            fs::write(&path, format!("{oid}\n"))?;
        }
        outcome.written_paths.push(path);
    }
    Ok(outcome)
}

impl FsckReport {
    /// True if no *error*-severity issue was found. Warning-severity issues do
    /// not fail fsck (git exits 0 when only warnings are present).
    pub fn is_ok(&self) -> bool {
        self.error_bits == 0
            && !self
                .issues
                .iter()
                .any(|i| i.severity == IssueSeverity::Error)
    }

    /// git's process exit status: the OR of all accumulated error bits, plus
    /// `ERROR_OBJECT` for any content-level error issue.
    pub fn exit_code(&self) -> i32 {
        let mut bits = self.error_bits;
        if self
            .issues
            .iter()
            .any(|i| i.severity == IssueSeverity::Error && i.stream == IssueStream::Stderr)
        {
            bits |= ERROR_OBJECT;
        }
        bits
    }
}

/// Result of checking an on-disk repository with [`check_repository`].
///
/// The object report contains identity, content, and connectivity findings.
/// Reference findings cover direct and symbolic refs, while storage errors
/// cover loose objects, pack/index pairs, MIDX files, and commit-graph files.
#[derive(Debug, Default)]
pub struct RepositoryCheckReport {
    pub object_report: FsckReport,
    pub reference_findings: FsckFindings,
    pub storage_errors: Vec<String>,
}

impl RepositoryCheckReport {
    /// Return `true` when all repository integrity checks passed.
    pub fn is_ok(&self) -> bool {
        self.object_report.is_ok()
            && self.reference_findings.is_ok()
            && self.storage_errors.is_empty()
    }
}

/// Cooperative cancellation and deadline controls for
/// [`check_repository_with_options`].
///
/// `cancel` is polled between potentially expensive operations. A deadline is
/// monotonic and has no effect on a filesystem call already in progress.
#[derive(Debug, Clone, Copy, Default)]
pub struct RepositoryCheckOptions<'a> {
    /// Cancellation source shared with the embedding operation.
    pub cancel: CancelFlag<'a>,
    /// Monotonic deadline checked between object and storage operations.
    pub deadline: Option<Instant>,
}

impl RepositoryCheckOptions<'_> {
    fn checkpoint(self) -> Result<()> {
        self.cancel.check()?;
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(GitError::Cancelled);
        }
        Ok(())
    }
}

/// Check an on-disk repository without invoking an external Git executable.
pub fn check_repository(git_dir: &Path, format: ObjectFormat) -> Result<RepositoryCheckReport> {
    check_repository_with_options(git_dir, format, RepositoryCheckOptions::default())
}

/// Check an on-disk repository with cooperative cancellation.
///
/// Cancellation is observed between object, reference, pack, MIDX, and
/// commit-graph operations. It cannot interrupt a filesystem call already in
/// progress.
pub fn check_repository_with_options(
    git_dir: &Path,
    format: ObjectFormat,
    options: RepositoryCheckOptions<'_>,
) -> Result<RepositoryCheckReport> {
    if !git_dir.is_dir() {
        return Err(GitError::InvalidPath(format!(
            "repository directory does not exist: {}",
            git_dir.display()
        )));
    }
    options.checkpoint()?;
    let config = match read_repo_config(git_dir, None) {
        Ok(config) => config,
        Err(_) if !git_dir.join("config").exists() => GitConfig::default(),
        Err(error) => return Err(error),
    };
    let policy =
        FsckPolicy::from_config(&config, FsckConfigKind::Standalone, format, git_dir, true)?;
    let has_promisor_remote = repository_has_promisor_remote(&config);
    let db = FileObjectDatabase::from_git_dir(git_dir, format)
        .with_promisor_remote_present(has_promisor_remote);
    let head_path = git_dir.join("HEAD");
    let head = fs::symlink_metadata(&head_path)?;
    if !head.is_file() && !head.file_type().is_symlink() {
        return Err(GitError::InvalidPath(format!(
            "repository HEAD is not a file: {}",
            head_path.display()
        )));
    }
    if !db.objects_dir().is_dir() {
        return Err(GitError::InvalidPath(format!(
            "repository object directory is missing: {}",
            db.objects_dir().display()
        )));
    }
    let refs_dir = repository_common_dir(git_dir).join("refs");
    if !refs_dir.is_dir() {
        return Err(GitError::InvalidPath(format!(
            "repository reference directory is missing: {}",
            refs_dir.display()
        )));
    }
    let object_ids = db.object_ids()?;
    options.checkpoint()?;
    let raw_refs = FileRefStore::new(git_dir, format).list_all_refs_for_fsck()?;
    let mut malformed_refs = Vec::new();
    let refs = raw_refs
        .into_iter()
        .filter_map(|raw: RawRef| match raw.target {
            Ok(target) => Some(Ref {
                name: raw.name,
                target,
            }),
            Err(error) => {
                malformed_refs.push(format!("reference {} is invalid: {error}", raw.name));
                None
            }
        })
        .collect::<Vec<_>>();
    let by_name = refs
        .iter()
        .map(|reference| (reference.name.as_str(), &reference.target))
        .collect::<HashMap<_, _>>();
    let fsck_refs = refs
        .iter()
        .filter_map(|reference| {
            // An unborn HEAD is valid for an empty repository. Other
            // unresolved symbolic refs remain integrity failures.
            if reference.name == "HEAD"
                && matches!(
                    &reference.target,
                    RefTarget::Symbolic(name)
                        if name.starts_with("refs/heads/") && !by_name.contains_key(name.as_str())
                )
            {
                return None;
            }
            Some(FsckRef {
                name: reference.name.clone(),
                target: match &reference.target {
                    RefTarget::Direct(oid) => FsckRefTarget::Direct(*oid),
                    RefTarget::Symbolic(name) => FsckRefTarget::Symbolic(name.clone()),
                },
            })
        })
        .collect::<Vec<_>>();
    let reader = DeadlineReader { db: &db, options };
    let reference_findings =
        check_refs_with_cancel(&reader, format, &fsck_refs, || options.checkpoint())?;
    let store = FileRefStore::new(git_dir, format);
    let mut reflog_roots = Vec::new();
    let mut reflog_errors = Vec::new();
    for name in store.list_reflog_names()? {
        options.checkpoint()?;
        match store.read_reflog(&name) {
            Ok(entries) => {
                for entry in entries {
                    options.checkpoint()?;
                    for oid in [entry.old_oid, entry.new_oid] {
                        if oid.is_null() {
                            continue;
                        }
                        if reader.contains(&oid)? {
                            reflog_roots.push(oid);
                        } else if !reader.is_promised_object(&oid) {
                            reflog_errors
                                .push(format!("reflog {name} references missing object {oid}"));
                        }
                    }
                }
            }
            Err(error) => reflog_errors.push(format!("reflog {name} is invalid: {error}")),
        }
    }
    let mut roots = reflog_roots;
    for reference in &refs {
        options.checkpoint()?;
        if let Some(oid) = resolve_repository_ref(&reference.target, &by_name)
            && reader.contains(&oid)?
        {
            roots.push(oid);
        }
    }
    let mut storage_errors = malformed_refs;
    storage_errors.extend(reflog_errors);
    collect_index_roots(
        &db,
        format,
        git_dir,
        options,
        &mut roots,
        &mut storage_errors,
    )?;
    storage_errors.extend(verify_repository_storage(&db, format, options)?);
    let object_report = fsck_objects_with_options_and_cancel(
        &reader,
        format,
        roots,
        object_ids,
        FsckOptions {
            severity: policy.severity,
            skip_objects: policy.skip_objects,
            check_content: true,
            ..FsckOptions::default()
        },
        || options.checkpoint(),
    )?;
    for reference in &refs {
        options.checkpoint()?;
        let Some(oid) = resolve_repository_ref(&reference.target, &by_name) else {
            continue;
        };
        if !is_branch_ref(&reference.name) {
            continue;
        }
        match reader.read_object(&oid) {
            Ok(object) if object.object_type != ObjectType::Commit => {
                storage_errors.push(format!(
                    "reference {} does not point to a commit",
                    reference.name
                ));
            }
            Ok(_) | Err(GitError::NotFound(_)) => {}
            Err(GitError::Cancelled) => return Err(GitError::Cancelled),
            Err(_) => {}
        }
    }
    if config.get_bool("core", None, "commitGraph").unwrap_or(true) {
        verify_repository_commit_graph(&db, &reader, format, options, &mut storage_errors)?;
    }
    if config
        .get_bool("core", None, "multiPackIndex")
        .unwrap_or(true)
    {
        verify_repository_midx(&db, format, options, &mut storage_errors)?;
        for alternate in db.alternate_object_dirs() {
            options.checkpoint()?;
            let alternate_db = FileObjectDatabase::new(alternate.clone(), format);
            verify_repository_midx(&alternate_db, format, options, &mut storage_errors)?;
        }
    }
    storage_errors.sort();
    Ok(RepositoryCheckReport {
        object_report,
        reference_findings,
        storage_errors,
    })
}

struct DeadlineReader<'db, 'cancel> {
    db: &'db FileObjectDatabase,
    options: RepositoryCheckOptions<'cancel>,
}

impl ObjectReader for DeadlineReader<'_, '_> {
    fn read_object(&self, oid: &ObjectId) -> Result<Arc<EncodedObject>> {
        self.options.checkpoint()?;
        self.db.read_object(oid)
    }

    fn contains(&self, oid: &ObjectId) -> Result<bool> {
        self.options.checkpoint()?;
        self.db.contains(oid)
    }

    fn is_shallow_graft(&self, oid: &ObjectId) -> bool {
        self.db.is_shallow_graft(oid)
    }

    fn has_shallow_grafts(&self) -> bool {
        self.db.has_shallow_grafts()
    }

    fn is_promised_object(&self, oid: &ObjectId) -> bool {
        self.db.is_promised_object(oid)
    }
}

struct DeadlinePackSource<'cancel> {
    file: fs::File,
    options: RepositoryCheckOptions<'cancel>,
}

impl DeadlinePackSource<'_> {
    fn checkpoint(&self) -> io::Result<()> {
        self.options.checkpoint().map_err(|_| cancelled_io_error())
    }
}

impl PackReadSource for DeadlinePackSource<'_> {
    fn len(&self) -> io::Result<u64> {
        self.checkpoint()?;
        self.file.metadata().map(|metadata| metadata.len())
    }

    fn poll(&self) -> sley_core::Result<()> {
        self.options.checkpoint()
    }

    #[cfg(unix)]
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        self.checkpoint()?;
        let result = std::os::unix::fs::FileExt::read_at(&self.file, buffer, offset);
        self.checkpoint()?;
        result
    }

    #[cfg(windows)]
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        self.checkpoint()?;
        let result = std::os::windows::fs::FileExt::seek_read(&self.file, buffer, offset);
        self.checkpoint()?;
        result
    }
}

fn repository_has_promisor_remote(config: &GitConfig) -> bool {
    config.get("extensions", None, "partialclone").is_some()
        || config.sections.iter().any(|section| {
            section.name.eq_ignore_ascii_case("remote")
                && config
                    .get_bool("remote", section.subsection.as_deref(), "promisor")
                    .unwrap_or(false)
        })
}

fn verify_loose_object_paths(
    objects_dir: &Path,
    options: RepositoryCheckOptions<'_>,
    errors: &mut Vec<String>,
) -> Result<()> {
    for entry in fs::read_dir(objects_dir)? {
        options.checkpoint()?;
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.len() != 2 || !name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        if !fs::metadata(entry.path())?.is_dir() {
            errors.push(format!(
                "loose object bucket is not a directory: {}",
                entry.path().display()
            ));
        }
    }
    Ok(())
}
fn collect_index_roots(
    db: &FileObjectDatabase,
    format: ObjectFormat,
    git_dir: &Path,
    options: RepositoryCheckOptions<'_>,
    roots: &mut Vec<ObjectId>,
    errors: &mut Vec<String>,
) -> Result<()> {
    let mut indexes = vec![(repository_index_path(git_dir), git_dir.to_path_buf())];
    let worktrees = repository_common_dir(git_dir).join("worktrees");
    match fs::read_dir(worktrees) {
        Ok(entries) => {
            let mut linked = Vec::new();
            for entry in entries {
                options.checkpoint()?;
                let path = entry?.path();
                if fs::metadata(&path)?.is_dir() {
                    linked.push(path);
                }
            }
            linked.sort();
            for worktree in linked {
                let index_path = worktree.join("index");
                if index_path.try_exists()? {
                    indexes.push((index_path, worktree));
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    for (index_path, index_git_dir) in indexes {
        options.checkpoint()?;
        if !index_path.try_exists()? {
            continue;
        }
        let index = match read_repository_index(&index_git_dir, format) {
            Ok(index) => index,
            Err(error) => {
                errors.push(format!(
                    "index {} failed verification: {error}",
                    index_path.display()
                ));
                continue;
            }
        };
        for entry in &index.entries {
            options.checkpoint()?;
            if entry.mode == 0o160000 {
                continue;
            }
            if db.contains(&entry.oid)? {
                roots.push(entry.oid);
            } else if !db.is_promised_object(&entry.oid) {
                errors.push(format!(
                    "index {} references missing object {}",
                    index_path.display(),
                    entry.oid
                ));
            }
        }
        match index.cache_tree(format) {
            Ok(Some(cache_tree)) => {
                verify_index_cache_tree(db, &cache_tree, &index_path, options, roots, errors)?;
            }
            Ok(None) => {}
            Err(error) => errors.push(format!(
                "index {} cache-tree failed verification: {error}",
                index_path.display()
            )),
        }
    }
    Ok(())
}

fn verify_index_cache_tree(
    db: &FileObjectDatabase,
    node: &CacheTree,
    index_path: &Path,
    options: RepositoryCheckOptions<'_>,
    roots: &mut Vec<ObjectId>,
    errors: &mut Vec<String>,
) -> Result<()> {
    options.checkpoint()?;
    if node.entry_count >= 0
        && let Some(oid) = &node.oid
    {
        match db.read_object(oid) {
            Ok(object) if object.object_type == ObjectType::Tree => roots.push(*oid),
            Ok(_) => errors.push(format!(
                "index {} cache-tree object {} is not a tree",
                index_path.display(),
                oid
            )),
            Err(_) if db.is_promised_object(oid) => {}
            Err(error) => errors.push(format!(
                "index {} cache-tree references missing object {}: {error}",
                index_path.display(),
                oid
            )),
        }
    }
    for child in &node.subtrees {
        verify_index_cache_tree(db, &child.tree, index_path, options, roots, errors)?;
    }
    Ok(())
}

fn resolve_repository_ref<'a>(
    target: &'a RefTarget,
    by_name: &HashMap<&str, &'a RefTarget>,
) -> Option<ObjectId> {
    let mut current = target;
    for _ in 0..5 {
        match current {
            RefTarget::Direct(oid) => return Some(*oid),
            RefTarget::Symbolic(name) => current = by_name.get(name.as_str()).copied()?,
        }
    }
    None
}

fn is_branch_ref(name: &str) -> bool {
    name == "HEAD" || name.starts_with("refs/heads/")
}

fn verify_repository_storage(
    db: &FileObjectDatabase,
    format: ObjectFormat,
    options: RepositoryCheckOptions<'_>,
) -> Result<Vec<String>> {
    let mut errors = Vec::new();
    let primary_objects_dir = db.objects_dir();
    let mut object_dirs = Vec::with_capacity(1 + db.alternate_object_dirs().len());
    object_dirs.push(primary_objects_dir.to_path_buf());
    object_dirs.extend(db.alternate_object_dirs().iter().cloned());
    for objects_dir in object_dirs {
        options.checkpoint()?;
        if !objects_dir.is_dir() {
            if objects_dir != primary_objects_dir {
                errors.push(format!(
                    "alternate object directory is missing: {}",
                    objects_dir.display()
                ));
            }
            continue;
        }
        verify_loose_object_paths(&objects_dir, options, &mut errors)?;
        let loose = LooseObjectStore::new(&objects_dir, format);
        for oid in loose.object_ids()? {
            options.checkpoint()?;
            if let Some(verdict) = loose.verify_object(&oid, &oid.to_string())?
                && verdict != sley_odb::LooseObjectIntegrity::Ok
            {
                errors.push(format!(
                    "loose object {oid} failed integrity check: {verdict:?}"
                ));
            }
        }
        verify_pack_directory(&objects_dir.join("pack"), format, options, &mut errors)?;
    }
    Ok(errors)
}

fn verify_pack_directory(
    pack_dir: &Path,
    format: ObjectFormat,
    options: RepositoryCheckOptions<'_>,
    errors: &mut Vec<String>,
) -> Result<()> {
    if !pack_dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(pack_dir)? {
        options.checkpoint()?;
        let path = entry?.path();
        match path.extension().and_then(|extension| extension.to_str()) {
            Some("pack") => {
                let index_path = path.with_extension("idx");
                let index = match fs::read(&index_path)
                    .map_err(GitError::from)
                    .and_then(|bytes| PackIndex::parse(&bytes, format))
                {
                    Ok(index) => index,
                    Err(error) => {
                        errors.push(format!(
                            "pack index {} failed verification: {error}",
                            index_path.display()
                        ));
                        continue;
                    }
                };
                // Delta copies can expand far beyond the compressed pack size.
                // Bound the cache, not the size of an otherwise valid object.
                let limits = PackReadLimits {
                    max_materialized_bytes: usize::MAX,
                    max_cached_bytes: 16 * 1024 * 1024,
                    max_delta_depth: index.entries.len(),
                };
                let verification = match fs::File::open(&path)
                    .map_err(GitError::from)
                    .map(|file| DeadlinePackSource { file, options })
                    .and_then(|source| {
                        verify_pack_source(source, format, &index, limits, options.cancel)
                    }) {
                    Ok(verification) => verification,
                    Err(GitError::Cancelled) => return Err(GitError::Cancelled),
                    Err(error) => {
                        errors.push(format!(
                            "pack {} failed verification: {error}",
                            path.display()
                        ));
                        continue;
                    }
                };
                if verification.checksum != index.pack_checksum {
                    errors.push(format!(
                        "pack/index mismatch for {}",
                        path.file_name()
                            .and_then(|name| name.to_str())
                            .unwrap_or_default()
                    ));
                }
                let object_count = verification.entries.len();
                let rev_path = path.with_extension("rev");
                if rev_path.exists() {
                    match fs::read(&rev_path)
                        .map_err(GitError::from)
                        .and_then(|bytes| PackReverseIndex::parse(&bytes, format, object_count))
                    {
                        Ok(rev)
                            if rev.pack_checksum == verification.checksum
                                && rev.positions.iter().zip(&verification.entries).all(
                                    |(position, entry)| {
                                        index
                                            .entries
                                            .get(*position as usize)
                                            .is_some_and(|indexed| indexed.offset == entry.offset)
                                    },
                                ) => {}
                        Ok(_) => errors.push(format!(
                            "pack reverse index mismatch for {}",
                            rev_path.display()
                        )),
                        Err(error) => errors.push(format!(
                            "pack reverse index {} failed verification: {error}",
                            rev_path.display()
                        )),
                    }
                }
                let mtimes_path = path.with_extension("mtimes");
                if mtimes_path.exists() {
                    match fs::read(&mtimes_path)
                        .map_err(GitError::from)
                        .and_then(|bytes| PackMtimes::parse(&bytes, format, object_count))
                    {
                        Ok(mtimes) if mtimes.pack_checksum == verification.checksum => {}
                        Ok(_) => errors.push(format!(
                            "pack mtimes sidecar mismatch for {}",
                            mtimes_path.display()
                        )),
                        Err(error) => errors.push(format!(
                            "pack mtimes sidecar {} failed verification: {error}",
                            mtimes_path.display()
                        )),
                    }
                }
            }
            Some("idx") if !path.with_extension("pack").exists() => {
                errors.push(format!("pack index has no pack file: {}", path.display()));
            }
            _ => {}
        }
    }
    Ok(())
}

fn verify_repository_midx(
    db: &FileObjectDatabase,
    format: ObjectFormat,
    options: RepositoryCheckOptions<'_>,
    errors: &mut Vec<String>,
) -> Result<()> {
    options.checkpoint()?;
    let path = db.objects_dir().join("pack").join("multi-pack-index");
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            verify_incremental_midx_stack(&path, format, options, errors)?;
            return Ok(());
        }
        Err(error) => {
            errors.push(format!(
                "multi-pack-index {} could not be read: {error}",
                path.display()
            ));
            return Ok(());
        }
    };
    let midx = match MultiPackIndex::parse(&bytes, format) {
        Ok(midx) => midx,
        Err(error) => {
            errors.push(format!(
                "multi-pack-index {} failed verification: {error}",
                path.display()
            ));
            return Ok(());
        }
    };
    let mut pack_indexes = Vec::with_capacity(midx.pack_names.len());
    for pack_name in &midx.pack_names {
        options.checkpoint()?;
        let index_path = db.objects_dir().join("pack").join(pack_name);
        let map = match fs::read(&index_path)
            .map_err(GitError::from)
            .and_then(|bytes| PackIndex::parse(&bytes, format))
        {
            Ok(index) => index
                .entries
                .into_iter()
                .map(|entry| (entry.oid, entry.offset))
                .collect::<HashMap<_, _>>(),
            Err(error) => {
                errors.push(format!(
                    "multi-pack-index pack index {} failed verification: {error}",
                    index_path.display()
                ));
                HashMap::new()
            }
        };
        pack_indexes.push(map);
    }
    for object in &midx.objects {
        options.checkpoint()?;
        let Some(pack_index) = pack_indexes.get(object.pack_int_id as usize) else {
            errors.push(format!(
                "multi-pack-index object {} has invalid pack id {}",
                object.oid, object.pack_int_id
            ));
            continue;
        };
        match pack_index.get(&object.oid) {
            Some(offset) if *offset == object.offset => {}
            Some(offset) => errors.push(format!(
                "multi-pack-index offset mismatch for {}: {} != {}",
                object.oid, object.offset, offset
            )),
            None => errors.push(format!(
                "multi-pack-index object {} is absent from its pack index",
                object.oid
            )),
        }
    }
    verify_incremental_midx_stack(&path, format, options, errors)?;
    Ok(())
}
fn verify_incremental_midx_stack(
    main_path: &Path,
    format: ObjectFormat,
    options: RepositoryCheckOptions<'_>,
    errors: &mut Vec<String>,
) -> Result<()> {
    let Some(dir) = main_path
        .parent()
        .map(|path| path.join("multi-pack-index.d"))
    else {
        return Ok(());
    };
    let Ok(entries) = fs::read_dir(&dir) else {
        return Ok(());
    };
    for entry in entries {
        options.checkpoint()?;
        let path = entry?.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("midx") {
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) => {
                errors.push(format!(
                    "multi-pack-index {} could not be read: {error}",
                    path.display()
                ));
                continue;
            }
        };
        let midx = match MultiPackIndex::parse(&bytes, format) {
            Ok(midx) => midx,
            Err(error) => {
                errors.push(format!(
                    "multi-pack-index {} failed verification: {error}",
                    path.display()
                ));
                continue;
            }
        };
        for pack_name in &midx.pack_names {
            options.checkpoint()?;
            let pack_path = main_path.parent().unwrap_or(Path::new(".")).join(pack_name);
            if !pack_path.exists() {
                errors.push(format!(
                    "multi-pack-index references missing {}",
                    pack_path.display()
                ));
            }
        }
        verify_midx_pack_mappings(
            &midx,
            main_path.parent().unwrap_or(Path::new(".")),
            format,
            options,
            errors,
        )?;
    }
    Ok(())
}
fn verify_midx_pack_mappings(
    midx: &MultiPackIndex,
    pack_dir: &Path,
    format: ObjectFormat,
    options: RepositoryCheckOptions<'_>,
    errors: &mut Vec<String>,
) -> Result<()> {
    let mut pack_indexes = Vec::with_capacity(midx.pack_names.len());
    for pack_name in &midx.pack_names {
        options.checkpoint()?;
        let path = pack_dir.join(pack_name);
        let map = match fs::read(&path)
            .map_err(GitError::from)
            .and_then(|bytes| PackIndex::parse(&bytes, format))
        {
            Ok(index) => index
                .entries
                .into_iter()
                .map(|entry| (entry.oid, entry.offset))
                .collect::<HashMap<_, _>>(),
            Err(error) => {
                errors.push(format!(
                    "multi-pack-index pack index {} failed verification: {error}",
                    path.display()
                ));
                HashMap::new()
            }
        };
        pack_indexes.push(map);
    }
    for object in &midx.objects {
        options.checkpoint()?;
        let Some(pack_index) = pack_indexes.get(object.pack_int_id as usize) else {
            errors.push(format!(
                "multi-pack-index object {} has invalid pack id {}",
                object.oid, object.pack_int_id
            ));
            continue;
        };
        match pack_index.get(&object.oid) {
            Some(offset) if *offset == object.offset => {}
            Some(offset) => errors.push(format!(
                "multi-pack-index offset mismatch for {}: {} != {}",
                object.oid, object.offset, offset
            )),
            None => errors.push(format!(
                "multi-pack-index object {} is absent from its pack index",
                object.oid
            )),
        }
    }
    Ok(())
}

fn verify_repository_commit_graph(
    db: &FileObjectDatabase,
    reader: &DeadlineReader<'_, '_>,
    format: ObjectFormat,
    options: RepositoryCheckOptions<'_>,
    errors: &mut Vec<String>,
) -> Result<()> {
    options.checkpoint()?;
    let object_dir = db.objects_dir();
    let single = object_dir.join("info").join("commit-graph");
    if single.exists() {
        match fs::read(&single)
            .map_err(GitError::from)
            .and_then(|bytes| CommitGraph::parse(&bytes, format))
        {
            Ok(graph) => verify_graph_objects(reader, &graph, &[], options, errors)?,
            Err(error) => errors.push(format!(
                "commit-graph {} failed verification: {error}",
                single.display()
            )),
        }
        return Ok(());
    }
    let chain = object_dir
        .join("info")
        .join("commit-graphs")
        .join("commit-graph-chain");
    if !chain.exists() {
        return Ok(());
    }
    let text = fs::read_to_string(&chain)?;
    options.checkpoint()?;
    let hashes = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| ObjectId::from_hex(format, line.trim()))
        .collect::<Result<Vec<_>>>()?;
    if hashes.is_empty() {
        errors.push(format!("commit-graph chain is empty: {}", chain.display()));
        return Ok(());
    }
    let mut prior_commits = Vec::new();
    for (index, expected) in hashes.iter().enumerate() {
        options.checkpoint()?;
        let path = chain
            .parent()
            .unwrap_or(object_dir)
            .join(format!("graph-{expected}.graph"));
        let graph = match fs::read(&path)
            .map_err(GitError::from)
            .and_then(|bytes| CommitGraph::parse(&bytes, format))
        {
            Ok(graph) => graph,
            Err(error) => {
                errors.push(format!(
                    "commit-graph {} failed verification: {error}",
                    path.display()
                ));
                continue;
            }
        };
        if graph.checksum != *expected
            || graph.base_graph_count as usize > index
            || graph.base_graphs.len() != graph.base_graph_count as usize
            || (!graph.base_graphs.is_empty()
                && graph.base_graphs != hashes[index - graph.base_graphs.len()..index])
        {
            errors.push(format!(
                "commit-graph chain does not match: {}",
                path.display()
            ));
        }
        verify_graph_objects(reader, &graph, &prior_commits, options, errors)?;
        prior_commits.extend(graph.commits);
    }
    Ok(())
}

fn verify_graph_objects<R: ObjectReader>(
    reader: &R,
    graph: &CommitGraph,
    prior_commits: &[CommitGraphEntry],
    options: RepositoryCheckOptions<'_>,
    errors: &mut Vec<String>,
) -> Result<()> {
    let mut all_commits = prior_commits.to_vec();
    all_commits.extend(graph.commits.iter().cloned());
    let generations = all_commits
        .iter()
        .map(|entry| entry.generation)
        .collect::<Vec<_>>();
    for (index, entry) in graph.commits.iter().enumerate() {
        options.checkpoint()?;
        for parent in entry.parent_indices() {
            let Ok(parent_index) = usize::try_from(parent) else {
                errors.push(format!(
                    "commit-graph parent position overflows usize {}",
                    entry.oid
                ));
                continue;
            };
            if let Some(&parent_generation) = generations.get(parent_index)
                && entry.generation <= parent_generation
            {
                errors.push(format!(
                    "commit-graph generation is not newer than parent {}",
                    entry.oid
                ));
            }
        }
        if index > 0 && graph.commits[index - 1].oid >= entry.oid {
            errors.push(format!(
                "commit-graph object ids are not strictly sorted at {}",
                entry.oid
            ));
        }
    }
    for entry in &graph.commits {
        options.checkpoint()?;
        match reader.read_object(&entry.oid) {
            Ok(object) if object.object_type == ObjectType::Commit => {
                let commit = match Commit::parse_ref(graph.format, &object.body) {
                    Ok(commit) => commit,
                    Err(error) => {
                        errors.push(format!(
                            "commit-graph object {} is not a valid commit: {error}",
                            entry.oid
                        ));
                        continue;
                    }
                };
                let parent_count_matches = commit.parents.len() == entry.parents.len();
                let parents_match = if graph.base_graph_count == 0 {
                    graph
                        .parent_oids(entry)
                        .map(|parents| parents.eq(commit.parents.iter().copied()))
                        .unwrap_or(false)
                } else {
                    parent_count_matches
                };
                let commit_time_matches = commit
                    .committer_signature()
                    .is_some_and(|signature| signature.time.seconds as u64 == entry.commit_time);
                if commit.tree != entry.tree || !parents_match || !commit_time_matches {
                    errors.push(format!(
                        "commit-graph entry does not match object {}",
                        entry.oid
                    ));
                }
            }
            Ok(_) => errors.push(format!("commit-graph entry is not a commit {}", entry.oid)),
            Err(error) => errors.push(format!(
                "commit-graph object {} is missing: {error}",
                entry.oid
            )),
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct FsckOptions {
    pub report_dangling: bool,
    pub report_unreachable: bool,
    pub connectivity_only: bool,
    pub object_names: HashMap<ObjectId, String>,
    /// `fsck.<msgid>` severity overrides plus `--strict`, applied to
    /// object-content findings.
    pub severity: SeverityConfig,
    /// Objects listed through `*.fsck.skipList`. Their object identity and
    /// links are still checked, but configured content findings are suppressed.
    pub skip_objects: HashSet<ObjectId>,
    /// Whether commit/tree/tag content rules run. Incoming packs always need
    /// identity/connectivity checks even when strict content fsck is disabled.
    pub check_content: bool,
    /// Match `git rev-list --exclude-promisor-objects`: treat objects known to
    /// be in promisor packs (and their promised-missing transitive links) as a
    /// hard boundary. Roots and links that are promisor objects are not
    /// expanded, so historical filtered-out blobs do not fail connectivity,
    /// while a non-promisor tip whose tree is absent and not promised still
    /// fails.
    pub exclude_promisor_objects: bool,
}

impl Default for FsckOptions {
    fn default() -> Self {
        Self {
            report_dangling: false,
            report_unreachable: false,
            connectivity_only: false,
            object_names: HashMap::new(),
            severity: SeverityConfig::default(),
            skip_objects: HashSet::new(),
            check_content: true,
            exclude_promisor_objects: false,
        }
    }
}

pub fn fsck_objects<R, I, J>(
    reader: &R,
    format: ObjectFormat,
    roots: I,
    object_ids: J,
) -> FsckReport
where
    R: ObjectReader,
    I: IntoIterator<Item = ObjectId>,
    J: IntoIterator<Item = ObjectId>,
{
    fsck_objects_with_options(reader, format, roots, object_ids, FsckOptions::default())
}

pub fn fsck_objects_with_options<R, I, J>(
    reader: &R,
    format: ObjectFormat,
    roots: I,
    object_ids: J,
    options: FsckOptions,
) -> FsckReport
where
    R: ObjectReader,
    I: IntoIterator<Item = ObjectId>,
    J: IntoIterator<Item = ObjectId>,
{
    fsck_objects_with_options_and_cancel(reader, format, roots, object_ids, options, || Ok(()))
        .unwrap_or_else(|error| FsckReport {
            issues: vec![FsckIssue::error(error.to_string())],
            error_bits: ERROR_OBJECT,
            ..FsckReport::default()
        })
}

/// Object fsck with a cancellation checkpoint polled between object walks.
pub fn fsck_objects_with_options_and_cancel<R, I, J, F>(
    reader: &R,
    format: ObjectFormat,
    roots: I,
    object_ids: J,
    options: FsckOptions,
    mut checkpoint: F,
) -> Result<FsckReport>
where
    R: ObjectReader,
    I: IntoIterator<Item = ObjectId>,
    J: IntoIterator<Item = ObjectId>,
    F: FnMut() -> Result<()>,
{
    let mut checker = FsckChecker {
        reader,
        format,
        checked: HashSet::new(),
        object_reads: HashMap::new(),
        deferred_bodies: HashMap::new(),
        issues: Vec::new(),
        severity: options.severity.clone(),
        skip_objects: options.skip_objects.clone(),
        check_content: options.check_content,
        connectivity_only: options.connectivity_only,
        exclude_promisor_objects: options.exclude_promisor_objects,
        object_names: options.object_names.clone(),
        error_bits: 0,
        gitmodules_found: HashSet::new(),
        gitattributes_found: HashSet::new(),
        cancelled: false,
        walk_stack: Vec::new(),
    };
    let roots = roots.into_iter().collect::<Vec<_>>();
    let object_ids = object_ids.into_iter().collect::<Vec<_>>();
    for oid in roots.iter().copied() {
        checkpoint()?;
        checker.check_object(oid, true);
        if checker.cancelled {
            return Err(GitError::Cancelled);
        }
    }
    for oid in object_ids.iter().copied() {
        checkpoint()?;
        if !checker.checked.contains(&oid) {
            checker.check_object(oid, false);
        }
        if checker.cancelled {
            return Err(GitError::Cancelled);
        }
    }
    checkpoint()?;
    checker.check_gitmodules_blobs();
    if checker.cancelled {
        return Err(GitError::Cancelled);
    }
    checkpoint()?;
    checker.check_gitattributes_blobs();
    if checker.cancelled {
        return Err(GitError::Cancelled);
    }
    let notices = if options.report_unreachable {
        unreachable_notices(reader, format, &roots, &object_ids)
    } else if options.report_dangling {
        dangling_notices(reader, format, &roots, &object_ids)
    } else {
        Vec::new()
    };
    Ok(FsckReport {
        notices,
        issues: checker.issues,
        error_bits: checker.error_bits,
    })
}

#[derive(Clone, Copy)]
struct ObjectLink {
    object_type: ObjectType,
    oid: ObjectId,
}

struct FsckChecker<'a, R> {
    reader: &'a R,
    format: ObjectFormat,
    checked: HashSet<ObjectId>,
    /// Typed read results scoped to one validation. Link checking may encounter
    /// the same tree or blob through hundreds of historical trees; retaining a
    /// compact result avoids reopening and rescanning the object database while
    /// still checking every link's expected type and emitting its diagnostics.
    object_reads: HashMap<ObjectId, CachedObjectRead>,
    /// Bodies needed by the deferred `.gitmodules` / `.gitattributes` security
    /// pass. Ordinary object bodies are deliberately not retained, keeping the
    /// validation cache proportional to object count rather than repository
    /// payload size.
    deferred_bodies: HashMap<ObjectId, Arc<EncodedObject>>,
    issues: Vec<FsckIssue>,
    severity: SeverityConfig,
    skip_objects: HashSet<ObjectId>,
    check_content: bool,
    connectivity_only: bool,
    exclude_promisor_objects: bool,
    object_names: HashMap<ObjectId, String>,
    /// Accumulated git exit-code bits (`ERROR_REACHABLE`).
    error_bits: i32,
    /// Blob oids that some tree entry named `.gitmodules`.
    gitmodules_found: HashSet<ObjectId>,
    /// Blob oids that some tree entry named `.gitattributes`, mirroring git's
    /// `gitattributes_found` oidset. Content-checked in a deferred final pass
    /// (`fsck_blobs`) so the blob is validated as a gitattributes file even
    /// though it parses fine as a plain blob.
    gitattributes_found: HashSet<ObjectId>,
    cancelled: bool,
    /// Explicit depth-first traversal stack. Parsed frames keep traversal off
    /// the native call stack regardless of graph depth.
    walk_stack: Vec<WalkFrame>,
}

#[derive(Clone)]
enum CachedObjectRead {
    Present(ObjectType),
    Missing(String),
}

enum ObjectRead {
    Fresh(Arc<EncodedObject>),
    Seen(ObjectType),
    Missing(String),
}

enum WalkFrame {
    Commit {
        source_name: Option<String>,
        source: ObjectLink,
        tree: Option<ObjectLink>,
        parents: Vec<ObjectId>,
        next_parent: usize,
    },
    Tree {
        oid: ObjectId,
        source_name: Option<String>,
        source: ObjectLink,
        entries: Vec<sley_object::TreeEntry>,
    },
    Tag {
        source: ObjectLink,
        target: ObjectLink,
    },
}

impl<R> FsckChecker<'_, R>
where
    R: ObjectReader,
{
    fn read_object_cached(&mut self, oid: ObjectId) -> ObjectRead {
        if let Some(cached) = self.object_reads.get(&oid) {
            return match cached {
                CachedObjectRead::Present(object_type) => ObjectRead::Seen(*object_type),
                CachedObjectRead::Missing(err) => ObjectRead::Missing(err.clone()),
            };
        }
        match self.reader.read_object(&oid) {
            Ok(object) => {
                self.object_reads
                    .insert(oid, CachedObjectRead::Present(object.object_type));
                if self.gitmodules_found.contains(&oid) || self.gitattributes_found.contains(&oid) {
                    self.deferred_bodies.insert(oid, Arc::clone(&object));
                }
                ObjectRead::Fresh(object)
            }
            Err(err) => {
                if matches!(err, GitError::Cancelled) {
                    self.cancelled = true;
                }
                let err = err.to_string();
                self.object_reads
                    .insert(oid, CachedObjectRead::Missing(err.clone()));
                ObjectRead::Missing(err)
            }
        }
    }

    fn report_link_type_mismatch(&mut self, link: &ObjectLink, actual: ObjectType) {
        if actual == link.object_type {
            return;
        }
        self.error_bits |= ERROR_OBJECT;
        self.issues.push(FsckIssue::error(format!(
            "{} is a {}, not a {}",
            link.oid,
            actual.as_str(),
            link.object_type.as_str()
        )));
    }

    fn check_object_link(&mut self, source: Option<ObjectLink>, link: ObjectLink) {
        // `--exclude-promisor-objects`: promisor oids are a hard boundary even
        // when present — do not expand their graph (matches rev-list).
        if self.exclude_promisor_objects && self.reader.is_promised_object(&link.oid) {
            return;
        }
        let object = match self.read_object_cached(link.oid) {
            ObjectRead::Fresh(object) => object,
            ObjectRead::Seen(object_type) => {
                self.report_link_type_mismatch(&link, object_type);
                return;
            }
            ObjectRead::Missing(_) => {
                if self.reader.is_promised_object(&link.oid) {
                    return;
                }
                self.report_missing_link(source, link);
                return;
            }
        };
        self.report_link_type_mismatch(&link, object.object_type);
        self.check_loaded_object(link.oid, &object);
    }

    fn check_object(&mut self, oid: ObjectId, reachable: bool) {
        // A tip that is itself a promisor object is accepted without walking,
        // matching git's check_connected short-circuit for tips in promisor packs.
        if self.exclude_promisor_objects && self.reader.is_promised_object(&oid) {
            return;
        }
        let object = match self.read_object_cached(oid) {
            ObjectRead::Fresh(object) => object,
            ObjectRead::Seen(_) => return,
            ObjectRead::Missing(err) => {
                self.issues
                    .push(FsckIssue::error(format!("missing object {oid}: {err}")));
                self.error_bits |= ERROR_REACHABLE;
                return;
            }
        };
        if reachable {
            self.check_loaded_object(oid, &object);
        } else if !self.check_loaded_object_content(oid, &object, false) {
            // Unreachable commits and trees are walked for broken-link
            // diagnostics, but the initial unreachable object is not inserted
            // into `checked`, matching the historical walk. Tags and blobs are
            // content-checked only, as in the original fsck walk.
            if matches!(object.object_type, ObjectType::Commit | ObjectType::Tree) {
                self.push_object_frame(oid, &object);
            }
        }
        drop(object);
        self.drain_walk();
    }

    fn check_loaded_object(&mut self, oid: ObjectId, object: &EncodedObject) {
        if !self.checked.insert(oid) {
            return;
        }
        if self.check_loaded_object_content(oid, object, true) {
            return;
        }
        self.push_object_frame(oid, object);
    }

    fn push_object_frame(&mut self, oid: ObjectId, object: &EncodedObject) {
        let source_name = self.object_names.get(&oid).cloned();
        let source = ObjectLink {
            object_type: object.object_type,
            oid,
        };
        let frame = match object.object_type {
            ObjectType::Commit => {
                // Content checks already ran; for the link walk we tolerate a
                // strict parse failure (the content checker reported specifics).
                let Ok(commit) = Commit::parse_ref(self.format, &object.body) else {
                    if self.connectivity_only {
                        self.error_bits |= ERROR_OBJECT;
                        self.issues.push(FsckIssue::error(format!(
                            "{oid}: object corrupt or missing"
                        )));
                    }
                    return;
                };
                if let Some(name) = &source_name {
                    self.object_names
                        .entry(commit.tree)
                        .or_insert_with(|| format!("{name}:"));
                }
                WalkFrame::Commit {
                    source_name,
                    source,
                    tree: Some(ObjectLink {
                        object_type: ObjectType::Tree,
                        oid: commit.tree,
                    }),
                    parents: sley_odb::grafted_parents(self.reader, &oid, commit.parents),
                    next_parent: 0,
                }
            }
            ObjectType::Tree => {
                let Ok(mut entries) = TreeEntries::new(self.format, &object.body)
                    .map(|entry| entry.map(sley_object::TreeEntry::from))
                    .collect::<std::result::Result<Vec<_>, _>>()
                else {
                    // The content checker already reported badTree/nullSha1/etc.
                    if self.connectivity_only {
                        self.error_bits |= ERROR_OBJECT;
                        self.issues.push(FsckIssue::error(format!(
                            "{oid}: object corrupt or missing"
                        )));
                    }
                    return;
                };
                entries.reverse();
                WalkFrame::Tree {
                    oid,
                    source_name,
                    source,
                    entries,
                }
            }
            ObjectType::Tag => {
                let Ok(tag) = Tag::parse_ref(self.format, &object.body) else {
                    if self.connectivity_only {
                        self.error_bits |= ERROR_OBJECT;
                        self.issues.push(FsckIssue::error(format!(
                            "{oid}: object corrupt or missing"
                        )));
                    }
                    return;
                };
                if let Some(name) = source_name {
                    self.object_names.entry(tag.object).or_insert(name);
                }
                WalkFrame::Tag {
                    source,
                    target: ObjectLink {
                        object_type: tag.object_type,
                        oid: tag.object,
                    },
                }
            }
            ObjectType::Blob => return,
        };
        self.walk_stack.push(frame);
    }

    fn check_loaded_object_content(
        &mut self,
        oid: ObjectId,
        object: &EncodedObject,
        fail_nonfatal_errors: bool,
    ) -> bool {
        match object.object_id(self.format) {
            Ok(actual) if actual == oid => {}
            Ok(actual) => {
                if !self.connectivity_only {
                    self.error_bits |= ERROR_OBJECT;
                    self.issues.push(FsckIssue::error(format!(
                        "object id mismatch: expected {oid}, got {actual}"
                    )));
                    return true;
                }
            }
            Err(err) => {
                if !self.connectivity_only {
                    self.error_bits |= ERROR_OBJECT;
                    self.issues
                        .push(FsckIssue::error(format!("invalid object {oid}: {err}")));
                    return true;
                }
            }
        }

        if !self.check_content || self.skip_objects.contains(&oid) {
            return false;
        }

        // Run git's content checker (commit/tree/tag buffer validation). It
        // emits the exact `error in <type> <oid>: <msgid>: <detail>` /
        // `warning in ...` lines on stderr, with `fsck.<id>` severity applied.
        let content_findings = if self.connectivity_only {
            Vec::new()
        } else {
            content::check_object_content_with_format(
                self.format,
                object.object_type,
                &object.body,
                &self.severity,
            )
        };
        let had_fatal = content_findings.iter().any(|f| f.fatal);
        for f in &content_findings {
            let prefix = match f.severity {
                content::Severity::Error => "error in",
                content::Severity::Warn => "warning in",
                content::Severity::Ignore => continue,
            };
            if let Some(raw) = &f.raw_stderr {
                self.issues
                    .push(FsckIssue::content_error(format!("error: {raw}")));
            }
            let msg = format!(
                "{prefix} {} {oid}: {}: {}",
                object.object_type.as_str(),
                f.msg_id.camel(),
                f.detail,
            );
            let masked_tag_ident =
                object.object_type == ObjectType::Tag && is_tag_ident_msg(f.msg_id) && !f.fatal;
            let issue = if f.severity == content::Severity::Error
                && (fail_nonfatal_errors || !masked_tag_ident)
            {
                FsckIssue::content_error(msg)
            } else {
                FsckIssue::content_warning(msg)
            };
            self.issues.push(issue);
        }
        had_fatal
    }

    /// Drain the explicit DFS stack. A frame is kept on the heap-backed stack
    /// while its next edge is checked, replacing recursive native calls.
    fn drain_walk(&mut self) {
        while let Some(mut frame) = self.walk_stack.pop() {
            let next = match &mut frame {
                WalkFrame::Commit {
                    source,
                    tree,
                    parents,
                    next_parent,
                    source_name,
                    ..
                } => {
                    if let Some(tree) = tree.take() {
                        Some((Some(*source), tree))
                    } else if *next_parent < parents.len() {
                        let idx = *next_parent;
                        *next_parent += 1;
                        let parent = parents[idx];
                        if let Some(name) = source_name {
                            let suffix = if idx == 0 {
                                "^".to_string()
                            } else {
                                format!("^{}", idx + 1)
                            };
                            self.object_names
                                .entry(parent)
                                .or_insert_with(|| format!("{name}{suffix}"));
                        }
                        Some((
                            Some(*source),
                            ObjectLink {
                                object_type: ObjectType::Commit,
                                oid: parent,
                            },
                        ))
                    } else {
                        None
                    }
                }
                WalkFrame::Tree {
                    oid,
                    source,
                    source_name,
                    entries,
                } => {
                    let mut next = None;
                    while let Some(entry) = entries.pop() {
                        let is_symlink = entry.mode == 0o120000;
                        self.check_tree_dotfile_entry(*oid, &entry.name, entry.oid, is_symlink);
                        if entry.oid.is_null() || entry.mode == 0o160000 {
                            continue;
                        }
                        if let Some(name) = source_name {
                            let entry_name = String::from_utf8_lossy(&entry.name);
                            self.object_names
                                .entry(entry.oid)
                                .or_insert_with(|| format!("{name}{entry_name}"));
                        }
                        next = Some((
                            Some(*source),
                            ObjectLink {
                                object_type: fsck_tree_entry_object_type(entry.mode),
                                oid: entry.oid,
                            },
                        ));
                        break;
                    }
                    next
                }
                WalkFrame::Tag { source, target } => Some((Some(*source), *target)),
            };
            if let Some((source, link)) = next {
                let has_more_edges = match &frame {
                    WalkFrame::Commit {
                        tree,
                        parents,
                        next_parent,
                        ..
                    } => tree.is_some() || *next_parent < parents.len(),
                    WalkFrame::Tree { entries, .. } => !entries.is_empty(),
                    WalkFrame::Tag { .. } => false,
                };
                if has_more_edges {
                    self.walk_stack.push(frame);
                }
                self.check_object_link(source, link);
                if self.cancelled {
                    self.walk_stack.clear();
                    return;
                }
            }
        }
    }

    /// git's `fsck_tree` security check for the magic dotfiles, shared by the
    /// both the reachable and unreachable walks.
    fn check_tree_dotfile_entry(
        &mut self,
        oid: ObjectId,
        name: &[u8],
        entry_oid: ObjectId,
        is_symlink: bool,
    ) {
        if content::is_dotgitmodules_name(name) {
            if is_symlink {
                self.report_content(
                    ObjectType::Tree,
                    oid,
                    content::MsgId::GitmodulesSymlink,
                    ".gitmodules is a symbolic link",
                );
            } else {
                self.gitmodules_found.insert(entry_oid);
            }
        }
        if content::is_dotgitattributes_name(name) {
            if is_symlink {
                self.report_content(
                    ObjectType::Tree,
                    oid,
                    content::MsgId::GitattributesSymlink,
                    ".gitattributes is a symlink",
                );
            } else {
                self.gitattributes_found.insert(entry_oid);
            }
        }
        if is_symlink && content::is_dotgitignore_name(name) {
            self.report_content(
                ObjectType::Tree,
                oid,
                content::MsgId::GitignoreSymlink,
                ".gitignore is a symlink",
            );
        }
        if is_symlink && content::is_dotmailmap_name(name) {
            self.report_content(
                ObjectType::Tree,
                oid,
                content::MsgId::MailmapSymlink,
                ".mailmap is a symlink",
            );
        }
    }

    fn report_content(
        &mut self,
        object_type: ObjectType,
        oid: ObjectId,
        msg_id: content::MsgId,
        detail: impl Into<String>,
    ) {
        let severity = self.severity.resolve(msg_id);
        if severity == content::Severity::Ignore {
            return;
        }
        let prefix = match severity {
            content::Severity::Error => "error in",
            content::Severity::Warn => "warning in",
            content::Severity::Ignore => return,
        };
        let msg = format!(
            "{prefix} {} {oid}: {}: {}",
            object_type.as_str(),
            msg_id.camel(),
            detail.into()
        );
        let issue = match severity {
            content::Severity::Error => FsckIssue::content_error(msg),
            _ => FsckIssue::content_warning(msg),
        };
        self.issues.push(issue);
    }

    /// git's deferred `fsck_blobs` pass for `.gitmodules`.
    fn check_gitmodules_blobs(&mut self) {
        let mut oids: Vec<ObjectId> = self.gitmodules_found.iter().cloned().collect();
        oids.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        for oid in oids {
            let object = self
                .deferred_bodies
                .get(&oid)
                .cloned()
                .or_else(|| self.reader.read_object(&oid).ok());
            let Some(object) = object else {
                self.report_content(
                    ObjectType::Blob,
                    oid,
                    content::MsgId::GitmodulesMissing,
                    "unable to read .gitmodules blob",
                );
                continue;
            };
            if object.object_type != ObjectType::Blob {
                self.report_content(
                    object.object_type,
                    oid,
                    content::MsgId::GitmodulesBlob,
                    "non-blob found at .gitmodules",
                );
                continue;
            }
            let Ok(config) = GitConfig::parse(&object.body) else {
                self.report_content(
                    ObjectType::Blob,
                    oid,
                    content::MsgId::GitmodulesParse,
                    "could not parse gitmodules blob",
                );
                continue;
            };
            for section in &config.sections {
                if section.name != "submodule" {
                    continue;
                }
                let Some(name) = section.subsection.as_deref() else {
                    continue;
                };
                if !sley_submodule::check_submodule_name(name) {
                    self.report_content(
                        ObjectType::Blob,
                        oid,
                        content::MsgId::GitmodulesName,
                        format!("disallowed submodule name: {name}"),
                    );
                }
                for entry in &section.entries {
                    let key = entry.key.to_ascii_lowercase();
                    let Some(value) = entry.value.as_deref() else {
                        continue;
                    };
                    match key.as_str() {
                        "url" if !sley_submodule::check_submodule_url(value) => {
                            self.report_content(
                                ObjectType::Blob,
                                oid,
                                content::MsgId::GitmodulesUrl,
                                format!("disallowed submodule url: {value}"),
                            );
                        }
                        "path" if sley_submodule::looks_like_command_line_option(value) => {
                            self.report_content(
                                ObjectType::Blob,
                                oid,
                                content::MsgId::GitmodulesPath,
                                format!("disallowed submodule path: {value}"),
                            );
                        }
                        "update"
                            if sley_submodule::parse_update_type(value)
                                == sley_submodule::UpdateType::Command =>
                        {
                            self.report_content(
                                ObjectType::Blob,
                                oid,
                                content::MsgId::GitmodulesUpdate,
                                format!("disallowed submodule update setting: {value}"),
                            );
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    /// git's deferred `fsck_blobs` pass for `.gitattributes`: each enrolled blob
    /// is loaded and content-checked for the line-length / size limits it would
    /// not get as a plain blob. Findings render as `error in blob <oid>: ...` on
    /// stderr; a content error sets ERROR_OBJECT (via the issue's stream).
    fn check_gitattributes_blobs(&mut self) {
        // Iterate in a stable order so output is deterministic.
        let mut oids: Vec<ObjectId> = self.gitattributes_found.iter().cloned().collect();
        oids.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        for oid in oids {
            let object = self
                .deferred_bodies
                .get(&oid)
                .cloned()
                .or_else(|| self.reader.read_object(&oid).ok());
            let Some(object) = object else {
                self.report_content(
                    ObjectType::Blob,
                    oid,
                    content::MsgId::GitattributesMissing,
                    "unable to read .gitattributes blob",
                );
                continue;
            };
            if object.object_type != ObjectType::Blob {
                self.report_content(
                    object.object_type,
                    oid,
                    content::MsgId::GitattributesBlob,
                    "non-blob found at .gitattributes",
                );
                continue;
            }
            let findings = content::check_gitattributes_blob(&object.body, &self.severity);
            for f in &findings {
                if f.severity == content::Severity::Ignore {
                    continue;
                }
                let prefix = match f.severity {
                    content::Severity::Error => "error in",
                    _ => "warning in",
                };
                let msg = format!("{prefix} blob {oid}: {}: {}", f.msg_id.camel(), f.detail);
                let issue = match f.severity {
                    content::Severity::Error => FsckIssue::content_error(msg),
                    _ => FsckIssue::content_warning(msg),
                };
                self.issues.push(issue);
            }
        }
    }

    fn report_missing_link(&mut self, source: Option<ObjectLink>, link: ObjectLink) {
        // A broken reachability link sets only ERROR_REACHABLE. git's
        // ERROR_REFS is reserved for `snapshot_ref`'s branch→non-commit check
        // (handled in the driver), NOT for broken links reached through a ref
        // tip's closure — so a tag pointing at a missing blob, or a ref tip
        // whose subtree is missing, exits 2 (REACHABLE), not 10.
        self.error_bits |= ERROR_REACHABLE;
        if let Some(source) = source {
            // git: `printf_ln("broken link from %7s %s\n              to %7s %s")`
            // — the object type is right-aligned in a 7-char field.
            self.issues.push(FsckIssue::error(format!(
                "broken link from {:>7} {}\n              to {:>7} {}",
                source.object_type.as_str(),
                self.describe_oid(&source.oid),
                link.object_type.as_str(),
                self.describe_oid(&link.oid)
            )));
        }
        self.issues.push(FsckIssue::error(format!(
            "missing {} {}",
            link.object_type.as_str(),
            self.describe_oid(&link.oid)
        )));
    }

    fn describe_oid(&self, oid: &ObjectId) -> String {
        match self.object_names.get(oid) {
            Some(name) => format!("{oid} ({name})"),
            None => oid.to_string(),
        }
    }
}

fn is_tag_ident_msg(msg_id: content::MsgId) -> bool {
    content::is_tag_ident_msg(msg_id)
}

fn reachable_objects<R>(reader: &R, format: ObjectFormat, roots: &[ObjectId]) -> HashSet<ObjectId>
where
    R: ObjectReader,
{
    let mut reachable = HashSet::new();
    let mut pending = VecDeque::new();
    pending.extend(roots.iter().cloned());
    while let Some(oid) = pending.pop_front() {
        if !reachable.insert(oid) {
            continue;
        }
        let Ok(object) = reader.read_object(&oid) else {
            continue;
        };
        for link in object_links_grafted(reader, format, &oid, &object) {
            pending.push_back(link.oid);
        }
    }
    reachable
}

fn unreachable_objects<R>(
    reader: &R,
    format: ObjectFormat,
    roots: &[ObjectId],
    object_ids: &[ObjectId],
) -> Vec<(ObjectId, ObjectType, Vec<ObjectLink>)>
where
    R: ObjectReader,
{
    let reachable = reachable_objects(reader, format, roots);
    let mut unreachable = Vec::new();
    for oid in object_ids {
        if reachable.contains(oid) {
            continue;
        }
        let Ok(object) = reader.read_object(oid) else {
            continue;
        };
        unreachable.push((
            *oid,
            object.object_type,
            object_links_grafted(reader, format, oid, &object),
        ));
    }
    unreachable
}

fn unreachable_notices<R>(
    reader: &R,
    format: ObjectFormat,
    roots: &[ObjectId],
    object_ids: &[ObjectId],
) -> Vec<FsckNotice>
where
    R: ObjectReader,
{
    unreachable_objects(reader, format, roots, object_ids)
        .into_iter()
        .map(|(oid, object_type, _)| FsckNotice {
            message: format!("unreachable {} {}", object_type.as_str(), oid),
        })
        .collect()
}

fn dangling_notices<R>(
    reader: &R,
    format: ObjectFormat,
    roots: &[ObjectId],
    object_ids: &[ObjectId],
) -> Vec<FsckNotice>
where
    R: ObjectReader,
{
    dangling_objects(reader, format, roots, object_ids)
        .into_iter()
        .map(|(oid, object_type, _)| FsckNotice {
            message: format!("dangling {} {}", object_type.as_str(), oid),
        })
        .collect()
}

fn dangling_objects<R>(
    reader: &R,
    format: ObjectFormat,
    roots: &[ObjectId],
    object_ids: &[ObjectId],
) -> Vec<(ObjectId, ObjectType, Vec<ObjectLink>)>
where
    R: ObjectReader,
{
    let unreachable = unreachable_objects(reader, format, roots, object_ids);
    let unreachable_ids = unreachable
        .iter()
        .map(|(oid, _, _)| oid)
        .collect::<HashSet<_>>();
    let referenced_by_unreachable = unreachable
        .iter()
        .flat_map(|(_, _, links)| links.iter())
        .filter(|link| unreachable_ids.contains(&link.oid))
        .map(|link| link.oid)
        .collect::<HashSet<_>>();
    unreachable
        .into_iter()
        .filter(|(oid, _, _)| !referenced_by_unreachable.contains(oid))
        .collect()
}

/// [`object_links`] with the graft seam applied: parent links of a shallow
/// boundary commit are dropped, matching git's graft-aware `parse_commit`.
fn object_links_grafted<R: ObjectReader>(
    reader: &R,
    format: ObjectFormat,
    oid: &ObjectId,
    object: &EncodedObject,
) -> Vec<ObjectLink> {
    let mut links = object_links(format, object);
    if object.object_type == ObjectType::Commit && reader.is_shallow_graft(oid) {
        links.retain(|link| link.object_type != ObjectType::Commit);
    }
    links
}

fn object_links(format: ObjectFormat, object: &EncodedObject) -> Vec<ObjectLink> {
    match object.object_type {
        ObjectType::Commit => Commit::parse_ref(format, &object.body)
            .map(|commit| {
                let mut links = Vec::with_capacity(commit.parents.len() + 1);
                links.push(ObjectLink {
                    object_type: ObjectType::Tree,
                    oid: commit.tree,
                });
                links.extend(commit.parents.into_iter().map(|parent| ObjectLink {
                    object_type: ObjectType::Commit,
                    oid: parent,
                }));
                links
            })
            .unwrap_or_default(),
        ObjectType::Tree => TreeEntries::new(format, &object.body)
            .map(|entry| {
                entry.map(|entry| ObjectLink {
                    object_type: fsck_tree_entry_object_type(entry.mode),
                    oid: entry.oid,
                })
            })
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap_or_default(),
        ObjectType::Tag => Tag::parse_ref(format, &object.body)
            .map(|tag| {
                vec![ObjectLink {
                    object_type: tag.object_type,
                    oid: tag.object,
                }]
            })
            .unwrap_or_default(),
        ObjectType::Blob => Vec::new(),
    }
}

fn fsck_tree_entry_object_type(mode: u32) -> ObjectType {
    match mode {
        0o040000 => ObjectType::Tree,
        0o160000 => ObjectType::Commit,
        _ => ObjectType::Blob,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sley_core::BString;
    use sley_object::{Commit, EncodedObject, ObjectType, Tree, TreeEntry};
    use sley_odb::{ObjectDatabase, ObjectWriter};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingReader<'a> {
        inner: &'a ObjectDatabase,
        reads: AtomicUsize,
    }

    impl ObjectReader for CountingReader<'_> {
        fn read_object(&self, oid: &ObjectId) -> Result<Arc<EncodedObject>> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.inner.read_object(oid)
        }
    }

    fn policy_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sley-fsck-policy-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system time")
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("policy temp dir");
        dir
    }

    #[test]
    fn repository_integrity_distinguishes_valid_and_corrupt_loose_objects() {
        let dir = policy_temp_dir("loose-integrity");
        let format = ObjectFormat::Sha1;
        fs::create_dir_all(dir.join("refs/tags")).expect("refs");
        fs::write(dir.join("HEAD"), b"ref: refs/heads/main\n").expect("HEAD");
        let store = LooseObjectStore::new(dir.join("objects"), format);
        let oid = store
            .write_object(EncodedObject::new(ObjectType::Blob, b"payload\n".to_vec()))
            .expect("write loose object");
        fs::write(dir.join("refs/tags/blob"), format!("{oid}\n")).expect("tag ref");
        let report = check_repository(&dir, format).expect("check valid repository");
        assert!(report.is_ok(), "{report:?}");

        let hex = oid.to_string();
        fs::write(
            dir.join("objects").join(&hex[..2]).join(&hex[2..]),
            b"corrupt",
        )
        .expect("corrupt loose object");
        assert!(!check_repository(&dir, format).is_ok_and(|report| report.is_ok()));
        fs::remove_dir_all(dir).expect("remove fixture");
    }

    #[test]
    fn repository_integrity_checks_reverse_index_mapping_not_its_self_checksum_against_idx() {
        let dir = policy_temp_dir("pack-sidecars");
        let format = ObjectFormat::Sha1;
        let pack_dir = dir.join("objects/pack");
        fs::create_dir_all(&pack_dir).expect("pack directory");
        fs::create_dir_all(dir.join("refs/tags")).expect("refs");
        fs::write(dir.join("HEAD"), b"ref: refs/heads/main\n").expect("HEAD");
        let objects = [
            EncodedObject::new(ObjectType::Blob, b"first\n".to_vec()),
            EncodedObject::new(ObjectType::Blob, b"second\n".to_vec()),
        ];
        let packed = sley_pack::PackFile::write_undeltified(&objects, format).expect("pack");
        let index = PackIndex::parse(&packed.index, format).expect("index");
        let base = pack_dir.join(format!("pack-{}", packed.checksum));
        fs::write(base.with_extension("pack"), &packed.pack).expect("write pack");
        fs::write(base.with_extension("idx"), &packed.index).expect("write index");
        fs::write(
            dir.join("refs/tags/blob"),
            format!("{}\n", index.entries[0].oid),
        )
        .expect("tag ref");
        let mut positions = (0..index.entries.len() as u32).collect::<Vec<_>>();
        positions.sort_by_key(|position| index.entries[*position as usize].offset);
        fs::write(
            base.with_extension("rev"),
            PackReverseIndex::write(format, &positions, &packed.checksum).expect("reverse index"),
        )
        .expect("write reverse index");
        fs::write(
            base.with_extension("mtimes"),
            PackMtimes::write(format, &[1, 2], &packed.checksum).expect("mtimes"),
        )
        .expect("write mtimes");
        let report = check_repository(&dir, format).expect("check valid sidecars");
        assert!(report.is_ok(), "{report:?}");

        positions.swap(0, 1);
        fs::write(
            base.with_extension("rev"),
            PackReverseIndex::write(format, &positions, &packed.checksum).expect("permuted index"),
        )
        .expect("write incorrect mapping with a valid checksum");
        assert!(!check_repository(&dir, format).is_ok_and(|report| report.is_ok()));
        fs::remove_dir_all(dir).expect("remove fixture");
    }

    #[test]
    fn fetch_and_receive_fsck_objects_override_transfer_fallback() {
        let fetch =
            GitConfig::parse(b"[transfer]\n\tfsckObjects = true\n[fetch]\n\tfsckObjects = false\n")
                .expect("fetch config");
        let receive = GitConfig::parse(
            b"[transfer]\n\tfsckObjects = false\n[receive]\n\tfsckObjects = true\n",
        )
        .expect("receive config");
        let base = Path::new(".");
        assert!(
            !FsckPolicy::from_config(
                &fetch,
                FsckConfigKind::Fetch,
                ObjectFormat::Sha1,
                base,
                false,
            )
            .expect("fetch policy")
            .enabled
        );
        assert!(
            FsckPolicy::from_config(
                &receive,
                FsckConfigKind::Receive,
                ObjectFormat::Sha1,
                base,
                false,
            )
            .expect("receive policy")
            .enabled
        );
    }

    #[test]
    fn fsck_policy_distinguishes_unknown_message_id_modes() {
        let standalone =
            GitConfig::parse(b"[fsck]\n\twhatever = ignore\n").expect("standalone config");
        let fetch =
            GitConfig::parse(b"[fetch \"fsck\"]\n\twhatever = error\n").expect("fetch config");
        let receive =
            GitConfig::parse(b"[receive \"fsck\"]\n\twhatever = error\n").expect("receive config");
        let base = Path::new(".");
        assert!(
            FsckPolicy::from_config(
                &standalone,
                FsckConfigKind::Standalone,
                ObjectFormat::Sha1,
                base,
                false,
            )
            .expect_err("standalone unknown id must fail")
            .to_string()
            .contains("Unhandled message id: whatever")
        );
        assert_eq!(
            FsckPolicy::from_config(
                &fetch,
                FsckConfigKind::Fetch,
                ObjectFormat::Sha1,
                base,
                false,
            )
            .expect("fetch policy")
            .diagnostics,
            vec!["warning: Skipping unknown msg id 'whatever'"]
        );
        assert_eq!(
            FsckPolicy::from_config(
                &receive,
                FsckConfigKind::Receive,
                ObjectFormat::Sha1,
                base,
                false,
            )
            .expect("receive policy")
            .diagnostics,
            vec!["warning: skipping unknown msg id 'whatever'"]
        );
    }

    #[test]
    fn fsck_policy_parses_skip_list_comments_and_trailing_text() {
        let base = policy_temp_dir("skip-list");
        let first = ObjectId::from_hex(
            ObjectFormat::Sha1,
            "1111111111111111111111111111111111111111",
        )
        .expect("first oid");
        let second = ObjectId::from_hex(
            ObjectFormat::Sha1,
            "2222222222222222222222222222222222222222",
        )
        .expect("second oid");
        fs::write(
            base.join("SKIP"),
            format!("# comment\n\n  {first} # known bad\n{second}\n"),
        )
        .expect("skip list");
        let config = GitConfig::parse(b"[fsck]\n\tskipList = SKIP\n").expect("config");
        let policy = FsckPolicy::from_config(
            &config,
            FsckConfigKind::Standalone,
            ObjectFormat::Sha1,
            &base,
            false,
        )
        .expect("policy");
        assert_eq!(policy.skip_objects, HashSet::from([first, second]));
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn fatal_fsck_message_cannot_be_demoted() {
        let config = GitConfig::parse(
            b"[receive]\n\tfsckObjects = true\n[receive \"fsck\"]\n\tunterminatedHeader = warn\n",
        )
        .expect("config");
        let error = FsckPolicy::from_config(
            &config,
            FsckConfigKind::Receive,
            ObjectFormat::Sha1,
            Path::new("."),
            false,
        )
        .expect_err("fatal message demotion");
        assert!(
            error
                .to_string()
                .contains("Cannot demote unterminatedheader")
        );
    }

    #[test]
    fn fsck_accepts_connected_commit_graph() {
        let format = ObjectFormat::Sha1;
        let db = ObjectDatabase::new(format);
        let blob = db
            .write_object(EncodedObject::new(ObjectType::Blob, b"payload\n".to_vec()))
            .expect("test operation should succeed");
        let tree = db
            .write_object(EncodedObject::new(
                ObjectType::Tree,
                Tree {
                    entries: vec![TreeEntry {
                        mode: 0o100644,
                        name: BString::from(b"payload.txt"),
                        oid: blob,
                    }],
                }
                .write(),
            ))
            .expect("test operation should succeed");
        let commit = db
            .write_object(EncodedObject::new(
                ObjectType::Commit,
                Commit {
                    tree,
                    parents: Vec::new(),
                    author: b"A <a@example.invalid> 0 +0000".to_vec(),
                    committer: b"A <a@example.invalid> 0 +0000".to_vec(),
                    encoding: None,
                    message: b"ok\n".to_vec(),
                }
                .write(),
            ))
            .expect("test operation should succeed");

        let report = fsck_objects(&db, format, [commit.clone()], [commit]);
        assert!(report.is_ok(), "{report:?}");
    }

    #[test]
    fn fsck_reads_each_object_once_across_deep_shared_history() {
        const COMMIT_COUNT: usize = 20_000;
        let format = ObjectFormat::Sha1;
        let db = ObjectDatabase::new(format);
        let blob = db
            .write_object(EncodedObject::new(ObjectType::Blob, b"shared\n".to_vec()))
            .expect("write shared blob");
        let tree = db
            .write_object(EncodedObject::new(
                ObjectType::Tree,
                Tree {
                    entries: vec![TreeEntry {
                        mode: 0o100644,
                        name: BString::from(b"shared.txt"),
                        oid: blob,
                    }],
                }
                .write(),
            ))
            .expect("write shared tree");
        let mut tip = None;
        for index in 0..COMMIT_COUNT {
            let commit = db
                .write_object(EncodedObject::new(
                    ObjectType::Commit,
                    Commit {
                        tree,
                        parents: tip.into_iter().collect(),
                        author: b"A <a@example.invalid> 0 +0000".to_vec(),
                        committer: b"A <a@example.invalid> 0 +0000".to_vec(),
                        encoding: None,
                        message: format!("commit {index}\n").into_bytes(),
                    }
                    .write(),
                ))
                .expect("write history commit");
            tip = Some(commit);
        }
        let reader = CountingReader {
            inner: &db,
            reads: AtomicUsize::new(0),
        };

        let report = fsck_objects(&reader, format, [tip.expect("history has a tip")], []);

        assert!(report.is_ok(), "{report:?}");
        assert_eq!(
            reader.reads.load(Ordering::Relaxed),
            COMMIT_COUNT + 2,
            "every commit plus the shared tree and blob must be read exactly once"
        );
    }

    #[test]
    fn fsck_walks_deep_tree_and_annotated_tag_chains_without_native_recursion() {
        const TREE_DEPTH: usize = 10_000;
        const TAG_DEPTH: usize = 10_000;
        let format = ObjectFormat::Sha1;
        let db = ObjectDatabase::new(format);
        let blob = db
            .write_object(EncodedObject::new(ObjectType::Blob, b"leaf\n".to_vec()))
            .expect("write leaf blob");

        let mut tree_target = blob;
        for depth in 0..TREE_DEPTH {
            tree_target = db
                .write_object(EncodedObject::new(
                    ObjectType::Tree,
                    Tree {
                        entries: vec![TreeEntry {
                            mode: if depth == 0 { 0o100644 } else { 0o040000 },
                            name: BString::from(format!("entry{depth}").into_bytes()),
                            oid: tree_target,
                        }],
                    }
                    .write(),
                ))
                .expect("write nested tree");
        }

        let mut tag_target = tree_target;
        let mut tag_target_type = ObjectType::Tree;
        for depth in 0..TAG_DEPTH {
            tag_target = db
                .write_object(EncodedObject::new(
                    ObjectType::Tag,
                    Tag {
                        object: tag_target,
                        object_type: tag_target_type,
                        name: format!("tag{depth}").into_bytes(),
                        tagger: Some(b"A <a@example.invalid> 0 +0000".to_vec()),
                        message: b"nested\n".to_vec(),
                        raw_body: None,
                    }
                    .write(),
                ))
                .expect("write nested tag");
            tag_target_type = ObjectType::Tag;
        }

        let reader = CountingReader {
            inner: &db,
            reads: AtomicUsize::new(0),
        };
        let report = fsck_objects(&reader, format, [tag_target], []);

        assert!(report.is_ok(), "{report:?}");
        assert_eq!(
            reader.reads.load(Ordering::Relaxed),
            TREE_DEPTH + TAG_DEPTH + 1,
            "each nested tree/tag and the leaf must be read once"
        );
    }

    #[test]
    fn fsck_tree_continues_after_skipped_gitlink_entries() {
        let format = ObjectFormat::Sha1;
        let db = ObjectDatabase::new(format);
        let missing_gitlink =
            ObjectId::from_hex(format, "1111111111111111111111111111111111111111")
                .expect("gitlink oid");
        let missing_blob = ObjectId::from_hex(format, "2222222222222222222222222222222222222222")
            .expect("blob oid");
        let missing_gitlink_text = missing_gitlink.to_string();
        let tree = db
            .write_object(EncodedObject::new(
                ObjectType::Tree,
                Tree {
                    entries: vec![
                        TreeEntry {
                            mode: 0o160000,
                            name: BString::from(b"!submodule"),
                            oid: missing_gitlink,
                        },
                        TreeEntry {
                            mode: 0o120000,
                            name: BString::from(b".gitignore"),
                            oid: missing_blob,
                        },
                    ],
                }
                .write(),
            ))
            .expect("write tree");

        let report = fsck_objects(&db, format, [tree], [tree]);

        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.message == format!("missing blob {missing_blob}")),
            "the entry after the gitlink must still be checked: {report:?}"
        );
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.message.contains("gitignoreSymlink")),
            "the later security check must still run: {report:?}"
        );
        assert!(
            !report
                .issues
                .iter()
                .any(|issue| issue.message.contains(missing_gitlink_text.as_str())),
            "gitlinks must remain outside this object store's walk: {report:?}"
        );
    }

    #[test]
    fn fsck_reports_missing_tree_link() {
        let format = ObjectFormat::Sha1;
        let db = ObjectDatabase::new(format);
        let missing_tree = ObjectId::from_hex(format, "1111111111111111111111111111111111111111")
            .expect("test operation should succeed");
        let commit = db
            .write_object(EncodedObject::new(
                ObjectType::Commit,
                Commit {
                    tree: missing_tree.clone(),
                    parents: Vec::new(),
                    author: b"A <a@example.invalid> 0 +0000".to_vec(),
                    committer: b"A <a@example.invalid> 0 +0000".to_vec(),
                    encoding: None,
                    message: b"bad\n".to_vec(),
                }
                .write(),
            ))
            .expect("test operation should succeed");

        let report = fsck_objects(&db, format, [commit.clone()], [commit]);
        assert_eq!(report.issues.len(), 2);
        assert!(
            report.issues[0]
                .message
                .contains("broken link from  commit")
        );
        assert_eq!(
            report.issues[1].message,
            format!("missing tree {missing_tree}")
        );
    }

    #[test]
    fn fsck_reports_dangling_tips_without_failing() {
        let format = ObjectFormat::Sha1;
        let db = ObjectDatabase::new(format);
        let blob = db
            .write_object(EncodedObject::new(ObjectType::Blob, b"lost\n".to_vec()))
            .expect("test operation should succeed");

        let report = fsck_objects_with_options(
            &db,
            format,
            [],
            [blob.clone()],
            FsckOptions {
                report_dangling: true,
                report_unreachable: false,
                ..Default::default()
            },
        );

        assert!(report.is_ok(), "{report:?}");
        assert_eq!(
            report.notices,
            vec![FsckNotice {
                message: format!("dangling blob {blob}")
            }]
        );
    }

    #[test]
    fn write_lost_found_recovers_blob_body_and_commit_oid() {
        let format = ObjectFormat::Sha1;
        let db = ObjectDatabase::new(format);
        let standalone_blob = db
            .write_object(EncodedObject::new(
                ObjectType::Blob,
                b"recover me\n".to_vec(),
            ))
            .expect("test operation should succeed");
        let tree = db
            .write_object(EncodedObject::new(
                ObjectType::Tree,
                Tree {
                    entries: Vec::new(),
                }
                .write(),
            ))
            .expect("test operation should succeed");
        let commit = db
            .write_object(EncodedObject::new(
                ObjectType::Commit,
                Commit {
                    tree,
                    parents: Vec::new(),
                    author: b"A <a@example.invalid> 0 +0000".to_vec(),
                    committer: b"A <a@example.invalid> 0 +0000".to_vec(),
                    encoding: None,
                    message: b"lost\n".to_vec(),
                }
                .write(),
            ))
            .expect("test operation should succeed");
        let git_dir = std::env::temp_dir().join(format!(
            "sley-fsck-lost-found-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system time should follow unix epoch")
                .as_nanos()
        ));

        let outcome =
            write_lost_found(&db, format, &git_dir, &[], &[standalone_blob, tree, commit])
                .expect("lost-found write should succeed");

        assert_eq!(outcome.written_paths.len(), 2);
        assert_eq!(
            fs::read(
                git_dir
                    .join("lost-found/other")
                    .join(standalone_blob.to_hex())
            )
            .expect("blob recovery should exist"),
            b"recover me\n"
        );
        assert_eq!(
            fs::read(git_dir.join("lost-found/commit").join(commit.to_hex()))
                .expect("commit recovery should exist"),
            format!("{commit}\n").into_bytes()
        );

        let _ = fs::remove_dir_all(git_dir);
    }

    #[test]
    fn unreachable_tag_referent_is_not_checked_as_a_broken_link() {
        let format = ObjectFormat::Sha1;
        let db = ObjectDatabase::new(format);
        let missing_tag = ObjectId::from_hex(format, "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
            .expect("test operation should succeed");
        let tag = db
            .write_object(EncodedObject::new(
                ObjectType::Tag,
                format!(
                    "object {missing_tag}\n\
type tag\n\
tag valid\n\
tagger T A Gger <tagger@example.com> 1234567890 +0000\n\n"
                )
                .into_bytes(),
            ))
            .expect("test operation should succeed");

        let unreachable = fsck_objects_with_options(
            &db,
            format,
            [],
            [tag],
            FsckOptions {
                report_dangling: true,
                report_unreachable: false,
                ..Default::default()
            },
        );
        assert!(unreachable.is_ok(), "{unreachable:?}");
        assert_eq!(
            unreachable.notices,
            vec![FsckNotice {
                message: format!("dangling tag {tag}")
            }]
        );

        let reachable = fsck_objects_with_options(
            &db,
            format,
            [tag],
            [tag],
            FsckOptions {
                report_dangling: true,
                report_unreachable: false,
                ..Default::default()
            },
        );
        assert!(!reachable.is_ok(), "{reachable:?}");
        assert!(
            reachable
                .issues
                .iter()
                .any(|issue| issue.message == format!("missing tag {missing_tag}")),
            "{reachable:?}"
        );
    }

    #[test]
    fn unreachable_nonfatal_tag_content_error_does_not_fail_fsck() {
        let format = ObjectFormat::Sha1;
        let db = ObjectDatabase::new(format);
        let target = db
            .write_object(EncodedObject::new(ObjectType::Blob, b"x".to_vec()))
            .expect("test operation should succeed");
        let tag = db
            .write_object(EncodedObject::new(
                ObjectType::Tag,
                format!(
                    "object {target}\n\
type blob\n\
tag valid\n\
tagger T A Gger <\n\
 > 0 +0000\n\n"
                )
                .into_bytes(),
            ))
            .expect("test operation should succeed");

        let report = fsck_objects_with_options(
            &db,
            format,
            [],
            [tag],
            FsckOptions {
                report_dangling: true,
                report_unreachable: false,
                ..Default::default()
            },
        );

        assert!(report.is_ok(), "{report:?}");
        assert_eq!(report.exit_code(), 0);
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.message.contains("badEmail:")
                    && issue.severity == IssueSeverity::Warning),
            "{report:?}"
        );
    }

    #[test]
    fn fsck_unreachable_reports_all_unreachable_objects() {
        let format = ObjectFormat::Sha1;
        let db = ObjectDatabase::new(format);
        let blob = db
            .write_object(EncodedObject::new(ObjectType::Blob, b"lost\n".to_vec()))
            .expect("test operation should succeed");
        let tree = db
            .write_object(EncodedObject::new(
                ObjectType::Tree,
                Tree {
                    entries: vec![TreeEntry {
                        mode: 0o100644,
                        name: BString::from(b"lost.txt"),
                        oid: blob.clone(),
                    }],
                }
                .write(),
            ))
            .expect("test operation should succeed");
        let commit = db
            .write_object(EncodedObject::new(
                ObjectType::Commit,
                Commit {
                    tree: tree.clone(),
                    parents: Vec::new(),
                    author: b"A <a@example.invalid> 0 +0000".to_vec(),
                    committer: b"A <a@example.invalid> 0 +0000".to_vec(),
                    encoding: None,
                    message: b"lost\n".to_vec(),
                }
                .write(),
            ))
            .expect("test operation should succeed");

        let dangling = fsck_objects_with_options(
            &db,
            format,
            [],
            [blob.clone(), tree.clone(), commit.clone()],
            FsckOptions {
                report_dangling: true,
                report_unreachable: false,
                ..Default::default()
            },
        );
        assert_eq!(
            dangling.notices,
            vec![FsckNotice {
                message: format!("dangling commit {commit}")
            }]
        );

        let unreachable = fsck_objects_with_options(
            &db,
            format,
            [],
            [blob.clone(), tree.clone(), commit.clone()],
            FsckOptions {
                report_dangling: false,
                report_unreachable: true,
                ..Default::default()
            },
        );
        assert_eq!(
            unreachable.notices,
            vec![
                FsckNotice {
                    message: format!("unreachable blob {blob}")
                },
                FsckNotice {
                    message: format!("unreachable tree {tree}")
                },
                FsckNotice {
                    message: format!("unreachable commit {commit}")
                },
            ]
        );
    }
}
