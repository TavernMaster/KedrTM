use super::*;
use std::os::unix::fs::MetadataExt;

const ROOT: &str = "kedrtm-openwrt-lab-1234abcd";

struct Fixture {
    base: tempfile::TempDir,
    source: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let base = tempfile::tempdir().unwrap();
        let source = base.path().join(ROOT);
        fs::create_dir(&source).unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o700)).unwrap();
        let data = source.join("data");
        fs::write(&data, b"snapshot\0".repeat(3000)).unwrap();
        fs::set_permissions(&data, fs::Permissions::from_mode(0o640)).unwrap();
        fs::hard_link(&data, source.join("hardlink")).unwrap();
        let time = FileTime::from_unix_time(1_234_567_890, 123_456_789);
        set_symlink_file_times(&data, time, time).unwrap();
        symlink("./data", source.join("relative")).unwrap();
        symlink(
            format!("/etc//{}", "fixture".repeat(20)),
            source.join("absolute"),
        )
        .unwrap();
        fs::create_dir(source.join("directory")).unwrap();
        fs::write(source.join("directory/nested"), "Стенд\n").unwrap();
        Self { base, source }
    }

    fn inventory(&self) -> Inventory {
        inventory::walk(self.base.path(), std::slice::from_ref(&self.source)).unwrap()
    }

    fn archive(
        &self,
        limit: u64,
        referenced: impl FnMut(&[PathBuf]) -> io::Result<BTreeSet<PathBuf>>,
    ) -> io::Result<Value> {
        archive(
            std::slice::from_ref(&self.source),
            self.base.path(),
            limit,
            referenced,
        )
    }

    fn has_archive(&self) -> bool {
        self.base.path().read_dir().unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("kedrtm-qa-archive-")
        })
    }
}

fn unreferenced(_: &[PathBuf]) -> io::Result<BTreeSet<PathBuf>> {
    Ok(BTreeSet::new())
}

#[test]
fn restores_hardlinks_literal_symlinks_and_nanosecond_mtimes() {
    let fixture = Fixture::new();
    let before = fixture.inventory();
    let result = fixture.archive(512 << 10, unreferenced).unwrap();
    assert_eq!(result["verified"], true);
    assert!(!fixture.source.exists());
    let path = Path::new(result["archive"].as_str().unwrap());
    assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
    assert_eq!(
        path.parent().unwrap().metadata().unwrap().mode() & 0o777,
        0o700
    );
    verify(path, &before, None).unwrap();
    restore(path, fixture.base.path()).unwrap();
    assert!(restore(path, fixture.base.path()).is_err());
    let after = fixture.inventory();
    for (name, record) in before {
        let current = &after[&name];
        assert_eq!(current.contents, record.contents, "{name}");
        assert_eq!(
            (current.mode, current.uid, current.gid, current.mtime_ns),
            (record.mode, record.uid, record.gid, record.mtime_ns),
            "{name}"
        );
    }
    assert_eq!(
        after[&format!("{ROOT}/data")].inode,
        after[&format!("{ROOT}/hardlink")].inode
    );
}

#[test]
fn preserves_originals_when_compression_exceeds_budget() {
    let fixture = Fixture::new();
    let before = fixture.inventory();
    assert!(fixture.archive(64, unreferenced).is_err());
    assert_eq!(before, fixture.inventory());
    assert!(!fixture.has_archive());
}

#[test]
fn preserves_originals_when_a_reference_appears() {
    let fixture = Fixture::new();
    let before = fixture.inventory();
    let mut calls = 0;
    assert!(
        fixture
            .archive(512 << 10, |paths| {
                calls += 1;
                Ok(if calls == 1 {
                    BTreeSet::new()
                } else {
                    paths.iter().cloned().collect()
                })
            })
            .is_err()
    );
    assert_eq!(calls, 2);
    assert_eq!(before, fixture.inventory());
    assert!(!fixture.has_archive());
}

#[test]
fn preserves_originals_when_a_file_changes() {
    let fixture = Fixture::new();
    let mut calls = 0;
    assert!(
        fixture
            .archive(512 << 10, |_| {
                calls += 1;
                if calls == 2 {
                    fs::write(fixture.source.join("data"), b"new data")?;
                }
                Ok(BTreeSet::new())
            })
            .is_err()
    );
    assert_eq!(calls, 2);
    assert_eq!(fs::read(fixture.source.join("data")).unwrap(), b"new data");
    assert!(fixture.source.join("relative").is_symlink());
    assert!(!fixture.has_archive());
}

#[test]
fn rejects_symlink_and_outside_roots() {
    let fixture = Fixture::new();
    let base = fixture.base.path();
    let other = base.join("dns-repair");
    fs::create_dir(&other).unwrap();
    let alias = base.join("kedrtm-openwrt-lab-abcdefgh");
    symlink(&other, &alias).unwrap();
    for path in [other.clone(), alias] {
        assert!(archive(&[path], base, 512 << 10, unreferenced).is_err());
    }
    assert!(other.is_dir());
    assert!(!fixture.has_archive());
}

#[test]
fn finds_references_from_config_and_process_links() {
    let fixture = Fixture::new();
    let base = fixture.base.path();
    let config = base.join("config");
    fs::create_dir(&config).unwrap();
    fs::write(
        config.join("settings"),
        fixture.source.join("data").as_os_str().as_bytes(),
    )
    .unwrap();
    let procfs = base.join("proc");
    let process = procfs.join("123");
    fs::create_dir_all(process.join("fd")).unwrap();
    fs::write(process.join("cmdline"), b"fixture\0").unwrap();
    fs::write(process.join("maps"), b"").unwrap();
    symlink(&fixture.source, process.join("cwd")).unwrap();
    for persistent in [&[][..], &[config.as_path()][..]] {
        assert_eq!(
            inventory::references_from(std::slice::from_ref(&fixture.source), &procfs, persistent)
                .unwrap(),
            BTreeSet::from([fixture.source.clone()])
        );
    }
    fs::remove_file(process.join("cwd")).unwrap();
    assert_eq!(
        inventory::references_from(std::slice::from_ref(&fixture.source), &procfs, &[&config])
            .unwrap(),
        BTreeSet::from([fixture.source.clone()])
    );
}

#[test]
fn rejects_corrupt_archives_before_publishing_a_root() {
    let fixture = Fixture::new();
    let result = fixture.archive(512 << 10, unreferenced).unwrap();
    let path = Path::new(result["archive"].as_str().unwrap());
    let mut data = fs::read(path).unwrap();
    data.truncate(data.len() - 12);
    fs::write(path, data).unwrap();
    assert!(restore(path, fixture.base.path()).is_err());
    assert!(!fixture.source.exists());
}

#[test]
fn restores_older_manifests_without_version_inode_or_size() {
    let fixture = Fixture::new();
    let result = fixture.archive(512 << 10, unreferenced).unwrap();
    let path = Path::new(result["archive"].as_str().unwrap());
    let manifest = path.with_file_name(MANIFEST);
    let mut data: Value = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    data.as_object_mut().unwrap().remove("version");
    for record in data["files"].as_object_mut().unwrap().values_mut() {
        let record = record.as_object_mut().unwrap();
        record.remove("inode");
        record.remove("size");
    }
    fs::write(&manifest, serde_json::to_vec(&data).unwrap()).unwrap();
    restore(path, fixture.base.path()).unwrap();
    assert_eq!(
        fs::read(fixture.source.join("data")).unwrap(),
        b"snapshot\0".repeat(3000)
    );
}
