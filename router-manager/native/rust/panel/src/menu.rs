use crate::invalid;
use serde_json::{Value, json};
use std::fs::{self, File, FileTimes, Metadata};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tempfile::{Builder, NamedTempFile};

const HIDDEN: &[&str] = &[
    "acme",
    "antiblock",
    "apinger",
    "aria2",
    "banip",
    "podkop",
    "router-panel",
];
const LIMIT: u64 = 2 << 20;
const KEDRTM: &str = "admin/services/KedrTM";
const CONNECTIONS: &str = "admin/services/connections";

struct Change {
    path: PathBuf,
    original: Vec<u8>,
    attributes: Metadata,
    next: NamedTempFile,
}

pub fn run(args: &[&str], mut output: impl Write) -> io::Result<()> {
    let (directory, backup_root) = match args {
        [] => (Path::new("/usr/share/luci/menu.d"), Path::new("/root")),
        [directory, backup_root] => (Path::new(directory), Path::new(backup_root)),
        _ => return Err(invalid("Usage: menu-policy [MENU_DIRECTORY BACKUP_ROOT]")),
    };
    let report = apply(directory, backup_root)?;
    serde_json::to_writer(&mut output, &report)?;
    output.write_all(b"\n")
}

fn apply(directory: &Path, backup_root: &Path) -> io::Result<Value> {
    let guard = File::open(directory)?;
    guard.try_lock().map_err(io::Error::from)?;
    let mut changes = Vec::new();
    for name in HIDDEN {
        let path = directory.join(format!("luci-app-{name}.json"));
        let attributes = match fs::metadata(&path) {
            Ok(attributes) if attributes.is_file() => attributes,
            Ok(_) => continue,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let original = read(&path)?;
        let mut data: Value = serde_json::from_slice(&original)?;
        if update(name, &mut data)? {
            let mut next = Builder::new()
                .prefix(".kedrtm-menu-")
                .tempfile_in(directory)?;
            serde_json::to_writer_pretty(next.as_file_mut(), &data)?;
            next.write_all(b"\n")?;
            next.as_file().set_permissions(attributes.permissions())?;
            next.as_file().sync_all()?;
            changes.push(Change {
                path,
                original,
                attributes,
                next,
            });
        }
    }
    if changes.is_empty() {
        return Ok(json!({"changed":0}));
    }
    let mut backup_builder = Builder::new();
    backup_builder.prefix("kedrtm-menu-backup-");
    #[cfg(unix)]
    backup_builder.permissions(fs::Permissions::from_mode(0o700));
    let backup = backup_builder.tempdir_in(backup_root)?;
    for change in &changes {
        let name = change
            .path
            .file_name()
            .ok_or_else(|| invalid("Missing LuCI menu file name"))?;
        let mut copy = File::create(backup.path().join(name))?;
        copy.write_all(&change.original)?;
        copy.set_permissions(change.attributes.permissions())?;
        copy.set_times(
            FileTimes::new()
                .set_accessed(change.attributes.accessed()?)
                .set_modified(change.attributes.modified()?),
        )?;
        copy.sync_all()?;
        if change.original != read(&change.path)? {
            return Err(invalid("LuCI menu changed while preparing backup"));
        }
    }
    let backup = backup.keep();
    let count = changes.len();
    let mut published = Vec::<PathBuf>::new();
    for change in changes {
        if let Err(error) = change.next.persist(&change.path) {
            for path in published.into_iter().rev() {
                if let Err(rollback) = restore(directory, &backup, &path) {
                    return Err(io::Error::other(format!(
                        "LuCI menu update and restore failed ({error}, {rollback}). Backup: {}",
                        backup.display()
                    )));
                }
            }
            return Err(error.into());
        }
        published.push(change.path);
    }
    Ok(json!({"changed":count,"backup":backup}))
}

fn restore(directory: &Path, backup: &Path, path: &Path) -> io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| invalid("Missing LuCI menu file name"))?;
    let next = Builder::new()
        .prefix(".kedrtm-menu-")
        .tempfile_in(directory)?;
    fs::copy(backup.join(name), next.path())?;
    next.as_file().sync_all()?;
    next.persist(path)?;
    Ok(())
}

fn read(path: &Path) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?.take(LIMIT + 1).read_to_end(&mut data)?;
    if data.len() as u64 > LIMIT {
        return Err(invalid("LuCI menu file is too large"));
    }
    Ok(data)
}

fn update(name: &str, data: &mut Value) -> io::Result<bool> {
    let nodes = data
        .as_object_mut()
        .ok_or_else(|| invalid("Invalid LuCI menu object"))?;
    if name != "router-panel" {
        let node = nodes
            .get_mut(&format!("admin/services/{name}"))
            .and_then(Value::as_object_mut);
        return Ok(node.and_then(|node| node.remove("title")).is_some());
    }
    let old = nodes.remove(CONNECTIONS);
    let renamed = old.is_some();
    if let Some(old) = old {
        if nodes.get(KEDRTM).is_some_and(|current| *current != old) {
            return Err(invalid("Conflicting KedrTM menu entries"));
        }
        nodes.insert(KEDRTM.into(), old);
    }
    let Some(node) = nodes.get_mut(KEDRTM) else {
        return Ok(false);
    };
    let node = node
        .as_object_mut()
        .ok_or_else(|| invalid("Invalid KedrTM menu entry"))?;
    if !renamed && node.get("title").is_some_and(|title| title == "KedrTM") {
        return Ok(false);
    }
    node.insert("title".into(), json!("KedrTM"));
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renames_menu_without_removing_actions_and_saves_originals() {
        let work = tempfile::tempdir().unwrap();
        let menus = work.path().join("menus");
        fs::create_dir(&menus).unwrap();
        let panel = menus.join("luci-app-router-panel.json");
        let hidden = menus.join("luci-app-podkop.json");
        let action = json!({"type":"view","path":"routerpanel/dashboard"});
        let first = json!({(CONNECTIONS):{"title":"Старая панель","action":action}});
        let second = json!({"admin/services/podkop":{"title":"Podkop","action":action}});
        fs::write(&panel, first.to_string()).unwrap();
        fs::write(&hidden, second.to_string()).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&panel, fs::Permissions::from_mode(0o640)).unwrap();
        let result = apply(&menus, work.path()).unwrap();
        assert_eq!(result["changed"], 2);
        let backups = Path::new(result["backup"].as_str().unwrap());
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(backups).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::read_to_string(backups.join("luci-app-router-panel.json")).unwrap(),
            first.to_string()
        );
        assert_eq!(
            fs::read_to_string(backups.join("luci-app-podkop.json")).unwrap(),
            second.to_string()
        );
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&panel).unwrap().permissions().mode() & 0o777,
            0o640
        );
        let current: Value = serde_json::from_slice(&fs::read(panel).unwrap()).unwrap();
        assert_eq!(
            current,
            json!({(KEDRTM):{"title":"KedrTM","action":action}})
        );
        let pruned: Value = serde_json::from_slice(&fs::read(hidden).unwrap()).unwrap();
        assert_eq!(pruned, json!({"admin/services/podkop":{"action":action}}));
        assert_eq!(apply(&menus, work.path()).unwrap(), json!({"changed":0}));
    }

    #[test]
    fn rejects_conflicting_entries_before_publishing_any_menu() {
        let work = tempfile::tempdir().unwrap();
        let menus = work.path().join("menus");
        fs::create_dir(&menus).unwrap();
        let hidden = menus.join("luci-app-acme.json");
        let first = json!({"admin/services/acme":{"title":"ACME","action":{"type":"view"}}});
        fs::write(&hidden, first.to_string()).unwrap();
        fs::write(
            menus.join("luci-app-router-panel.json"),
            json!({
                (CONNECTIONS):{"title":"Old"},
                (KEDRTM):{"title":"New"}
            })
            .to_string(),
        )
        .unwrap();
        assert!(apply(&menus, work.path()).is_err());
        assert_eq!(fs::read_to_string(hidden).unwrap(), first.to_string());
        assert_eq!(fs::read_dir(work.path()).unwrap().count(), 1);
    }
}
