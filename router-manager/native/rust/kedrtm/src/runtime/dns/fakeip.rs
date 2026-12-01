use crate::transport::profiles::invalid;
use bbolt_rs::{Bolt, BucketApi, BucketRwApi, DbApi, DbRwAPI, TxApi, TxRwRefApi};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Mutex;

const BASE: u32 = u32::from_be_bytes([198, 18, 0, 0]);
const LAST: u32 = u32::from_be_bytes([198, 19, 255, 255]);
const ADDRESS: &[u8] = b"fakeip_address";
const DOMAIN: &[u8] = b"fakeip_domain4";
const METADATA: &[u8] = b"fakeip_metadata";
const CAPACITY: usize = (LAST - BASE - 2) as usize;

pub(in crate::runtime) fn contains(address: IpAddr) -> bool {
    matches!(address.to_canonical(), IpAddr::V4(ip) if (BASE..=LAST).contains(&u32::from(ip)))
}

fn assignable(address: u32) -> bool {
    (BASE + 2..LAST).contains(&address)
}

fn cache_error(error: bbolt_rs::Error) -> io::Error {
    match error {
        bbolt_rs::Error::IO(error) => error,
        error => io::Error::other(error),
    }
}

fn bad_cache() -> bbolt_rs::Error {
    invalid("Invalid contents of the KedrTM FakeIP cache").into()
}

fn address(bytes: &[u8]) -> bbolt_rs::Result<u32> {
    let address = u32::from_be_bytes(bytes.try_into().map_err(|_| bad_cache())?);
    if !assignable(address) {
        return Err(bad_cache());
    }
    Ok(address)
}

fn domain(bytes: &[u8]) -> bbolt_rs::Result<String> {
    let text = std::str::from_utf8(bytes).map_err(|_| bad_cache())?;
    validate_domain(text).map_err(|_| bad_cache())?;
    Ok(text.to_owned())
}

fn validate_domain(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name.len() > 253
        || !name.bytes().all(|byte| byte.is_ascii_graphic())
        || hickory_proto::rr::Name::from_ascii(name).is_err()
    {
        return Err(invalid("Invalid KedrTM FakeIP domain"));
    }
    Ok(())
}

fn metadata(cursor: u32) -> [u8; 18] {
    // Go netip prefixes encode an invalid prefix as 0xff. An invalid address is empty.
    let mut data = [0, 5, 198, 18, 0, 0, 15, 0, 1, 255, 0, 4, 0, 0, 0, 0, 0, 0];
    data[12..16].copy_from_slice(&cursor.to_be_bytes());
    data
}

fn read_metadata(bytes: &[u8]) -> bbolt_rs::Result<u32> {
    let cursor = u32::from_be_bytes(bytes.get(12..16).ok_or_else(bad_cache)?.try_into().unwrap());
    if bytes != metadata(cursor) || cursor != BASE + 1 && !assignable(cursor) {
        return Err(bad_cache());
    }
    Ok(cursor)
}

struct Index {
    cursor: u32,
    reverse: HashMap<u32, String>,
    forward: HashMap<String, u32>,
}

impl Index {
    fn load(db: &impl DbApi) -> io::Result<Self> {
        let mut index = Self {
            cursor: BASE + 1,
            reverse: HashMap::new(),
            forward: HashMap::new(),
        };
        db.view(|tx| {
            if let Some(bucket) = tx.bucket(ADDRESS) {
                for (key, value) in bucket.iter_entries() {
                    if key == METADATA {
                        index.cursor = read_metadata(value)?;
                    } else {
                        index.reverse.insert(address(key)?, domain(value)?);
                    }
                }
            }
            if let Some(bucket) = tx.bucket(DOMAIN) {
                for (key, value) in bucket.iter_entries() {
                    let ip = address(value)?;
                    let name = domain(key)?;
                    if index.reverse.get(&ip) != Some(&name) {
                        return Err(bad_cache());
                    }
                    index.forward.insert(name, ip);
                }
            }
            // Preserve old reverse entries even if an earlier allocator lost their forward entry.
            for (&ip, name) in &index.reverse {
                index.forward.entry(name.to_owned()).or_insert(ip);
            }
            Ok(())
        })
        .map_err(cache_error)?;
        Ok(index)
    }

    fn next(&self) -> u32 {
        fn advance(ip: u32) -> u32 {
            if ip + 1 == LAST { BASE + 2 } else { ip + 1 }
        }
        let mut candidate = advance(self.cursor);
        if self.reverse.len() != CAPACITY {
            while self.reverse.contains_key(&candidate) {
                candidate = advance(candidate);
            }
        }
        candidate
    }
}

enum Storage {
    Writable(Bolt),
    ReadOnly { _lease: Box<dyn Send + Sync> },
}

pub(in crate::runtime) struct Store {
    state: Mutex<(Storage, Index)>,
}

impl Store {
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut options = OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let writable = options
            .clone()
            .write(true)
            .create(true)
            .mode(0o600)
            .open(path);
        let (file, writable) = match writable {
            Ok(file) => (file, true),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ReadOnlyFilesystem | io::ErrorKind::PermissionDenied
                ) =>
            {
                (options.open(path)?, false)
            }
            Err(error) => return Err(error),
        };
        let attrs = file.metadata()?;
        if !attrs.is_file() {
            return Err(invalid("The KedrTM FakeIP cache must be a regular file"));
        }
        // Fail promptly when the outgoing generation still owns the database.
        if writable {
            file.try_lock().map_err(io::Error::from)?;
        } else {
            file.try_lock_shared().map_err(io::Error::from)?;
        }
        file.unlock()?;
        let pinned = format!("/proc/self/fd/{}", file.as_raw_fd());
        let (storage, index) = if writable {
            let db = Bolt::open(pinned).map_err(cache_error)?;
            let index = Index::load(&db)?;
            if attrs.len() == 0 {
                file.sync_all()?;
                File::open(path.parent().unwrap_or(Path::new("/")))?.sync_all()?;
            }
            (Storage::Writable(db), index)
        } else {
            let db = Bolt::open_ro(pinned).map_err(cache_error)?;
            let index = Index::load(&db)?;
            (
                Storage::ReadOnly {
                    _lease: Box::new(db),
                },
                index,
            )
        };
        Ok(Self {
            state: Mutex::new((storage, index)),
        })
    }

    pub fn resolve(&self, ip: IpAddr) -> io::Result<String> {
        let IpAddr::V4(ip) = ip.to_canonical() else {
            return Err(invalid("Invalid FakeIP address"));
        };
        self.state
            .lock()
            .unwrap()
            .1
            .reverse
            .get(&u32::from(ip))
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Unknown KedrTM FakeIP lease"))
    }

    pub fn assign(&self, name: &str) -> io::Result<Ipv4Addr> {
        validate_domain(name)?;
        let mut state = self.state.lock().unwrap();
        let (storage, index) = &mut *state;
        if let Some(&ip) = index.forward.get(name) {
            return Ok(ip.into());
        }
        let Storage::Writable(db) = storage else {
            return Err(io::Error::new(
                io::ErrorKind::ReadOnlyFilesystem,
                "Read-only FakeIP cache",
            ));
        };
        let ip = index.next();
        let raw_ip = ip.to_be_bytes();
        let old = index
            .reverse
            .get(&ip)
            .filter(|&old| index.forward.get(old) == Some(&ip));
        // The legacy kernel and rollback tooling use these same two buckets and cursor.
        db.update(|mut tx| {
            let mut addresses = tx.create_bucket_if_not_exists(ADDRESS)?;
            addresses.put(raw_ip, name)?;
            addresses.put(METADATA, metadata(ip))?;
            let mut domains = tx.create_bucket_if_not_exists(DOMAIN)?;
            if let Some(old) = old {
                domains.delete(old)?;
            }
            domains.put(name, raw_ip)
        })
        .map_err(cache_error)?;
        if let Some(old) = old {
            index.forward.remove(old);
        }
        index.reverse.insert(ip, name.to_owned());
        index.forward.insert(name.to_owned(), ip);
        index.cursor = ip;
        Ok(ip.into())
    }
}
