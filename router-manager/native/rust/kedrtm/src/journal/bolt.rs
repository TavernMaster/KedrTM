use crate::{policy, transport::profiles::invalid};
use std::fs::File;
use std::io;
use std::path::Path;

const SNAPSHOT_LIMIT: u64 = 32 << 20;
const PAGE_HEADER: usize = 16;
const ELEM_SIZE: usize = 16;
const BOLT_MAGIC: u32 = 0xed0cdaed;
const BOLT_VERSION: u32 = 2;
const BUCKET: u32 = 1;
const BRANCH: u16 = 1;
const LEAF: u16 = 2;
const META: u16 = 4;

pub(super) fn snapshot(path: &Path) -> io::Result<Vec<u8>> {
    // The old core holds the Bolt writer lock. Read a bounded copy without
    // opening a Bolt transaction or changing the permissions/file contents.
    let file = File::open(path)?;
    let before = file.metadata()?;
    if !before.is_file() || before.len() > SNAPSHOT_LIMIT {
        return Err(invalid("Invalid or oversized Bolt cache"));
    }
    let raw = policy::read_bounded(&file, SNAPSHOT_LIMIT)?;
    let after = file.metadata()?;
    if after.len() != raw.len() as u64
        || before.len() != after.len()
        || before.modified()? != after.modified()?
    {
        return Err(invalid("Bolt cache changed during snapshot"));
    }
    Ok(raw)
}

#[derive(Clone, Copy)]
enum Bucket<'a> {
    Page(usize),
    Inline(&'a [u8]),
}

pub(super) struct Cache<'a> {
    data: &'a [u8],
    page_size: usize,
    root: Bucket<'a>,
    end_page: usize,
}

impl<'a> Cache<'a> {
    pub fn read(data: &'a [u8], id: &str) -> Option<Self> {
        let page_size = usize::try_from(le32(data, 24)?).ok()?;
        if !(1024..=65536).contains(&page_size) || !page_size.is_power_of_two() {
            return None;
        }
        let (root, end_page, _) = [0, page_size]
            .into_iter()
            .filter_map(|start| Self::metadata(data.get(start..start + page_size)?, page_size))
            .max_by_key(|&(_, _, transaction)| transaction)?;
        if root < 2 || root >= end_page || end_page > data.len() / page_size {
            return None;
        }
        let mut cache = Self {
            data,
            page_size,
            root: Bucket::Page(root),
            end_page,
        };
        if !id.is_empty() {
            let mut key = Vec::with_capacity(id.len() + 1);
            key.push(0);
            key.extend_from_slice(id.as_bytes());
            cache.root = cache.child(cache.root, &key)?;
        }
        cache.root = cache.child(cache.root, b"rule_set")?;
        Some(cache)
    }

    pub fn content(&self, tag: &str) -> Option<&'a [u8]> {
        let (kind, bytes) = self.find(self.root, tag.as_bytes())?;
        if kind != 0 {
            return None;
        }
        let [1, encoded @ ..] = bytes else {
            return None;
        };
        // The v1 record starts with its content length, then content and
        // a timestamp/ETag. The compiler only needs the content prefix.
        let mut length = 0_u64;
        for (index, &byte) in encoded.iter().take(10).enumerate() {
            if index == 9 && byte > 1 {
                break;
            }
            length |= u64::from(byte & 0x7f) << (index * 7);
            if byte < 0x80 {
                let start = index + 1;
                let end = start.checked_add(usize::try_from(length).ok()?)?;
                return encoded.get(start..end);
            }
        }
        None
    }

    fn metadata(data: &[u8], page_size: usize) -> Option<(usize, usize, u64)> {
        let meta = data.get(PAGE_HEADER..)?;
        if le16(data, 8)? != META
            || le32(meta, 0)? != BOLT_MAGIC
            || le32(meta, 4)? != BOLT_VERSION
            || le32(meta, 8)? as usize != page_size
        {
            return None;
        }
        let checksum = meta
            .get(..56)?
            .iter()
            .fold(0xcbf29ce484222325_u64, |hash, &byte| {
                (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
            });
        if le64(meta, 56)? != checksum {
            return None;
        }
        Some((page_id(meta, 16)?, page_id(meta, 40)?, le64(meta, 48)?))
    }

    fn child(&self, parent: Bucket<'a>, name: &[u8]) -> Option<Bucket<'a>> {
        let (flags, data) = self.find(parent, name)?;
        if flags != BUCKET {
            return None;
        }
        match page_id(data, 0)? {
            0 => Some(Bucket::Inline(data.get(16..)?)),
            id => Some(Bucket::Page(id)),
        }
    }

    fn page(&self, bucket: Bucket<'a>) -> Option<&'a [u8]> {
        match bucket {
            Bucket::Inline(data) if le16(data, 8)? == LEAF => Some(data),
            Bucket::Inline(_) => None,
            Bucket::Page(id) => {
                if !(2..self.end_page).contains(&id) {
                    return None;
                }
                let start = id * self.page_size;
                let data = self.data.get(start..)?;
                if page_id(data, 0)? != id {
                    return None;
                }
                let overflow = le32(data, 12)? as usize;
                if overflow >= self.end_page - id {
                    return None;
                }
                data.get(..(overflow + 1) * self.page_size)
            }
        }
    }

    fn find(&self, mut bucket: Bucket<'a>, key: &[u8]) -> Option<(u32, &'a [u8])> {
        for _ in 0..64 {
            let page = self.page(bucket)?;
            let count = usize::from(le16(page, 10)?);
            let headers_end = PAGE_HEADER + count * ELEM_SIZE;
            let entries = page.get(PAGE_HEADER..headers_end)?.chunks_exact(ELEM_SIZE);
            match le16(page, 8)? {
                BRANCH => {
                    let mut floor = None;
                    for (index, entry) in entries.enumerate() {
                        let offset = PAGE_HEADER + index * ELEM_SIZE;
                        if field(page, offset, le32(entry, 0)?, le32(entry, 4)?, headers_end)? > key
                        {
                            break;
                        }
                        floor = Some(page_id(entry, 8)?);
                    }
                    bucket = Bucket::Page(floor?);
                }
                LEAF => {
                    for (index, entry) in entries.enumerate() {
                        let offset = PAGE_HEADER + index * ELEM_SIZE;
                        let pos = le32(entry, 4)?;
                        let name_length = le32(entry, 8)?;
                        let name = field(page, offset, pos, name_length, headers_end)?;
                        if name == key {
                            let value = field(
                                page,
                                offset,
                                pos.checked_add(name_length)?,
                                le32(entry, 12)?,
                                headers_end,
                            )?;
                            return Some((le32(entry, 0)?, value));
                        }
                        if name > key {
                            break;
                        }
                    }
                    return None;
                }
                _ => return None,
            }
        }
        None
    }
}

fn field(page: &[u8], base: usize, offset: u32, length: u32, minimum: usize) -> Option<&[u8]> {
    let start = base.checked_add(offset as usize)?;
    if start < minimum {
        return None;
    }
    page.get(start..start.checked_add(length as usize)?)
}

fn page_id(data: &[u8], offset: usize) -> Option<usize> {
    usize::try_from(le64(data, offset)?).ok()
}

fn le16(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn le32(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn le64(data: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        data.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bbolt_rs::{Bolt, BucketRwApi, DbRwAPI, TxRwRefApi};

    #[test]
    fn reads_inline_records_and_rejects_damaged_metadata() {
        let work = tempfile::tempdir().unwrap();
        let path = work.path().join("cache.db");
        let mut db = Bolt::open(&path).unwrap();
        db.update(|mut tx| {
            let mut rules = tx.create_bucket(b"rule_set")?;
            rules.put("rule", b"\x01\x03SRS")?;
            rules.put("truncated", b"\x01\x10SRS")?;
            rules.put("unknown-version", b"\x02\x03SRS")?;
            Ok(())
        })
        .unwrap();
        let mut data = snapshot(&path).unwrap();
        let cache = Cache::read(&data, "").unwrap();
        assert!(matches!(cache.root, Bucket::Inline(_)));
        assert_eq!(cache.content("rule"), Some(b"SRS".as_slice()));
        assert_eq!(cache.content("truncated"), None);
        assert_eq!(cache.content("unknown-version"), None);
        assert!(Cache::read(&data, "different-namespace").is_none());
        let page_size = cache.page_size;
        data[PAGE_HEADER + 56] ^= 1;
        data[page_size + PAGE_HEADER + 56] ^= 1;
        assert!(Cache::read(&data, "").is_none());
    }
}
