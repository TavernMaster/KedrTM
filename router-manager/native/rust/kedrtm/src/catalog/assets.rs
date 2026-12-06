use super::index;
use std::io::{self, Write};
use std::path::Path;

pub fn build(root: &Path, output: impl Write) -> io::Result<()> {
    index::build_statistics(root, output)
}
