use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::derive::Seed;

pub fn optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

pub fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn stage(parent: &Path, data: &[u8], mode: u32) -> Result<NamedTempFile> {
    let mut file = NamedTempFile::new_in(parent)?;
    file.write_all(data)?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    file.as_file().sync_all()?;
    Ok(file)
}

pub fn write(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let parent = parent_dir(path);
    stage(parent, data, mode)?
        .persist(path)
        .with_context(|| format!("writing {}", path.display()))?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub fn write_seed(path: &Path, seed: &Seed, tmpfs: bool) -> Result<()> {
    let parent = parent_dir(path);
    if tmpfs {
        let existing = parent
            .ancestors()
            .find(|ancestor| ancestor.is_dir())
            .unwrap_or(Path::new("."));
        require_tmpfs(existing)?;
    }
    let check_existing = || {
        ensure!(
            local_seed(path)?.as_ref() == seed.as_ref(),
            "refusing to replace a different seed"
        );
        Ok(())
    };
    match path.symlink_metadata() {
        Ok(_) => return check_existing(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).with_context(|| format!("checking {}", path.display())),
    }
    private_dir(parent)?;
    if tmpfs {
        require_tmpfs(parent)?;
    }
    match stage(parent, seed.as_ref(), 0o400)?.persist_noclobber(path) {
        Ok(_) => {
            File::open(parent)?.sync_all()?;
            Ok(())
        }
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => check_existing(),
        Err(error) => Err(error).with_context(|| format!("writing {}", path.display())),
    }
}

pub fn private_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    Ok(())
}

fn open_private(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("opening private file {}", path.display()))?;
    let metadata = file.metadata()?;
    use std::os::unix::fs::MetadataExt;
    ensure!(
        metadata.is_file()
            && metadata.mode() & 0o077 == 0
            && metadata.uid() == nix::unistd::geteuid().as_raw(),
        "{} must be a regular file owned by the caller without group/other access",
        path.display()
    );
    Ok(file)
}

pub fn read_private(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let mut bytes = Zeroizing::new(Vec::new());
    open_private(path)?.read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub fn local_seed(path: &Path) -> Result<Seed> {
    Seed::read(open_private(path)?)
}

pub fn require_tmpfs(path: &Path) -> Result<()> {
    use nix::sys::statfs::{TMPFS_MAGIC, statfs};
    ensure!(
        statfs(path)?.filesystem_type() == TMPFS_MAGIC,
        "{} must be on tmpfs",
        path.display()
    );
    Ok(())
}
