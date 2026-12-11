use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use nix::{
    errno::Errno,
    fcntl::{OFlag, openat},
    sys::{
        stat::{Mode, mkdirat},
        statfs::{TMPFS_MAGIC, fstatfs},
    },
    unistd::geteuid,
};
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

pub fn private_tempdir() -> tempfile::Builder<'static, 'static> {
    let mut builder = tempfile::Builder::new();
    builder.permissions(fs::Permissions::from_mode(0o700));
    builder
}

pub fn stage(parent: &Path, data: &[u8], mode: u32) -> Result<NamedTempFile> {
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
    let dir = secure_dir(parent_dir(path), true, tmpfs)?;
    let parent = fd_path(&dir);
    let destination = parent.join(path.file_name().context("missing output file name")?);
    let check_existing = || {
        ensure!(
            local_seed(&destination)?.as_ref() == seed.as_ref(),
            "refusing to replace a different seed"
        );
        Ok(())
    };
    match destination.symlink_metadata() {
        Ok(_) => return check_existing(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).with_context(|| format!("checking {}", path.display())),
    }
    match stage(&parent, seed.as_ref(), 0o400)?.persist_noclobber(&destination) {
        Ok(_) => {
            dir.sync_all()?;
            Ok(())
        }
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => check_existing(),
        Err(error) => Err(error).with_context(|| format!("writing {}", path.display())),
    }
}

pub fn write_private(path: &Path, data: &[u8], create_parent: bool, tmpfs: bool) -> Result<()> {
    let dir = secure_dir(parent_dir(path), create_parent, tmpfs)?;
    let parent = fd_path(&dir);
    let destination = parent.join(path.file_name().context("missing output file name")?);
    stage(&parent, data, 0o600)?
        .persist(&destination)
        .with_context(|| format!("writing {}", path.display()))?;
    dir.sync_all()?;
    Ok(())
}

fn fd_path(dir: &File) -> PathBuf {
    // Keep path-based tempfile operations relative to the open Linux directory.
    Path::new("/proc/self/fd").join(dir.as_raw_fd().to_string())
}

pub fn secure_dir(path: &Path, create: bool, tmpfs: bool) -> Result<File> {
    let absolute = std::path::absolute(path)?;
    let mut dir = File::open("/")?;
    // User namespaces can expose the filesystem root's owner under a nonzero UID.
    let root_owner = dir.metadata()?.uid();
    let caller = geteuid().as_raw();
    let mut current = PathBuf::from("/");
    let flags = OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    for component in absolute.components().skip(1) {
        let name = component.as_os_str();
        current.push(name);
        let open = || openat(&dir, name, flags | OFlag::O_PATH, Mode::empty());
        dir = match open() {
            Err(Errno::ENOENT) if create && matches!(component, Component::Normal(_)) => {
                if tmpfs {
                    require_tmpfs(&dir, parent_dir(&current))?;
                }
                match mkdirat(&dir, name, Mode::S_IRWXU) {
                    Ok(()) | Err(Errno::EEXIST) => {}
                    Err(error) => {
                        return Err(error)
                            .with_context(|| format!("creating {}", current.display()));
                    }
                }
                open()
            }
            result => result,
        }
        .with_context(|| format!("opening directory {}", current.display()))?
        .into();
        let metadata = dir.metadata()?;
        ensure!(
            (metadata.uid() == 0 || metadata.uid() == root_owner || metadata.uid() == caller)
                && (metadata.mode() & 0o022 == 0 || metadata.mode() & 0o1000 != 0),
            "directory {} must be trusted by the caller and protected against entry replacement",
            current.display()
        );
    }
    if tmpfs {
        require_tmpfs(&dir, path)?;
    }
    Ok(openat(&dir, ".", flags, Mode::empty())
        .with_context(|| format!("opening directory {}", path.display()))?
        .into())
}

fn open_private(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("opening private file {}", path.display()))?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.mode() & 0o077 == 0 && metadata.uid() == geteuid().as_raw(),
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

fn require_tmpfs(dir: &File, path: &Path) -> Result<()> {
    ensure!(
        fstatfs(dir)?.filesystem_type() == TMPFS_MAGIC,
        "{} must be on tmpfs",
        path.display()
    );
    Ok(())
}
