//! Hold directory descriptors through each operation, including final publication.
use super::*;
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, RenameFlags};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::Component,
};
const FLAGS: OFlags = OFlags::NOFOLLOW
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);
pub(super) struct Dir(File);
fn mode(file: &File, directory: bool, private: bool) -> Result<()> {
    let m = io(file.metadata())?;
    let desired = match (directory, private) {
        (true, true) => 0o700,
        (false, true) => 0o600,
        (true, false) => 0o755,
        (false, false) => 0o644,
    };
    guard(
        m.uid() == rustix::process::geteuid().as_raw()
            && m.mode() & 0o7777 == desired
            && if directory {
                m.is_dir()
            } else {
                m.is_file() && m.nlink() == 1
            },
    )
}
fn open_dir(path: &Path) -> Result<File> {
    let mut fd = io(fs::open(
        if path.is_absolute() { "/" } else { "." },
        FLAGS | OFlags::DIRECTORY,
        Mode::empty(),
    ))?;
    for part in path.components() {
        match part {
            Component::Normal(name) => {
                fd = io(fs::openat(
                    &fd,
                    name,
                    FLAGS | OFlags::DIRECTORY,
                    Mode::empty(),
                ))?
            }
            Component::CurDir | Component::RootDir => {}
            _ => return Err(Error::Invalid),
        }
    }
    Ok(fd.into())
}
fn member(name: &str) -> Result<()> {
    flag(
        !name.is_empty()
            && name != "."
            && name != ".."
            && !name.contains('/')
            && !name.contains(char::from(92))
            && !name.contains('\0'),
    )
}
pub(super) fn read_private(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let parent = path.parent().ok_or(Error::Invalid)?;
    let dir = Dir(open_dir(parent)?);
    mode(&dir.0, true, true)?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(Error::Invalid)?;
    dir.read(name, limit, true)
}
impl Dir {
    pub(super) fn identity(&self) -> Result<Value> {
        mode(&self.0, true, true)?;
        let stat = io(self.0.metadata())?;
        Ok(json!({"device":stat.dev(),"inode":stat.ino()}))
    }
    pub(super) fn open(path: &Path, private: bool) -> Result<Self> {
        let file = open_dir(path)?;
        mode(&file, true, private)?;
        Ok(Self(file))
    }
    pub(super) fn child(&self, name: &str, create: bool, private: bool) -> Result<Self> {
        mode(&self.0, true, true)?;
        member(name)?;
        if create {
            match fs::mkdirat(
                &self.0,
                name,
                Mode::from_raw_mode(if private { 0o700 } else { 0o755 }),
            ) {
                Ok(()) => {
                    let f = self.sub(name)?;
                    io(fs::fchmod(
                        &f.0,
                        Mode::from_raw_mode(if private { 0o700 } else { 0o755 }),
                    ))?;
                    io(f.0.sync_all())?;
                    io(self.0.sync_all())?
                }
                Err(rustix::io::Errno::EXIST) => {}
                Err(_) => return Err(Error::Unavailable),
            }
        }
        let d = self.sub(name)?;
        mode(&d.0, true, private)?;
        Ok(d)
    }
    fn sub(&self, name: &str) -> Result<Self> {
        Ok(Self(
            io(fs::openat(
                &self.0,
                name,
                FLAGS | OFlags::DIRECTORY,
                Mode::empty(),
            ))?
            .into(),
        ))
    }
    pub(super) fn exists(&self, name: &str) -> Result<bool> {
        member(name)?;
        match fs::statat(&self.0, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(rustix::io::Errno::NOENT) => Ok(false),
            Err(_) => Err(Error::Unavailable),
        }
    }
    pub(super) fn names(&self) -> Result<BTreeSet<String>> {
        let mut names = BTreeSet::new();
        for row in io(fs::Dir::read_from(&self.0))? {
            let item = io(row)?;
            let name = io(item.file_name().to_str())?;
            if name != "." && name != ".." {
                member(name)?;
                guard(names.insert(name.to_owned()))?;
            }
        }
        Ok(names)
    }
    pub(super) fn read(&self, name: &str, limit: usize, private: bool) -> Result<Vec<u8>> {
        member(name)?;
        let f: File = io(fs::openat(
            &self.0,
            name,
            FLAGS | OFlags::RDONLY,
            Mode::empty(),
        ))?
        .into();
        mode(&f, false, private)?;
        let len = io(f.metadata())?.len();
        guard(len <= limit as u64)?;
        let mut bytes = Vec::new();
        io(f.take(len + 1).read_to_end(&mut bytes))?;
        guard(bytes.len() as u64 == len)?;
        Ok(bytes)
    }
    pub(super) fn put(&self, name: &str, data: &[u8], private: bool, repair: bool) -> Result<()> {
        member(name)?;
        if self.exists(name)? {
            if !repair {
                return guard(self.read(name, data.len(), private)? == data);
            }
            let st = io(fs::statat(&self.0, name, AtFlags::SYMLINK_NOFOLLOW))?;
            guard(
                FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
                    && st.st_uid == rustix::process::geteuid().as_raw()
                    && st.st_nlink == 1
                    && st.st_mode & 0o7777 == 0o600,
            )?;
        }
        let tmp = format!(".install-{}", random_id());
        let mut f: File = io(fs::openat(
            &self.0,
            tmp.as_str(),
            FLAGS | OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY,
            Mode::from_raw_mode(0o600),
        ))?
        .into();
        let result = (|| {
            io(f.write_all(data))?;
            if !private {
                io(fs::fchmod(&f, Mode::from_raw_mode(0o644)))?;
            }
            io(f.sync_all())?;
            self.rename(&tmp, name, repair)
        })();
        if result.is_err() {
            let _ = fs::unlinkat(&self.0, tmp.as_str(), AtFlags::empty());
        }
        result
    }
    pub(super) fn rename(&self, from: &str, to: &str, replace: bool) -> Result<()> {
        member(from)?;
        member(to)?;
        io(fs::renameat_with(
            &self.0,
            from,
            &self.0,
            to,
            if replace {
                RenameFlags::empty()
            } else {
                RenameFlags::NOREPLACE
            },
        ))?;
        io(self.0.sync_all())
    }
}

impl Dir {
    // Only remove an unpublished stage for the locked identity. Reject unexpected
    // subdirectories and never traverse links supplied by another writer.
    pub(super) fn discard_stage(&self, name: &str) -> Result<()> {
        guard(name.starts_with(".stage-") && is_digest(&name[7..]))?;
        let stage = self.child(name, false, true)?;
        for child in stage.names()? {
            guard(matches!(child.as_str(), "private" | "inspection"))?;
            let sub = stage.child(&child, false, child == "private")?;
            for item in sub.names()? {
                io(fs::unlinkat(&sub.0, item.as_str(), AtFlags::empty()))?;
            }
            io(fs::unlinkat(&stage.0, child.as_str(), AtFlags::REMOVEDIR))?;
        }
        io(fs::unlinkat(&self.0, name, AtFlags::REMOVEDIR))?;
        io(self.0.sync_all())
    }

    // A retry can encounter any prefix of the scoped deletion already durable.
    pub(super) fn reclaim(&self, scope: &str, files: &BTreeMap<String, Vec<u8>>) -> Result<()> {
        if self.exists(scope)? {
            let row = self.child(scope, false, true)?;
            let names = row.names()?;
            for name in &names {
                let expected = files.get(name).ok_or(Error::Invalid)?;
                guard(row.read(name, expected.len(), true)? == *expected)?;
            }
            for name in names {
                io(fs::unlinkat(&row.0, name.as_str(), AtFlags::empty()))?;
            }
            io(row.0.sync_all())?;
            io(fs::unlinkat(&self.0, scope, AtFlags::REMOVEDIR))?;
        }
        io(self.0.sync_all())
    }
}
