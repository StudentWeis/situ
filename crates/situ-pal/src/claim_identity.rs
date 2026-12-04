//! Read a denied child's file ID without opening it. Use the same directory handle for
//! the volume and the directory entries so both parts of the identity refer to one volume.
use std::{
    fs::File,
    io,
    mem::offset_of,
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle},
    path::Path,
};
use windows_sys::Win32::Storage::FileSystem::*;

#[repr(align(8))]
struct Buffer([u8; 16384]);

impl Buffer {
    #[allow(unsafe_code)]
    fn query(&mut self, directory: &File, class: FILE_INFO_BY_HANDLE_CLASS) -> io::Result<()> {
        // SAFETY: the handle is live and the aligned output buffer is writable for the supplied size.
        if unsafe {
            GetFileInformationByHandleEx(
                directory.as_raw_handle(),
                class,
                self.0.as_mut_ptr().cast(),
                self.0.len() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

fn invalid() -> io::Error {
    io::Error::other("E_TARGET_IDENTITY")
}

fn field<const N: usize>(record: &[u8], offset: usize) -> io::Result<[u8; N]> {
    record
        .get(offset..offset + N)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(invalid)
}

pub(super) fn from_parent(path: &Path) -> io::Result<(u64, u128)> {
    let name: Vec<u8> = path
        .file_name()
        .ok_or_else(invalid)?
        .encode_wide()
        .flat_map(u16::to_le_bytes)
        .collect();
    let directory = File::options()
        .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path.parent().ok_or_else(invalid)?)?;
    let mut buf = Buffer([0; 16384]);
    buf.query(&directory, FileIdInfo)?;
    let volume = u64::from_le_bytes(field(&buf.0, offset_of!(FILE_ID_INFO, VolumeSerialNumber))?);
    loop {
        buf.query(&directory, FileIdExtdDirectoryInfo)?;
        let mut entries = &buf.0[..];
        loop {
            type Entry = FILE_ID_EXTD_DIR_INFO;
            let next =
                u32::from_le_bytes(field(entries, offset_of!(Entry, NextEntryOffset))?) as usize;
            let record = if next == 0 {
                entries
            } else {
                entries.get(..next).ok_or_else(invalid)?
            };
            let len =
                u32::from_le_bytes(field(record, offset_of!(Entry, FileNameLength))?) as usize;
            let start = offset_of!(Entry, FileName);
            // Require the exact long name; do not guess case folding or expand short-name aliases.
            if record
                .get(start..)
                .and_then(|s| s.get(..len))
                .ok_or_else(invalid)?
                == name
            {
                let attrs = u32::from_le_bytes(field(record, offset_of!(Entry, FileAttributes))?);
                let id = u128::from_le_bytes(field(record, offset_of!(Entry, FileId))?);
                if attrs
                    & (FILE_ATTRIBUTE_DIRECTORY
                        | FILE_ATTRIBUTE_REPARSE_POINT
                        | FILE_ATTRIBUTE_DEVICE)
                    != 0
                    || id == 0
                {
                    return Err(invalid());
                }
                return Ok((volume, id));
            }
            if next == 0 {
                break;
            }
            entries = &entries[next..];
        }
    }
}
