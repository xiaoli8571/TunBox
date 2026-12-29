use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::Path;

use windows_sys::Wdk::Storage::FileSystem::{FILE_DIRECTORY_FILE, FILE_OPEN};
use windows_sys::Win32::Foundation::ERROR_NO_MORE_FILES;
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ID_BOTH_DIR_INFO,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FileIdBothDirectoryInfo,
    GetFileInformationByHandleEx, SYNCHRONIZE,
};

use super::{
    Guard, delete_handle, file_info, is_name_surrogate_handle, nt_create_relative, open_dir,
    split_name, verify_plain_directory,
};

pub(in crate::home) fn list_children_with_type(
    dir: &impl AsRawHandle,
) -> io::Result<Vec<(OsString, bool)>> {
    let mut buf = vec![0u64; 1024];
    let buf_bytes = (buf.len() * size_of::<u64>()) as u32;
    let name_offset = std::mem::offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
    let mut entries = Vec::new();
    loop {
        // SAFETY: `dir` is an open directory handle and `buf` is 8-byte aligned for
        // `FILE_ID_BOTH_DIR_INFO` entries up to `buf_bytes`.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                dir.as_raw_handle(),
                FileIdBothDirectoryInfo,
                buf.as_mut_ptr().cast(),
                buf_bytes,
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error().map(|c| c as u32) == Some(ERROR_NO_MORE_FILES) {
                break;
            }
            return Err(err);
        }
        let base_ptr = buf.as_ptr().cast::<u8>();
        let mut offset = 0usize;
        loop {
            // SAFETY: `offset` is aligned and within the buffer filled by the kernel.
            let entry = unsafe { &*(base_ptr.add(offset).cast::<FILE_ID_BOTH_DIR_INFO>()) };
            let utf16_len = (entry.FileNameLength as usize) / size_of::<u16>();
            // SAFETY: kernel wrote `FileNameLength` bytes of UTF-16 at `offset + name_offset`.
            let slice = unsafe {
                std::slice::from_raw_parts(
                    base_ptr.add(offset + name_offset).cast::<u16>(),
                    utf16_len,
                )
            };
            let name = OsString::from_wide(slice);
            if name != "." && name != ".." {
                let is_surrogate = crate::home::win_policy::is_name_surrogate_reparse_tag(
                    entry.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
                    entry.EaSize,
                );
                let is_dir =
                    (entry.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) && !is_surrogate;
                entries.push((name, is_dir));
            }
            if entry.NextEntryOffset == 0 {
                break;
            }
            offset += entry.NextEntryOffset as usize;
        }
    }
    Ok(entries)
}

struct DirFrame {
    handle: OwnedHandle,
    children: Vec<OsString>,
}

fn remove_entry_handle(root: OwnedHandle) -> io::Result<()> {
    let child_access = DELETE | FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    let mut stack: Vec<DirFrame> = Vec::new();
    let mut current = Some(root);
    loop {
        if let Some(handle) = current.take() {
            let info = file_info(&handle)?;
            let is_dir = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
            let is_surrogate = is_name_surrogate_handle(&handle, info.dwFileAttributes)?;
            if !is_dir || is_surrogate {
                delete_handle(handle.as_raw_handle())?;
                continue;
            }
            let children = list_children_with_type(&handle)?
                .into_iter()
                .map(|(name, _)| name)
                .collect();
            stack.push(DirFrame { handle, children });
            continue;
        }
        let Some(top) = stack.last_mut() else {
            return Ok(());
        };
        if let Some(child) = top.children.pop() {
            match nt_create_relative(&top.handle, &child, child_access, FILE_OPEN, 0, None) {
                Ok(child_handle) => current = Some(child_handle),
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        } else {
            let frame = stack.pop().expect("stack is non-empty");
            delete_handle(frame.handle.as_raw_handle())?;
        }
    }
}

pub(in crate::home) fn remove_dir(
    base: &Path,
    names: &[OsString],
    guard: &Guard,
) -> io::Result<()> {
    let (parents, name) = split_name(names)?;
    let parent = open_dir(base, parents, false, false, guard)?;
    let access = DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    let handle = nt_create_relative(&parent, name, access, FILE_OPEN, FILE_DIRECTORY_FILE, None)?;
    verify_plain_directory(&handle)?;
    delete_handle(handle.as_raw_handle())
}

pub(in crate::home) fn remove_dir_all(
    base: &Path,
    names: &[OsString],
    guard: &Guard,
) -> io::Result<()> {
    let (parents, name) = split_name(names)?;
    let parent = match open_dir(base, parents, false, false, guard) {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    let access = DELETE | FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    let target = match nt_create_relative(&parent, name, access, FILE_OPEN, 0, None) {
        Ok(handle) => handle,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    remove_entry_handle(target)
}
