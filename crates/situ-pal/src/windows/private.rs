use std::{
    fs::File,
    io,
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use winapi::um::{
    winbase::{FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT},
    winnt::{FILE_ATTRIBUTE_REPARSE_POINT, FILE_READ_ATTRIBUTES, READ_CONTROL},
};
use windows_permissions::{
    constants::{
        AccessRights, AceFlags, AceType, SeObjectType::SE_FILE_OBJECT, SecurityInformation,
    },
    utilities::current_process_sid,
    wrappers,
};

pub fn is_private(path: &Path) -> io::Result<bool> {
    // Pin the entry. Check its type and ACL through the same non-following handle.
    let file = File::options()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Ok(false);
    }
    let sd = wrappers::GetSecurityInfo(
        &file,
        SE_FILE_OBJECT,
        SecurityInformation::Owner | SecurityInformation::Dacl,
    )?;
    let approved = [
        current_process_sid()?,
        "S-1-5-18".parse()?,
        "S-1-5-32-544".parse()?,
    ];
    let Some(owner) = wrappers::GetSecurityDescriptorOwner(&sd)? else {
        return Ok(false);
    };
    if !approved.iter().any(|id| **id == *owner) {
        return Ok(false);
    }

    // The safe bindings expose the DACL control flags via Win32's SDDL conversion.
    // Require a protected, nonempty list of plain allow ACEs before asking the
    // bindings for a typed ACL: a present-but-NULL DACL is not an ACL reference.
    let dacl = wrappers::ConvertSecurityDescriptorToStringSecurityDescriptor(
        &sd,
        SecurityInformation::Dacl,
    )?;
    let Some((flags, entries)) = dacl.to_str().and_then(|s| s.split_once('(')) else {
        return Ok(false);
    };
    if !flags.starts_with("D:P") || !entries.split('(').all(|ace| ace.starts_with("A;")) {
        return Ok(false);
    }
    let Some(acl) = wrappers::GetSecurityDescriptorDacl(&sd)? else {
        return Ok(false);
    };
    let mut rights = [AccessRights::empty(); 3];
    for index in 0..wrappers::GetAclInformationSize(acl)?.AceCount {
        let ace = wrappers::GetAce(acl, index)?;
        if ace.ace_type() != AceType::ACCESS_ALLOWED_ACE_TYPE {
            return Ok(false);
        }
        let Some(sid) = ace.sid() else {
            return Ok(false);
        };
        let mut allowed = false;
        for (id, mask) in approved.iter().zip(&mut rights) {
            if **id == *sid {
                allowed = true;
                // Count every matching slot (the process itself can be SYSTEM).
                if !ace.flags().contains(AceFlags::InheritOnly) {
                    *mask |= ace.mask();
                }
            }
        }
        if !allowed {
            return Ok(false);
        }
    }
    // FileSystemRights.Read | Write, which unlike FILE_GENERIC_* does not require SYNCHRONIZE.
    let rw = (AccessRights::FileGenericRead | AccessRights::FileGenericWrite)
        - AccessRights::Synchronize;
    Ok(rights.iter().all(|mask| mask.contains(rw)))
}
