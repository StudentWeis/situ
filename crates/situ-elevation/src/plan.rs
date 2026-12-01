use super::{FileState, Operation, denied};
use std::{
    collections::HashSet,
    io::{self, Read, Write},
};

#[cfg(windows)]
const PREFIX: &str = r"C:\SituProtected\managed\";
#[cfg(not(windows))]
const PREFIX: &str = "/etc/situ/managed/";
const VERSION: &[u8] = b"situ-managed-private-v2\0";
const MAX_FILES: usize = 128;
pub(super) const MAX_FRAME: usize = 8 * 1024 * 1024;

pub(super) struct Entry<'a> {
    pub name: &'a str,
    intent: Intent<'a>,
}
enum Intent<'a> {
    Inspect,
    Create(&'a [u8]),
    Replace([u8; 32], &'a [u8]),
}

fn valid(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    !matches!(stem.as_str(), "CON" | "PRN" | "NUL" | "AUX")
        && !(stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit())
        && !name.ends_with('.')
        && (1..=128).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn basename(path: &std::path::Path) -> io::Result<&str> {
    let path = path.to_str().ok_or_else(denied)?;
    #[cfg(target_os = "macos")]
    let path = path
        .strip_prefix("/private/etc/situ/managed/")
        .or_else(|| path.strip_prefix(PREFIX));
    #[cfg(windows)]
    let path = path
        .strip_prefix(r"\\?\")
        .unwrap_or(path)
        .strip_prefix(PREFIX);
    #[cfg(target_os = "linux")]
    let path = path.strip_prefix(PREFIX);
    path.filter(|s| valid(s)).ok_or_else(denied)
}
pub(super) fn target(path: &std::path::Path) -> io::Result<std::path::PathBuf> {
    Ok(std::path::Path::new(PREFIX).join(basename(path)?))
}

pub(super) fn encode(ops: &[Operation], nonce: [u8; 32]) -> io::Result<Vec<u8>> {
    if !(1..=MAX_FILES).contains(&ops.len()) {
        return Err(denied());
    }
    let mut frame = VERSION.to_vec();
    frame.extend_from_slice(&nonce);
    for op in ops {
        let (path, tag, bytes) = match op {
            Operation::CreatePrivateFile { path, bytes } => (path, b'C', bytes.as_slice()),
            Operation::ReplacePrivateFile { path, bytes, .. } => (path, b'R', bytes.as_slice()),
            Operation::InspectPrivateFile { path } => (path, b'I', &[][..]),
        };
        let name = basename(path)?;
        if bytes.len() > MAX_FRAME - frame.len()
            || frame.len() + bytes.len() + 6 + name.len() + usize::from(tag == b'R') * 32
                > MAX_FRAME
        {
            return Err(denied());
        }
        frame.push(tag);
        frame.push(name.len() as u8);
        frame.extend_from_slice(name.as_bytes());
        if let Operation::ReplacePrivateFile {
            expected_blake3, ..
        } = op
        {
            frame.extend_from_slice(expected_blake3);
        }
        frame.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        frame.extend_from_slice(bytes);
    }
    decode(&frame)?;
    Ok(frame)
}

fn take<'a>(s: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    let (a, b) = s.split_at_checked(n).ok_or_else(denied)?;
    *s = b;
    Ok(a)
}

pub(super) fn decode(frame: &[u8]) -> io::Result<Vec<Entry<'_>>> {
    let mut s = frame.strip_prefix(VERSION).ok_or_else(denied)?;
    take(&mut s, 32)?;
    let mut entries = Vec::new();
    let mut names = HashSet::new();
    while !s.is_empty() {
        if entries.len() == MAX_FILES {
            return Err(denied());
        }
        let tag = take(&mut s, 1)?[0];
        let n = take(&mut s, 1)?[0];
        let name = std::str::from_utf8(take(&mut s, usize::from(n))?).map_err(|_| denied())?;
        if !valid(name) || !names.insert(name.to_ascii_lowercase()) {
            return Err(denied());
        }
        let expected = if tag == b'R' {
            Some(take(&mut s, 32)?.try_into().map_err(|_| denied())?)
        } else {
            None
        };
        let n = u32::from_be_bytes(take(&mut s, 4)?.try_into().map_err(|_| denied())?);
        let bytes = take(&mut s, n as usize)?;
        let intent = match (tag, expected) {
            (b'R', Some(hash)) => Intent::Replace(hash, bytes),
            (b'C', None) => Intent::Create(bytes),
            (b'I', None) if bytes.is_empty() => Intent::Inspect,
            _ => return Err(denied()),
        };
        entries.push(Entry { name, intent });
    }
    if entries.is_empty() {
        return Err(denied());
    }
    Ok(entries)
}

impl<'a> Entry<'a> {
    pub fn bytes(&self) -> Option<&'a [u8]> {
        match self.intent {
            Intent::Inspect => None,
            Intent::Create(bytes) | Intent::Replace(_, bytes) => Some(bytes),
        }
    }
    pub fn replaces(&self) -> bool {
        matches!(self.intent, Intent::Replace(..))
    }
    pub fn check(&self, current: FileState) -> io::Result<()> {
        match (&self.intent, current) {
            (Intent::Inspect, _) | (Intent::Create(_), FileState::Absent) => Ok(()),
            (Intent::Replace(hash, _), FileState::PrivateFile { blake3, .. })
                if hash == &blake3 =>
            {
                Ok(())
            }
            _ => Err(denied()),
        }
    }
}

pub(super) fn send(stream: &mut impl Write, frame: &[u8]) -> io::Result<()> {
    stream.write_all(&(frame.len() as u32).to_be_bytes())?;
    stream.write_all(frame)
}

pub(super) fn receive(stream: &mut impl Read, approved: blake3::Hash) -> io::Result<Vec<u8>> {
    let mut len = [0; 4];
    stream.read_exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    if !(1..=MAX_FRAME).contains(&n) {
        return Err(denied());
    }
    let mut frame = vec![0; n];
    stream.read_exact(&mut frame)?;
    if blake3::hash(&frame) != approved {
        return Err(denied());
    }
    Ok(frame)
}

pub(super) enum Observation {
    Absent,
    File {
        pin: std::fs::File,
        len: u64,
        blake3: [u8; 32],
    },
}

impl Observation {
    pub fn state(&self) -> FileState {
        match self {
            Self::Absent => FileState::Absent,
            Self::File { len, blake3, .. } => FileState::PrivateFile {
                len: *len,
                blake3: *blake3,
            },
        }
    }
    pub fn handle(&self) -> io::Result<&std::fs::File> {
        match self {
            Self::File { pin, .. } => Ok(pin),
            Self::Absent => Err(denied()),
        }
    }
}

/// Keep each replacement's original inode/file ID alive until its dispatch.
/// A valid digest by itself cannot establish that the directory entry still
/// names the same object seen by privileged preflight.
pub(super) fn serve_files(
    stream: &mut (impl Read + Write),
    entries: &[Entry<'_>],
    inspect: impl Fn(&str) -> io::Result<Observation>,
    publish: impl Fn(&Entry<'_>, &[u8], Option<std::fs::File>) -> io::Result<FileState>,
) -> io::Result<()> {
    let mut pins = std::collections::HashMap::new();
    for e in entries {
        let obs = inspect(e.name)?;
        e.check(obs.state())?;
        if e.replaces() {
            let Observation::File { pin, .. } = obs else {
                return Err(denied());
            };
            pins.insert(e.name, pin);
        }
    }
    serve(stream, entries, |e, advance| match (advance, e.bytes()) {
        (true, Some(bytes)) => publish(e, bytes, pins.remove(e.name)),
        _ => Ok(inspect(e.name)?.state()),
    })
}

// After authentication only INSPECT and NEXT are accepted. There is no field
// for a path, command, argument, expected state, or payload in this protocol.
pub(super) fn expect(stream: &mut impl Read, expected: u8) -> io::Result<()> {
    let mut b = [0];
    stream.read_exact(&mut b)?;
    if b[0] != expected {
        return Err(denied());
    }
    Ok(())
}

pub(super) fn state(stream: &mut impl Read) -> io::Result<FileState> {
    let mut tag = [0];
    stream.read_exact(&mut tag)?;
    match tag[0] {
        b'A' => Ok(FileState::Absent),
        b'F' => {
            let mut len = [0; 8];
            let mut blake3 = [0; 32];
            stream.read_exact(&mut len)?;
            stream.read_exact(&mut blake3)?;
            Ok(FileState::PrivateFile {
                len: u64::from_be_bytes(len),
                blake3,
            })
        }
        _ => Err(denied()),
    }
}

pub(super) fn serve<S: Read + Write>(
    stream: &mut S,
    entries: &[Entry<'_>],
    mut action: impl FnMut(&Entry<'_>, bool) -> io::Result<FileState>,
) -> io::Result<()> {
    stream.write_all(b"R")?;
    for entry in entries {
        loop {
            let mut op = [0];
            stream.read_exact(&mut op)?;
            let advance = match op[0] {
                b'I' => false,
                b'N' => true,
                _ => return Err(denied()),
            };
            match action(entry, advance)? {
                FileState::Absent => stream.write_all(b"A")?,
                FileState::PrivateFile { len, blake3 } => {
                    stream.write_all(b"F")?;
                    stream.write_all(&len.to_be_bytes())?;
                    stream.write_all(&blake3)?;
                }
            }
            if advance {
                break;
            }
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn different_approval_does_not_open_session() -> io::Result<()> {
        let (mut app, mut worker) = UnixStream::pair()?;
        let ops = [Operation::InspectPrivateFile {
            path: format!("{PREFIX}settings").into(),
        }];
        let frame = encode(&ops, [1; 32])?;
        let other_session = blake3::hash(&encode(&ops, [2; 32])?);
        send(&mut app, &frame)?;
        assert_eq!(
            receive(&mut worker, other_session).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        Ok(())
    }

    #[test]
    fn closing_session_discards_undispatched_tail() -> io::Result<()> {
        let (mut app, mut worker) = UnixStream::pair()?;
        let ops = ["first", "second"].map(|name| Operation::CreatePrivateFile {
            path: format!("{PREFIX}{name}").into(),
            bytes: name.as_bytes().to_vec(),
        });
        let frame = encode(&ops, [7; 32])?;
        let approval = blake3::hash(&frame);
        let peer = std::thread::spawn(move || -> io::Result<_> {
            let received = receive(&mut worker, approval)?;
            let entries = decode(&received)?;
            let mut applied = Vec::new();
            let end = serve(&mut worker, &entries, |e, advance| {
                if !advance {
                    return Ok(FileState::Absent);
                }
                let bytes = e.bytes().unwrap();
                applied.push((e.name.to_owned(), bytes.to_vec()));
                Ok(FileState::PrivateFile {
                    len: bytes.len() as u64,
                    blake3: *blake3::hash(bytes).as_bytes(),
                })
            });
            Ok((applied, end))
        });
        send(&mut app, &frame)?;
        expect(&mut app, b'R')?;
        app.write_all(b"I")?;
        assert_eq!(state(&mut app)?, FileState::Absent);
        app.write_all(b"N")?;
        assert_eq!(
            state(&mut app)?,
            FileState::PrivateFile {
                len: 5,
                blake3: *blake3::hash(b"first").as_bytes()
            }
        );
        drop(app);
        let (applied, end) = peer.join().unwrap()?;
        assert_eq!(applied, [("first".to_string(), b"first".to_vec())]);
        assert_eq!(end.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        Ok(())
    }
}
