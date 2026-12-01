use super::*;
use std::{borrow::Cow, ops::Range};

#[derive(serde::Deserialize, schemars::JsonSchema, Clone)]
#[serde(untagged, deny_unknown_fields)]
pub(in crate::engine::shared) enum Legacy {
    Marker(String),
    Pair {
        #[serde(alias = "start")]
        begin: String,
        end: String,
    },
}
#[derive(Clone, Default)]
pub(in crate::engine::shared) struct Adoption {
    legacy: Vec<Legacy>,
    lines: Vec<String>,
}
impl Adoption {
    pub(in crate::engine::shared) fn new(
        legacy: Vec<Legacy>,
        lines: Vec<String>,
        marker: Option<&str>,
    ) -> Result<Self> {
        let valid = |s: &str| !s.trim().is_empty() && !s.contains(['\r', '\n', '\0']);
        ensure!(
            marker.is_some() || (legacy.is_empty() && lines.is_empty()),
            "block only"
        );
        for pair in &legacy {
            ensure!(
                match pair {
                    Legacy::Marker(m) => valid(m) && Some(m.as_str()) != marker,
                    Legacy::Pair { begin, end } => valid(begin) && valid(end) && begin != end,
                },
                "invalid legacy marker"
            );
        }
        ensure!(
            lines
                .iter()
                .all(|s| valid(s) && !s.contains(" >>> ") && !s.contains(" <<< ")),
            "invalid adoption line"
        );
        Ok(Self { legacy, lines })
    }
    pub(in crate::engine::shared) fn pins(&self, local: &Option<Value>) -> bool {
        !self.lines.is_empty()
            && local
                .as_ref()
                .and_then(Value::as_str)
                .is_some_and(|s| s.split('\n').eq(self.lines.iter().map(String::as_str)))
    }
    // Only one complete, unambiguous old spelling can be claimed. Never search
    // for arbitrary substrings or remove scattered matching shell commands.
    fn candidate(&self, doc: &str, sel: &Selector) -> Result<Option<(Range<usize>, String)>> {
        if self.legacy.is_empty() && self.lines.is_empty() {
            return Ok(None);
        }
        let Selector::Block { prefix, marker } = sel else {
            bail!("selector")
        };
        let src = doc.strip_prefix('\u{feff}').unwrap_or(doc);
        let bom = doc.len() - src.len();
        let canonical = block(src, prefix, marker)?;
        let mut found = None;
        let nl = if src.contains("\r\n") { "\r\n" } else { "\n" };
        let mut add = |s: usize, e: usize, body: &str| -> Result<()> {
            ensure!(
                canonical.is_none() && found.is_none(),
                "ambiguous historical block"
            );
            let sep = if body.is_empty() || body.ends_with('\n') {
                ""
            } else {
                nl
            };
            found = Some((
                bom + s..bom + e,
                format!("{prefix} >>> {marker}{nl}{body}{sep}{prefix} <<< {marker}{nl}"),
            ));
            Ok(())
        };
        let mut marked_body = canonical.map(|(_, l, r, _)| (l, r));
        for old in &self.legacy {
            let (begin, end) = match old {
                Legacy::Marker(m) => (format!("{prefix} >>> {m}"), format!("{prefix} <<< {m}")),
                Legacy::Pair { begin, end } => (begin.clone(), end.clone()),
            };
            if let Some((s, l, r, e)) = super::delimited(src, &begin, &end)? {
                add(s, e, &src[l..r])?;
                marked_body = Some((l, r));
            }
        }
        if !self.lines.is_empty() {
            let mut at = 0;
            let lines = src
                .split_inclusive('\n')
                .map(|s| {
                    let i = at;
                    at += s.len();
                    (i, s)
                })
                .collect::<Vec<_>>();
            for w in lines.windows(self.lines.len()) {
                if w.iter()
                    .zip(&self.lines)
                    .all(|((_, a), b)| a.trim_end_matches(['\r', '\n']) == b)
                {
                    let s = w[0].0;
                    let (p, line) = w[w.len() - 1];
                    let e = p + line.len();
                    if marked_body.is_some_and(|(l, r)| s >= l && e <= r) {
                        continue;
                    }
                    add(s, e, &src[s..e])?;
                }
            }
        }
        Ok(found)
    }
    pub(in crate::engine::shared) fn normalize<'a>(
        &self,
        doc: &'a str,
        sel: &Selector,
    ) -> Result<Cow<'a, str>> {
        Ok(match self.candidate(doc, sel)? {
            None => Cow::Borrowed(doc),
            Some((range, new)) => {
                let mut s = doc.to_owned();
                s.replace_range(range, &new);
                Cow::Owned(s)
            }
        })
    }
    pub(in crate::engine::shared) fn proof(
        &self,
        doc: &str,
        sel: &Selector,
    ) -> Result<Option<String>> {
        Ok(self
            .candidate(doc, sel)?
            .map(|(r, _)| crate::engine::digest(doc[r].as_bytes())))
    }
    pub(super) fn span(&self, doc: &str, sel: &Selector) -> Result<Option<(usize, usize)>> {
        Ok(self.candidate(doc, sel)?.map(|(r, _)| (r.start, r.end)))
    }
}
