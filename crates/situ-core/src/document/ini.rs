//! Format-preserving INI document projection and single-field edits.
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::collections::BTreeSet;

struct Entry {
    section: String,
    key: String,
    value: String,
    start: usize,
    end: usize,
    value_start: usize,
    value_end: usize,
    indent: String,
}

struct SectionSpan {
    name: String,
    header_end: usize,
    insert_at: usize,
    indent: String,
}

fn parse(src: &str) -> Result<(Vec<SectionSpan>, Vec<Entry>)> {
    let mut sections: Vec<SectionSpan> = Vec::new();
    let mut seen_sections: BTreeSet<String> = BTreeSet::new();
    let mut entries: Vec<Entry> = Vec::new();
    let mut seen_keys: BTreeSet<(String, String)> = BTreeSet::new();
    let mut current_section = String::new();
    let mut current_idx: Option<usize> = None;
    let mut offset = 0usize;

    for raw_line in src.split_inclusive('\n') {
        let line_start = offset;
        let line_end = offset + raw_line.len();
        offset = line_end;

        let line = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('[') {
            ensure!(rest.ends_with(']'), "malformed INI section header");
            let name = rest[..rest.len() - 1].trim();
            ensure!(!name.is_empty(), "empty INI section header");
            ensure!(
                seen_sections.insert(name.to_owned()),
                "duplicate INI section"
            );
            current_section = name.to_owned();
            sections.push(SectionSpan {
                name: current_section.clone(),
                header_end: line_end,
                insert_at: line_end,
                indent: String::new(),
            });
            current_idx = Some(sections.len() - 1);
            continue;
        }
        let eq = line.find('=').context("malformed INI entry")?;
        let raw_key = &line[..eq];
        let key = raw_key.trim();
        ensure!(!key.is_empty(), "empty INI key");
        ensure!(
            seen_keys.insert((current_section.clone(), key.to_owned())),
            "duplicate INI key"
        );
        let indent_len = raw_key.len() - raw_key.trim_start().len();
        let indent = raw_key[..indent_len].to_owned();
        let after_eq = &line[eq + 1..];
        let leading_ws = after_eq.len() - after_eq.trim_start().len();
        let val_trimmed = after_eq.trim();
        let value_start = line_start + eq + 1 + leading_ws;
        let value_end = value_start + val_trimmed.len();

        entries.push(Entry {
            section: current_section.clone(),
            key: key.to_owned(),
            value: val_trimmed.to_owned(),
            start: line_start,
            end: line_end,
            value_start,
            value_end,
            indent: indent.clone(),
        });
        if let Some(idx) = current_idx {
            sections[idx].insert_at = line_end;
            if sections[idx].indent.is_empty() && !indent.is_empty() {
                sections[idx].indent = indent;
            }
        }
    }

    Ok((sections, entries))
}

pub(super) fn edit(
    bom: &str,
    src: &str,
    nl: &str,
    path: &[String],
    change: Option<&Option<Value>>,
) -> Result<(Option<Value>, String, bool)> {
    let (section, key) = match path {
        [k] => ("", k.as_str()),
        [s, k] => (s.as_str(), k.as_str()),
        _ => bail!("INI selector must be [key] or [section, key]"),
    };
    ensure!(
        !key.is_empty()
            && !key.contains(['=', '\r', '\n', '\0'])
            && !section.contains(['[', ']', '\r', '\n', '\0']),
        "invalid INI path"
    );

    let (sections, entries) = parse(src)?;
    let existing = entries
        .iter()
        .find(|e| e.section == section && e.key == key);
    let old = existing.map(|e| Value::String(e.value.clone()));
    let exists = existing.is_some();

    let Some(next) = change.filter(|v| *v != &old) else {
        return Ok((old, format!("{bom}{src}"), exists));
    };

    let out = match (existing, next) {
        (Some(entry), Some(val)) => {
            let text = val.as_str().context("INI values must be strings")?;
            ensure!(!text.contains(['\r', '\n', '\0']), "invalid INI value");
            let mut buf = String::with_capacity(src.len() + text.len());
            buf.push_str(&src[..entry.value_start]);
            buf.push_str(text);
            buf.push_str(&src[entry.value_end..]);
            buf
        }
        (Some(entry), None) => {
            let mut buf = String::with_capacity(src.len());
            buf.push_str(&src[..entry.start]);
            buf.push_str(&src[entry.end..]);
            buf
        }
        (None, Some(val)) => {
            let text = val.as_str().context("INI values must be strings")?;
            ensure!(!text.contains(['\r', '\n', '\0']), "invalid INI value");
            if section.is_empty() {
                let insert_at = entries
                    .iter()
                    .filter(|e| e.section.is_empty())
                    .map(|e| e.end)
                    .max()
                    .unwrap_or(0);
                let indent = entries
                    .iter()
                    .find(|e| e.section.is_empty() && !e.indent.is_empty())
                    .map_or("", |e| e.indent.as_str());
                let prefix = &src[..insert_at];
                let sep = if !prefix.is_empty() && !prefix.ends_with('\n') {
                    nl
                } else {
                    ""
                };
                format!(
                    "{prefix}{sep}{indent}{key} = {text}{nl}{}",
                    &src[insert_at..]
                )
            } else if let Some(sec) = sections.iter().find(|s| s.name == section) {
                let insert_at = sec.insert_at.max(sec.header_end);
                let prefix = &src[..insert_at];
                let sep = if !prefix.is_empty() && !prefix.ends_with('\n') {
                    nl
                } else {
                    ""
                };
                format!(
                    "{prefix}{sep}{}{key} = {text}{nl}{}",
                    sec.indent,
                    &src[insert_at..]
                )
            } else {
                let sep = if src.is_empty() || src.ends_with("\r\n\r\n") || src.ends_with("\n\n") {
                    String::new()
                } else if src.ends_with('\n') {
                    nl.to_owned()
                } else {
                    format!("{nl}{nl}")
                };
                format!("{src}{sep}[{section}]{nl}{key} = {text}{nl}")
            }
        }
        (None, None) => src.to_owned(),
    };

    Ok((old, format!("{bom}{out}"), exists))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document::{Format, Selector, edit as doc_edit};

    #[test]
    fn preserves_comments_indentation_and_siblings() {
        let src = "# top comment\n[user]\n\tname = Alice\n\t; keep comment\n\temail = alice@example.com\n";
        let sel = Selector::Field(vec!["user".into(), "name".into()]);
        let desired = Some(Value::String("Bob".into()));
        let (old, updated, exists) =
            doc_edit(Format::Ini, src, &sel, Some(&desired), None, false).unwrap();
        assert!(exists);
        assert_eq!(old, Some(Value::String("Alice".into())));
        assert_eq!(
            updated,
            "# top comment\n[user]\n\tname = Bob\n\t; keep comment\n\temail = alice@example.com\n"
        );

        let add = Selector::Field(vec!["core".into(), "editor".into()]);
        let val = Some(Value::String("nvim".into()));
        let (_, appended, exists) =
            doc_edit(Format::Ini, &updated, &add, Some(&val), None, false).unwrap();
        assert!(!exists);
        assert!(appended.contains("[core]\neditor = nvim\n"));

        let (_, removed, _) =
            doc_edit(Format::Ini, &appended, &sel, Some(&None), None, false).unwrap();
        assert!(!removed.contains("name = Bob"));
        assert!(removed.contains("; keep comment"));
        assert!(removed.contains("email = alice@example.com"));
    }
}
