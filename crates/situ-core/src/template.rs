//! Pure `${...}` variable expansion with `$${...}` literal escaping.

/// Expand `${expr}` placeholders using `resolve`.
///
/// Write `$${expr}` to emit a literal `${expr}` without expanding it.
/// Bare `$$` not followed by `{` is preserved verbatim (important for shell scripts).
pub fn expand<E>(
    input: &str,
    depth: u8,
    resolve: &mut impl FnMut(&str, u8) -> Result<String, E>,
    on_error: &impl Fn() -> E,
) -> Result<String, E> {
    if depth > 16 {
        return Err(on_error());
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some(rel) = input[pos..].find('$') else {
            out.push_str(&input[pos..]);
            break;
        };
        let idx = pos + rel;
        out.push_str(&input[pos..idx]);
        if input[idx..].starts_with("$${") {
            out.push_str("${");
            pos = idx + 3;
            continue;
        }
        if let Some(rest) = input[idx..].strip_prefix("${") {
            let mut nested = 0usize;
            let mut end = None;
            for (i, c) in rest.char_indices() {
                if c == '{' {
                    nested += 1;
                } else if c == '}' {
                    if nested == 0 {
                        end = Some(i);
                        break;
                    }
                    nested -= 1;
                }
            }
            let i = end.ok_or_else(on_error)?;
            let expr = &rest[..i];
            let val = resolve(expr, depth + 1)?;
            out.push_str(&val);
            pos = idx + 2 + i + 1;
            continue;
        }
        out.push('$');
        pos = idx + 1;
    }
    Ok(out)
}

/// Returns true if `input` contains any `${...}` expression or `$${` escape sequence.
pub fn has_template_syntax(input: &str) -> bool {
    input.contains("${")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_variables_and_preserves_escaped_braces_and_shell_pid() {
        let out = expand(
            "echo $$ ${name} $${PATH} ${env:MISSING:-fallback}",
            0,
            &mut |expr, _| match expr {
                "name" => Ok("situ".into()),
                "env:MISSING:-fallback" => Ok("fallback".into()),
                _ => Err("unknown"),
            },
            &|| "syntax",
        )
        .unwrap();
        assert_eq!(out, "echo $$ situ ${PATH} fallback");
    }

    #[test]
    fn rejects_unterminated_placeholder() {
        let res = expand("${open", 0, &mut |_, _| Ok(String::new()), &|| "syntax");
        assert_eq!(res, Err("syntax"));
    }
}
