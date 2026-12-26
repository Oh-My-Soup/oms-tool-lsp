//! UTF-16 LSP position helpers and `line` + `symbol#N` column resolution.
//!
//! LSP 3.17 positions count UTF-16 code units from column 0 on 0-based lines, while ergonomic
//! tool callers specify 1-based line numbers and `symbol` / `symbol#N` specs (matching upstream
//! `src/lsp/utils.ts`).

use crate::{error::LspError, types::Position};

/// Maximum byte length of a `symbol` or `symbol#N` specification.
pub const MAX_SYMBOL_SPEC_BYTES: usize = 256;

/// Parsed `symbol` or `symbol#N` specification (1-based `occurrence`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolSpec {
    pub symbol: String,
    pub occurrence: usize,
}

/// Parse a `symbol` or `symbol#N` specification into `(symbol, occurrence)`.
///
/// Uses the last `#<digits>` suffix so private identifiers like `#field#2` parse as
/// `symbol = "#field"`, `occurrence = 2`. Rejects empty specs, oversized specs, and `#0`.
pub fn parse_symbol_spec(spec: &str) -> Result<SymbolSpec, LspError> {
    if spec.is_empty() {
        return Err(LspError::InvalidArgument(
            "symbol specification must not be empty".to_owned(),
        ));
    }
    if spec.len() > MAX_SYMBOL_SPEC_BYTES {
        return Err(LspError::InvalidArgument(format!(
            "symbol specification exceeds {MAX_SYMBOL_SPEC_BYTES} bytes"
        )));
    }
    if let Some((prefix, suffix)) = spec.rsplit_once('#') {
        if !prefix.is_empty()
            && !suffix.is_empty()
            && suffix.bytes().all(|byte| byte.is_ascii_digit())
        {
            let occurrence = suffix.parse::<usize>().map_err(|_| {
                LspError::InvalidArgument(format!(
                    "invalid occurrence index `#{suffix}` in symbol spec `{spec}`"
                ))
            })?;
            if occurrence == 0 {
                return Err(LspError::InvalidArgument(format!(
                    "symbol occurrence in `{spec}` must be >= 1"
                )));
            }
            return Ok(SymbolSpec {
                symbol: prefix.to_owned(),
                occurrence,
            });
        }
    }
    Ok(SymbolSpec {
        symbol: spec.to_owned(),
        occurrence: 1,
    })
}

/// Convert a UTF-8 byte offset within `line_text` to its 0-based UTF-16 code-unit column.
pub fn utf16_col_for_byte_offset(line_text: &str, byte_offset: usize) -> u32 {
    let mut utf16_units: usize = 0;
    for (idx, ch) in line_text.char_indices() {
        if idx >= byte_offset {
            break;
        }
        utf16_units = utf16_units.saturating_add(ch.len_utf16());
    }
    u32::try_from(utf16_units).unwrap_or(u32::MAX)
}

/// Convert a 0-based UTF-16 code-unit column within `line_text` to a valid UTF-8 byte offset.
///
/// Columns past the end of `line_text` clamp to `line_text.len()`. A column pointing to the
/// second code unit of a UTF-16 surrogate pair clamps to the start of that character so the
/// returned byte offset is always a valid UTF-8 boundary.
pub fn byte_offset_for_utf16_col(line_text: &str, target_utf16_col: u32) -> usize {
    let target = u64::from(target_utf16_col);
    let mut utf16_units: u64 = 0;
    for (idx, ch) in line_text.char_indices() {
        if utf16_units >= target {
            return idx;
        }
        let next_units = utf16_units.saturating_add(ch.len_utf16() as u64);
        if next_units > target {
            return idx;
        }
        utf16_units = next_units;
    }
    line_text.len()
}

/// Return the 0-based UTF-16 column of the first non-whitespace character on `line_text`,
/// or `0` if the line is empty or entirely whitespace.
pub fn first_non_whitespace_utf16_column(line_text: &str) -> u32 {
    let mut utf16_units: usize = 0;
    for ch in line_text.chars() {
        if !ch.is_whitespace() {
            return u32::try_from(utf16_units).unwrap_or(u32::MAX);
        }
        utf16_units = utf16_units.saturating_add(ch.len_utf16());
    }
    0
}

/// Resolve `symbol_spec` (`symbol` or `symbol#N`) on a single line of text to its 0-based
/// UTF-16 code-unit column.
///
/// Uses whole-identifier word boundaries for bare identifiers (`^[$A-Za-z_][A-Za-z0-9_$]*$`),
/// trying exact-case matches first and falling back to case-insensitive matches.
pub fn resolve_symbol_column_in_line(line_text: &str, symbol_spec: &str) -> Result<u32, LspError> {
    let parsed = parse_symbol_spec(symbol_spec)?;
    let exact = find_symbol_utf16_columns(line_text, &parsed.symbol, false);
    let matches = if exact.is_empty() {
        find_symbol_utf16_columns(line_text, &parsed.symbol, true)
    } else {
        exact
    };
    if matches.is_empty() {
        return Err(LspError::InvalidArgument(format!(
            "symbol `{}` not found on target line",
            parsed.symbol
        )));
    }
    matches
        .get(parsed.occurrence.saturating_sub(1))
        .copied()
        .ok_or_else(|| {
            LspError::InvalidArgument(format!(
                "symbol `{}` occurrence #{} is out of bounds on target line (found {})",
                parsed.symbol,
                parsed.occurrence,
                matches.len()
            ))
        })
}

/// Resolve `symbol_spec` (`symbol` or `symbol#N`) within `text` to a 0-based LSP [`Position`]
/// with a UTF-16 code-unit `character` column.
///
/// - When `one_based_line` is `Some(line_num)`, `line_num` is 1-based (`>= 1`) and `symbol#N`
///   selects the `N`th occurrence on that line.
/// - When `one_based_line` is `None`, `symbol#N` searches the whole file and selects the `N`th
///   occurrence across lines (exact-case first, falling back to case-insensitive).
pub fn resolve_symbol_position_in_text(
    text: &str,
    one_based_line: Option<u32>,
    symbol_spec: &str,
) -> Result<Position, LspError> {
    let parsed = parse_symbol_spec(symbol_spec)?;
    let lines: Vec<&str> = text
        .split('\n')
        .map(|raw| raw.strip_suffix('\r').unwrap_or(raw))
        .collect();

    if let Some(line_num) = one_based_line {
        if line_num == 0 {
            return Err(LspError::InvalidArgument(
                "1-based `line` must be >= 1 when resolving `symbol`".to_owned(),
            ));
        }
        let zero_based_line = line_num.saturating_sub(1);
        let line_text = lines.get(zero_based_line as usize).ok_or_else(|| {
            LspError::InvalidArgument(format!(
                "line {line_num} is out of bounds (document has {} line(s))",
                lines.len()
            ))
        })?;
        let character = resolve_symbol_column_in_line(line_text, symbol_spec).map_err(|_| {
            let exact = find_symbol_utf16_columns(line_text, &parsed.symbol, false);
            let found = if exact.is_empty() {
                find_symbol_utf16_columns(line_text, &parsed.symbol, true).len()
            } else {
                exact.len()
            };
            if found == 0 {
                LspError::InvalidArgument(format!(
                    "symbol `{}` not found on line {line_num}",
                    parsed.symbol
                ))
            } else {
                LspError::InvalidArgument(format!(
                    "symbol `{}` occurrence #{} is out of bounds on line {line_num} (found {found})",
                    parsed.symbol, parsed.occurrence
                ))
            }
        })?;
        return Ok(Position {
            line: zero_based_line,
            character,
        });
    }

    for case_insensitive in [false, true] {
        let mut seen: usize = 0;
        for (line_idx, line_text) in lines.iter().enumerate() {
            for col in find_symbol_utf16_columns(line_text, &parsed.symbol, case_insensitive) {
                seen = seen.saturating_add(1);
                if seen == parsed.occurrence {
                    let line = u32::try_from(line_idx).map_err(|_| {
                        LspError::InvalidArgument("document line index exceeds u32::MAX".to_owned())
                    })?;
                    return Ok(Position {
                        line,
                        character: col,
                    });
                }
            }
        }
        if seen > 0 {
            return Err(LspError::InvalidArgument(format!(
                "symbol `{}` occurrence #{} is out of bounds in document (found {seen})",
                parsed.symbol, parsed.occurrence
            )));
        }
    }

    Err(LspError::InvalidArgument(format!(
        "symbol `{}` not found in document",
        parsed.symbol
    )))
}

fn is_bare_identifier(symbol: &str) -> bool {
    let mut chars = symbol.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let valid_first = first.is_ascii_alphabetic() || first == '_' || first == '$';
    valid_first && chars.all(is_identifier_char)
}

const fn is_identifier_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '$'
}

fn chars_match(left: char, right: char, case_insensitive: bool) -> bool {
    if !case_insensitive {
        return left == right;
    }
    if left.is_ascii() && right.is_ascii() {
        return left.eq_ignore_ascii_case(&right);
    }
    left.to_lowercase().eq(right.to_lowercase())
}

/// Find all non-overlapping 0-based UTF-16 column positions where `symbol` occurs on `line_text`.
fn find_symbol_utf16_columns(line_text: &str, symbol: &str, case_insensitive: bool) -> Vec<u32> {
    let needle: Vec<char> = symbol.chars().collect();
    if needle.is_empty() {
        return Vec::new();
    }

    let mut haystack: Vec<(u32, char)> = Vec::with_capacity(line_text.len());
    let mut utf16_col: usize = 0;
    for ch in line_text.chars() {
        haystack.push((u32::try_from(utf16_col).unwrap_or(u32::MAX), ch));
        utf16_col = utf16_col.saturating_add(ch.len_utf16());
    }

    if haystack.len() < needle.len() {
        return Vec::new();
    }

    let require_word_boundary = is_bare_identifier(symbol);
    let mut columns = Vec::new();
    let mut cursor: usize = 0;
    let last_start = haystack.len().saturating_sub(needle.len());

    while cursor <= last_start {
        let matched = needle.iter().enumerate().all(|(offset, &needle_ch)| {
            haystack
                .get(cursor.saturating_add(offset))
                .is_some_and(|&(_, hay_ch)| chars_match(hay_ch, needle_ch, case_insensitive))
        });

        if matched {
            let boundary_ok = if require_word_boundary {
                let prev_ident = cursor
                    .checked_sub(1)
                    .and_then(|prev| haystack.get(prev))
                    .is_some_and(|&(_, ch)| is_identifier_char(ch));
                let next_ident = haystack
                    .get(cursor.saturating_add(needle.len()))
                    .is_some_and(|&(_, ch)| is_identifier_char(ch));
                !prev_ident && !next_ident
            } else {
                true
            };

            if boundary_ok {
                if let Some(&(col, _)) = haystack.get(cursor) {
                    columns.push(col);
                }
                cursor = cursor.saturating_add(needle.len());
                continue;
            }
        }

        cursor = cursor.saturating_add(1);
    }

    columns
}
