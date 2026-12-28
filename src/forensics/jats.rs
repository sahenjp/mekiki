//! Reads article XML (JATS) into paragraphs and tables.

use crate::forensics::tables::Table;

const MAX_COLUMNS: usize = 200;
const MAX_ROWS: usize = 5_000;
const MAX_SPAN: usize = 100;

#[derive(Debug, Default)]
pub struct Article {
    pub paragraphs: Vec<String>,
    pub tables: Vec<Table>,
}

/// Checks whether XML text looks like a JATS or NLM article.
pub fn is_article(xml: &str) -> bool {
    let end = xml
        .char_indices()
        .nth(8000)
        .map_or(xml.len(), |(index, _)| index);
    xml[..end].contains("<article")
}

fn attribute(tag: &str, name: &str) -> Option<usize> {
    let start = tag.find(&format!("{name}="))? + name.len() + 2;
    let digits: String = tag
        .get(start..)?
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

fn push_entity(out: &mut String, entity: &str) {
    let numeric = entity.strip_prefix('#').and_then(|code| {
        let value = match code.strip_prefix(['x', 'X']) {
            Some(hex) => u32::from_str_radix(hex, 16).ok()?,
            None => code.parse().ok()?,
        };
        char::from_u32(value)
    });
    out.push(numeric.unwrap_or(match entity {
        "lt" => '<',
        "gt" => '>',
        "amp" => '&',
        "quot" => '"',
        "apos" => '\'',
        "ndash" | "minus" => '-',
        _ => ' ',
    }));
}

fn push_text(out: &mut String, raw: &str) {
    let mut rest = raw;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        match rest[1..].find(';').filter(|&end| end <= 10) {
            Some(end) => {
                push_entity(out, &rest[1..=end]);
                rest = &rest[end + 2..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
}

/// Places cells on a grid, repeating the ones that span rows or columns.
#[derive(Default)]
struct Grid {
    rows: Vec<Vec<String>>,
    header_rows: usize,
    /// Remaining rows and text of a spanning cell, per column.
    pending: Vec<(usize, String)>,
    current: Vec<String>,
}

impl Grid {
    fn fill_pending(&mut self) {
        while let Some((left, text)) = self.pending.get_mut(self.current.len())
            && *left > 0
        {
            *left -= 1;
            let text = text.clone();
            self.current.push(text);
        }
    }

    fn cell(&mut self, text: &str, columns: usize, rows: usize) {
        self.fill_pending();
        for _ in 0..columns.clamp(1, MAX_SPAN) {
            let column = self.current.len();
            if column >= MAX_COLUMNS {
                return;
            }
            if self.pending.len() <= column {
                self.pending.resize(column + 1, (0, String::new()));
            }
            self.pending[column] = (rows.clamp(1, MAX_SPAN) - 1, text.to_owned());
            self.current.push(text.to_owned());
        }
    }

    fn end_row(&mut self, header: bool) {
        self.fill_pending();
        let row = std::mem::take(&mut self.current);
        if row.is_empty() || self.rows.len() >= MAX_ROWS {
            return;
        }
        if header && self.header_rows == self.rows.len() {
            self.header_rows += 1;
        }
        self.rows.push(row);
    }

    fn finish(mut self, label: String) -> Option<Table> {
        let split = self.header_rows.max(1);
        if self.rows.len() <= split {
            return None;
        }
        let body = self.rows.split_off(split);
        let width = self.rows.iter().map(Vec::len).max().unwrap_or(0);
        // Stacked headers read top to bottom, skipping repeated spans.
        let headers = (0..width)
            .map(|column| {
                let mut parts: Vec<&str> = Vec::new();
                for row in &self.rows {
                    let part = row.get(column).map_or("", String::as_str);
                    if !part.is_empty() && parts.last() != Some(&part) {
                        parts.push(part);
                    }
                }
                parts.join(" ")
            })
            .collect();
        Some(Table {
            label,
            headers,
            rows: body,
        })
    }
}

/// Parses article XML without resolving external entities.
pub fn parse_article(xml: &str) -> Article {
    let mut article = Article::default();
    let mut text = String::new();
    let mut label = String::new();
    let mut grid: Option<Grid> = None;
    let mut spans = (1, 1);
    let (mut in_head, mut in_cell, mut in_paragraph, mut in_label) = (false, false, false, false);
    let mut skip_depth = 0usize;
    let mut table_wrap = false;
    let mut rest = xml;
    while let Some(open) = rest.find('<') {
        if skip_depth == 0 && (in_cell || in_paragraph || in_label) {
            push_text(&mut text, &rest[..open]);
        }
        rest = &rest[open..];
        if let Some(cdata) = rest.strip_prefix("<![CDATA[") {
            let end = cdata.find("]]>").unwrap_or(cdata.len());
            if in_cell || in_paragraph {
                text.push_str(&cdata[..end]);
            }
            rest = cdata.get(end + 3..).unwrap_or("");
            continue;
        }
        let closing = if rest.starts_with("<!--") { "-->" } else { ">" };
        let Some(end) = rest.find(closing) else {
            break;
        };
        let tag = &rest[1..end];
        rest = &rest[end + closing.len()..];
        if tag.starts_with(['!', '?']) {
            continue;
        }
        let is_end = tag.starts_with('/');
        let is_empty = tag.ends_with('/');
        let name = tag.trim_start_matches('/');
        let name = name
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        let name = name.rsplit(':').next().unwrap_or(name);
        match (name, is_end) {
            // Citation markers and footnotes would corrupt adjacent numbers.
            ("xref" | "fn" | "ref-list", false) if !is_empty => skip_depth += 1,
            ("xref" | "fn" | "ref-list", true) => skip_depth = skip_depth.saturating_sub(1),
            ("table-wrap", false) => {
                table_wrap = true;
                label.clear();
            }
            ("table-wrap", true) => table_wrap = false,
            ("label", false) if table_wrap && grid.is_none() => {
                in_label = true;
                text.clear();
            }
            ("label", true) if in_label => {
                in_label = false;
                label = text.trim().trim_end_matches('.').to_owned();
                text.clear();
            }
            ("table", false) => {
                grid = Some(Grid::default());
                in_paragraph = false;
            }
            ("table", true) => {
                let name = if label.is_empty() {
                    format!("Table {}", article.tables.len() + 1)
                } else {
                    crate::clients::clean(&label, 60).0
                };
                article
                    .tables
                    .extend(grid.take().and_then(|g| g.finish(name)));
            }
            ("thead", _) => in_head = !is_end,
            ("tr", true) => {
                if let Some(grid) = &mut grid {
                    grid.end_row(in_head);
                }
            }
            ("td" | "th", false) => {
                spans = (
                    attribute(tag, "colspan").unwrap_or(1),
                    attribute(tag, "rowspan").unwrap_or(1),
                );
                text.clear();
                in_cell = !is_empty;
                if is_empty && let Some(grid) = &mut grid {
                    grid.cell("", spans.0, spans.1);
                }
            }
            ("td" | "th", true) => {
                in_cell = false;
                if let Some(grid) = &mut grid {
                    let cell = text.split_whitespace().collect::<Vec<_>>().join(" ");
                    grid.cell(&cell, spans.0, spans.1);
                }
            }
            ("p", false) if grid.is_none() && !is_empty => {
                in_paragraph = true;
                text.clear();
            }
            ("p", true) if in_paragraph => {
                in_paragraph = false;
                article
                    .paragraphs
                    .push(text.split_whitespace().collect::<Vec<_>>().join(" "));
            }
            ("break", _) => text.push(' '),
            _ => {}
        }
    }
    article
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_paragraphs_entities_and_spanning_cells() {
        let article = parse_article(
            "<article><p>HR 0.75 (95% CI 0.60&#x2013;0.94)<xref>12</xref> &lt; 1</p>\
             <table-wrap><label>Table 2.</label><table><thead>\
             <tr><th rowspan=\"2\">Factor</th><th colspan=\"2\">Adjusted</th></tr>\
             <tr><th>OR</th><th>95% CI</th></tr></thead><tbody>\
             <tr><td>Age</td><td><bold>1.2</bold></td><td>1.1<break/>1.3</td></tr>\
             <tr><td/><td>2</td><td>3</td></tr></tbody></table></table-wrap></article>",
        );
        assert_eq!(
            article.paragraphs,
            ["HR 0.75 (95% CI 0.60\u{2013}0.94) < 1"]
        );
        let table = &article.tables[0];
        assert_eq!(table.label, "Table 2");
        assert_eq!(table.headers, ["Factor", "Adjusted OR", "Adjusted 95% CI"]);
        assert_eq!(table.rows[0], ["Age", "1.2", "1.1 1.3"]);
        assert_eq!(table.rows[1], ["", "2", "3"]);
    }

    #[test]
    fn survives_truncated_and_hostile_markup() {
        for xml in [
            "<table><tr><td colspan=\"99999999\" rowspan=\"99999999\">x</td></tr>",
            "<p>&#x110000; &unknown; & <",
            "<![CDATA[",
            "<table></table></table><td></td>",
            "<p>\u{3042}&\u{3042};\u{3042}</p>",
        ] {
            let _ = parse_article(xml);
        }
    }
}
