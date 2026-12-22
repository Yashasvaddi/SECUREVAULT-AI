//! Spreadsheets: the cells of an .xlsx or .csv file to show and edit, and edits written back.
//!
//! An .xlsx is saved by changing only the XML of the edited cells (and of formulas that
//! shared one definition with an edited cell). Every other part of the file is copied byte
//! for byte, so formatting, charts, pictures, pivot tables and comments survive an edit.
//! Formulas are not calculated here: Excel recalculates the workbook when it next opens it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Cursor, Read, Write};
use std::ops::Range;

use roxmltree::{Document, Node};
use serde::{Deserialize, Serialize};

use crate::{Error, Result};

/// Largest part of a workbook we will inflate (a zip bomb guard).
const MAX_PART: u64 = 64 * 1024 * 1024;
/// Most cells one sheet may have to be opened here.
const MAX_CELLS: usize = 1_000_000;
const MAX_ROW: u32 = 1_048_576;
const MAX_COL: u32 = 16_384;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Book {
    pub sheets: Vec<Sheet>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Sheet {
    pub name: String,
    /// Cells with something in them, by row and then column.
    pub cells: Vec<Cell>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Cell {
    /// From 1, as in "A1".
    pub row: u32,
    pub col: u32,
    /// What Excel shows (formulas: the result Excel saved last).
    pub value: String,
    /// "=…" for a formula.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formula: Option<String>,
    /// Part of an array formula or data table: only Excel can change it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub locked: bool,
}

/// Put `input` in a cell, as typed: "=…" is a formula, "" empties the cell.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Edit {
    pub sheet: usize,
    pub row: u32,
    pub col: u32,
    pub input: String,
}

/// Files this module opens and saves.
pub fn editable(name: &str) -> bool {
    matches!(crate::vault::ext_of(name).as_str(), "xlsx" | "csv")
}

pub fn open(name: &str, data: &[u8]) -> Result<Book> {
    match crate::vault::ext_of(name).as_str() {
        "xlsx" => Xlsx::read(data)?.book(),
        "csv" => csv_open(name, data),
        _ => Err(Error("only .xlsx and .csv files can be edited".into())),
    }
}

/// The file with `edits` made. Nothing else in it changes.
pub fn save(name: &str, data: &[u8], edits: &[Edit]) -> Result<Vec<u8>> {
    for e in edits {
        if !(1..=MAX_ROW).contains(&e.row) || !(1..=MAX_COL).contains(&e.col) {
            return Err(Error("that cell is outside the sheet".into()));
        }
    }
    if edits.is_empty() {
        return Ok(data.to_vec());
    }
    match crate::vault::ext_of(name).as_str() {
        "xlsx" => Xlsx::read(data)?.save(edits),
        "csv" => csv_save(data, edits),
        _ => Err(Error("only .xlsx and .csv files can be edited".into())),
    }
}

/// The cells as text for search and the AI: a heading per sheet, a line per row.
pub fn text(name: &str, data: &[u8]) -> Result<String> {
    let book = open(name, data)?;
    let mut out = String::new();
    for s in &book.sheets {
        out.push_str(&format!("Sheet: {}\n", s.name));
        let mut row = 0;
        let mut col = 0;
        for c in &s.cells {
            if c.row != row {
                if row != 0 {
                    out.push('\n');
                }
                (row, col) = (c.row, 0);
            }
            // keep columns lined up, but not across a far-away cell
            let gap = (c.col - col).clamp(1, 20) as usize;
            if col != 0 || gap > 1 {
                out.push_str(&"\t".repeat(if col == 0 { gap - 1 } else { gap }));
            }
            out.push_str(&c.value);
            col = c.col;
        }
        out.push_str("\n\n");
    }
    Ok(out)
}

// ---------------------------------------------------------------- xlsx

#[derive(Debug, Clone, Copy, PartialEq)]
enum Fmt {
    General,
    Percent,
    Date,
    Time,
    DateTime,
}

struct Xlsx<'a> {
    data: &'a [u8],
    zip: zip::ZipArchive<Cursor<&'a [u8]>>,
    workbook: String,
    rels: String,
    /// Worksheets in order: (name, part).
    sheets: Vec<(String, String)>,
    shared: Vec<String>,
    /// Number format of each cell style (`s="…"`).
    styles: Vec<Fmt>,
    date1904: bool,
}

fn bad() -> Error {
    Error("could not read this .xlsx file".into())
}

impl<'a> Xlsx<'a> {
    fn read(data: &'a [u8]) -> Result<Self> {
        if data.starts_with(b"\xD0\xCF\x11\xE0") {
            return Err(Error(
                "this workbook has a password in Excel (or is an old .xls): remove the password in Excel to edit it here".into(),
            ));
        }
        let zip = zip::ZipArchive::new(Cursor::new(data)).map_err(|_| bad())?;
        let mut x = Xlsx {
            data,
            zip,
            workbook: String::new(),
            rels: String::new(),
            sheets: Vec::new(),
            shared: Vec::new(),
            styles: Vec::new(),
            date1904: false,
        };
        let root = x.part("_rels/.rels")?.ok_or_else(bad)?;
        x.workbook = rels(&root, "")?
            .into_iter()
            .find(|r| r.kind.ends_with("/officeDocument"))
            .map(|r| r.target)
            .unwrap_or_else(|| "xl/workbook.xml".into());
        let (dir, file) = split_path(&x.workbook);
        let dir = dir.to_string();
        x.rels = format!("{dir}_rels/{file}.rels");
        let links = match x.part(&x.rels.clone())? {
            Some(r) => rels(&r, &dir)?,
            None => Vec::new(),
        };
        let wb = x.part(&x.workbook.clone())?.ok_or_else(bad)?;
        let doc = parse(&wb)?;
        let top = doc.root_element();
        x.date1904 = kid(top, "workbookPr")
            .and_then(|p| attr(p, "date1904"))
            .is_some_and(|v| v == "1" || v == "true");
        for s in kid(top, "sheets")
            .into_iter()
            .flat_map(|s| kids(s, "sheet"))
        {
            let id = attr(s, "id").unwrap_or_default();
            // chart sheets and dialog sheets have no cells
            if let Some(l) = links
                .iter()
                .find(|l| l.id == id && l.kind.ends_with("/worksheet"))
            {
                let name = attr(s, "name").unwrap_or("Sheet").to_string();
                x.sheets.push((name, l.target.clone()));
            }
        }
        if let Some(l) = links.iter().find(|l| l.kind.ends_with("/sharedStrings"))
            && let Some(xml) = x.part(&l.target)?
        {
            let doc = parse(&xml)?;
            x.shared = kids(doc.root_element(), "si").map(rich_text).collect();
        }
        if let Some(l) = links.iter().find(|l| l.kind.ends_with("/styles"))
            && let Some(xml) = x.part(&l.target)?
        {
            x.styles = styles(&parse(&xml)?);
        }
        Ok(x)
    }

    fn part(&mut self, path: &str) -> Result<Option<String>> {
        let Ok(entry) = self.zip.by_name(path) else {
            return Ok(None);
        };
        let mut s = String::new();
        entry
            .take(MAX_PART + 1)
            .read_to_string(&mut s)
            .map_err(|_| bad())?;
        if s.len() as u64 > MAX_PART {
            return Err(Error("this workbook is too large to edit here".into()));
        }
        Ok(Some(s))
    }

    fn sheet_xml(&mut self, i: usize) -> Result<String> {
        let path = self.sheets[i].1.clone();
        self.part(&path)?.ok_or_else(bad)
    }

    fn fmt(&self, style: Option<&str>) -> Fmt {
        style
            .and_then(|s| s.parse::<usize>().ok())
            .and_then(|i| self.styles.get(i).copied())
            .unwrap_or(Fmt::General)
    }

    fn book(mut self) -> Result<Book> {
        let mut sheets = Vec::new();
        for i in 0..self.sheets.len() {
            let xml = self.sheet_xml(i)?;
            let doc = parse(&xml)?;
            let grid = Grid::of(&doc)?;
            let mut cells = Vec::new();
            for &(r, c, n) in &grid.cells {
                let f = kid(n, "f");
                let locked = grid.locked(r, c);
                let formula = match f.map(|f| (attr(f, "t"), f.text().unwrap_or(""))) {
                    Some((Some("shared"), "")) => {
                        grid.shared_formula(f.and_then(|f| attr(f, "si")).unwrap_or(""), r, c)
                    }
                    Some((_, "")) | None => None,
                    Some((_, text)) => Some(text.to_string()),
                };
                let value = self.value(n);
                if value.is_empty() && formula.is_none() {
                    continue;
                }
                let formula = formula.map(|f| format!("={f}"));
                cells.push(Cell {
                    row: r,
                    col: c,
                    value,
                    formula,
                    locked,
                });
            }
            sheets.push(Sheet {
                name: self.sheets[i].0.clone(),
                cells,
            });
        }
        Ok(Book { sheets })
    }

    fn value(&self, c: Node) -> String {
        let v = kid(c, "v").and_then(|v| v.text()).unwrap_or("");
        match attr(c, "t").unwrap_or("n") {
            "s" => v
                .trim()
                .parse::<usize>()
                .ok()
                .and_then(|i| self.shared.get(i).cloned())
                .unwrap_or_default(),
            "inlineStr" => kid(c, "is").map(rich_text).unwrap_or_default(),
            "str" => unescape_ooxml(v),
            "b" => if v.trim() == "1" { "TRUE" } else { "FALSE" }.into(),
            "n" => show_number(v, self.fmt(attr(c, "s")), self.date1904),
            _ => v.to_string(), // e (an error such as #DIV/0!), d (an ISO date)
        }
    }

    fn save(mut self, edits: &[Edit]) -> Result<Vec<u8>> {
        let mut by_sheet: BTreeMap<usize, BTreeMap<(u32, u32), &str>> = BTreeMap::new();
        for e in edits {
            if e.sheet >= self.sheets.len() {
                return Err(Error("no such sheet".into()));
            }
            by_sheet
                .entry(e.sheet)
                .or_default()
                .insert((e.row, e.col), &e.input); // a later edit of the same cell wins
        }
        let mut changed: HashMap<String, String> = HashMap::new();
        for (i, cells) in by_sheet {
            let xml = self.sheet_xml(i)?;
            let new = self.patch_sheet(&xml, &cells)?;
            changed.insert(self.sheets[i].1.clone(), new);
        }
        // Results saved in the file are now out of date: Excel recalculates on opening,
        // and its calculation order list (a cache) goes, as it may name cells that changed.
        let wb_path = self.workbook.clone();
        let wb = self.part(&wb_path)?.ok_or_else(bad)?;
        changed.insert(wb_path, full_calc_on_load(&wb)?);
        let mut removed = HashSet::new();
        let rels_path = self.rels.clone();
        if let Some(r) = self.part(&rels_path)? {
            let (dir, _) = split_path(&self.workbook);
            if let Some(chain) = rels(&r, dir)?
                .into_iter()
                .find(|l| l.kind.ends_with("/calcChain"))
            {
                changed.insert(
                    rels_path,
                    remove_elements(&r, "Relationship", "Id", &chain.id)?,
                );
                if let Some(ct) = self.part("[Content_Types].xml")? {
                    let part_name = format!("/{}", chain.target);
                    changed.insert(
                        "[Content_Types].xml".into(),
                        remove_elements(&ct, "Override", "PartName", &part_name)?,
                    );
                }
                removed.insert(chain.target);
            }
        }
        write_zip(self.data, &changed, &removed)
    }

    fn patch_sheet(&self, xml: &str, edits: &BTreeMap<(u32, u32), &str>) -> Result<String> {
        let doc = parse(xml)?;
        let grid = Grid::of(&doc)?;
        let p = prefix(xml, grid.data);
        let at: HashMap<(u32, u32), Node> =
            grid.cells.iter().map(|&(r, c, n)| ((r, c), n)).collect();

        let mut new: BTreeMap<(u32, u32), String> = BTreeMap::new(); // cell XML; "" removes
        let mut expand = HashSet::new();
        for (&(r, c), &input) in edits {
            if grid.locked(r, c) {
                return Err(Error(format!(
                    "{} is part of an array formula or data table: change it in Excel",
                    a1(r, c)
                )));
            }
            let old = at.get(&(r, c));
            let style = old.and_then(|n| attr(*n, "s"));
            if let Some(si) = old
                .and_then(|n| kid(*n, "f"))
                .filter(|f| attr(*f, "t") == Some("shared"))
                .and_then(|f| attr(f, "si"))
            {
                expand.insert(si);
            }
            let input = parse_input(input, self.fmt(style), self.date1904);
            if old.is_none() && matches!(input, Input::Empty) {
                continue;
            }
            new.insert((r, c), cell_xml(p, r, c, style, &input));
        }
        // A shared formula is written once, in its first cell: when that group is touched,
        // every other cell of it gets its own copy of the formula.
        for si in expand {
            for &(r, c, n) in &grid.cells {
                let Some(f) = kid(n, "f") else { continue };
                if attr(f, "t") != Some("shared")
                    || attr(f, "si") != Some(si)
                    || new.contains_key(&(r, c))
                {
                    continue;
                }
                let formula = grid.shared_formula(si, r, c).ok_or_else(bad)?;
                let (cell, fr) = (n.range(), f.range());
                let src = format!(
                    "{}<{p}f>{}</{p}f>{}",
                    &xml[cell.start..fr.start],
                    escape(&formula),
                    &xml[fr.end..cell.end]
                );
                new.insert((r, c), src);
            }
        }

        let mut splices: Vec<(Range<usize>, String)> = Vec::new();
        let mut rows_new: BTreeMap<u32, String> = BTreeMap::new();
        for &(r, _) in new.keys() {
            rows_new.entry(r).or_default();
        }
        for row in &grid.rows {
            let Some(_) = rows_new.remove(&row.r) else {
                continue;
            };
            let open_end = tag_end(xml, row.node.range().start);
            let mut out = xml[row.node.range().start..open_end].to_string();
            let self_closing = out.ends_with("/>");
            if self_closing {
                out = format!("{}>", out[..out.len() - 2].trim_end());
            }
            let adds = new
                .range((row.r, 0)..=(row.r, MAX_COL))
                .any(|(k, _)| !at.contains_key(k));
            if adds {
                out = drop_attr(&out, "spans"); // a hint naming the columns used
            }
            let mut cells: BTreeMap<u32, String> = BTreeMap::new();
            for &(c, n) in &row.cells {
                cells.insert(c, xml[n.range()].to_string());
            }
            for (&(_, c), x) in new.range((row.r, 0)..=(row.r, MAX_COL)) {
                cells.insert(c, x.clone());
            }
            out.extend(cells.into_values());
            // anything after the cells (extLst) stays
            for k in row
                .node
                .children()
                .filter(|k| k.is_element() && k.tag_name().name() != "c")
            {
                out.push_str(&xml[k.range()]);
            }
            out.push_str(&format!("</{p}row>"));
            splices.push((row.node.range(), out));
        }
        // rows that do not exist yet
        let data_range = grid.data.range();
        let data_open = tag_end(xml, data_range.start);
        let data_empty = xml[data_range.start..data_open].ends_with("/>");
        let mut tail = String::new();
        for (r, _) in rows_new {
            let cells: String = new
                .range((r, 0)..=(r, MAX_COL))
                .map(|(_, x)| x.as_str())
                .collect();
            if cells.is_empty() {
                continue;
            }
            let row = format!(r#"<{p}row r="{r}">{cells}</{p}row>"#);
            match grid.rows.iter().find(|x| x.r > r) {
                Some(next) => {
                    let at = next.node.range().start;
                    splices.push((at..at, row));
                }
                None => tail.push_str(&row),
            }
        }
        if !tail.is_empty() {
            if data_empty {
                splices.push((data_range, format!("<{p}sheetData>{tail}</{p}sheetData>")));
            } else {
                let close =
                    data_range.start + xml[data_range.clone()].rfind("</").ok_or_else(bad)?;
                splices.push((close..close, tail));
            }
        }
        Ok(splice(xml, splices))
    }
}

/// A worksheet's rows and cells, and its array formulas and shared formulas.
struct Grid<'a, 'i> {
    data: Node<'a, 'i>,
    rows: Vec<Row<'a, 'i>>,
    cells: Vec<(u32, u32, Node<'a, 'i>)>,
    /// Array formulas and data tables: (top row, left col, bottom row, right col).
    locked: Vec<(u32, u32, u32, u32)>,
    /// Shared formulas by `si`: (row, col, formula) of the cell that holds the text.
    shared: HashMap<&'a str, (u32, u32, &'a str)>,
}

struct Row<'a, 'i> {
    r: u32,
    node: Node<'a, 'i>,
    cells: Vec<(u32, Node<'a, 'i>)>,
}

impl<'a, 'i> Grid<'a, 'i> {
    fn of(doc: &'a Document<'i>) -> Result<Self> {
        let data = kid(doc.root_element(), "sheetData").ok_or_else(bad)?;
        let mut g = Grid {
            data,
            rows: Vec::new(),
            cells: Vec::new(),
            locked: Vec::new(),
            shared: HashMap::new(),
        };
        let mut r = 0;
        for row in kids(data, "row") {
            r = match attr(row, "r") {
                Some(v) => v.trim().parse().map_err(|_| bad())?,
                None => r + 1,
            };
            if !(1..=MAX_ROW).contains(&r) || g.rows.last().is_some_and(|x| x.r >= r) {
                return Err(bad());
            }
            let mut cells: Vec<(u32, Node<'a, 'i>)> = Vec::new();
            let mut c = 0;
            for cell in kids(row, "c") {
                c = match attr(cell, "r") {
                    Some(v) => parse_ref(v).map(|x| x.1).ok_or_else(bad)?,
                    None => c + 1,
                };
                if !(1..=MAX_COL).contains(&c) || cells.last().is_some_and(|x| x.0 >= c) {
                    return Err(bad());
                }
                cells.push((c, cell));
                g.cells.push((r, c, cell));
                if g.cells.len() > MAX_CELLS {
                    return Err(Error(
                        "this sheet is too large to edit here (over a million cells)".into(),
                    ));
                }
                if let Some(f) = kid(cell, "f") {
                    match attr(f, "t") {
                        Some("array") | Some("dataTable") => {
                            let area = attr(f, "ref").and_then(parse_area).unwrap_or((r, c, r, c));
                            g.locked.push(area);
                        }
                        Some("shared") => {
                            let text = f.text().unwrap_or("");
                            if let (Some(si), false) = (attr(f, "si"), text.is_empty()) {
                                g.shared.insert(si, (r, c, text));
                            }
                        }
                        _ => {}
                    }
                }
            }
            g.rows.push(Row {
                r,
                node: row,
                cells,
            });
        }
        Ok(g)
    }

    fn locked(&self, r: u32, c: u32) -> bool {
        self.locked
            .iter()
            .any(|&(r1, c1, r2, c2)| (r1..=r2).contains(&r) && (c1..=c2).contains(&c))
    }

    /// The formula of cell (r, c) in shared group `si`, without "=".
    fn shared_formula(&self, si: &str, r: u32, c: u32) -> Option<String> {
        let &(mr, mc, text) = self.shared.get(si)?;
        Some(shift_formula(
            text,
            r as i64 - mr as i64,
            c as i64 - mc as i64,
        ))
    }
}

/// Move the relative references of a formula by `dr` rows and `dc` columns, as Excel does
/// when a formula is filled down or across. Absolute ($) parts stay.
fn shift_formula(f: &str, dr: i64, dc: i64) -> String {
    let b = f.as_bytes();
    let mut out = String::with_capacity(f.len() + 8);
    let mut i = 0;
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'.' || c >= 0x80;
    while i < b.len() {
        match b[i] {
            // text in quotes, sheet names in quotes and table columns stay as written
            q @ (b'"' | b'\'') => {
                let mut j = i + 1;
                while j < b.len() {
                    if b[j] == q {
                        if b.get(j + 1) == Some(&q) {
                            j += 2;
                            continue;
                        }
                        break;
                    }
                    j += 1;
                }
                let end = (j + 1).min(b.len());
                out.push_str(&f[i..end]);
                i = end;
            }
            b'[' => {
                let mut depth = 0;
                let mut j = i;
                while j < b.len() {
                    match b[j] {
                        b'[' => depth += 1,
                        b']' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                let end = (j + 1).min(b.len());
                out.push_str(&f[i..end]);
                i = end;
            }
            _ if i > 0 && word(b[i - 1]) => {
                let n = f[i..].chars().next().map_or(1, char::len_utf8);
                out.push_str(&f[i..i + n]);
                i += n;
            }
            _ => match reference(&f[i..], dr, dc) {
                Some((len, text)) if !b.get(i + len).is_some_and(|&c| word(c) || c == b'(') => {
                    out.push_str(&text);
                    i += len;
                }
                _ => {
                    let n = f[i..].chars().next().map_or(1, char::len_utf8);
                    // skip the rest of a name so its digits are not read as a reference
                    let mut j = i + n;
                    if word(b[i]) {
                        while j < b.len() && word(b[j]) {
                            j += 1;
                        }
                    }
                    out.push_str(&f[i..j]);
                    i = j;
                }
            },
        }
    }
    out
}

/// A reference at the start of `s` (A1, $A$1, A:A, 1:1), moved: (its length, new text).
fn reference(s: &str, dr: i64, dc: i64) -> Option<(usize, String)> {
    let b = s.as_bytes();
    let part = |i: usize, letters: bool| -> Option<(usize, bool, &str)> {
        let abs = b.get(i) == Some(&b'$');
        let start = i + abs as usize;
        let mut j = start;
        while j < b.len()
            && if letters {
                b[j].is_ascii_alphabetic()
            } else {
                b[j].is_ascii_digit()
            }
        {
            j += 1;
        }
        (j > start).then(|| (j, abs, &s[start..j]))
    };
    let col = |abs: bool, t: &str| -> Option<String> {
        let c = col_number(t).filter(|c| *c <= MAX_COL)? as i64;
        let c = if abs { c } else { c + dc };
        Some(if (1..=MAX_COL as i64).contains(&c) {
            format!("{}{}", if abs { "$" } else { "" }, col_name(c as u32))
        } else {
            "#REF!".into()
        })
    };
    let row = |abs: bool, t: &str| -> Option<String> {
        let r: i64 = t
            .parse()
            .ok()
            .filter(|r| (1..=MAX_ROW as i64).contains(r))?;
        let r = if abs { r } else { r + dr };
        Some(if (1..=MAX_ROW as i64).contains(&r) {
            format!("{}{r}", if abs { "$" } else { "" })
        } else {
            "#REF!".into()
        })
    };
    // A1
    if let Some((j, ca, ct)) = part(0, true) {
        if ct.len() <= 3 {
            if let Some((k, ra, rt)) = part(j, false) {
                let (c, r) = (col(ca, ct)?, row(ra, rt)?);
                return Some((
                    k,
                    if c == "#REF!" || r == "#REF!" {
                        "#REF!".into()
                    } else {
                        c + &r
                    },
                ));
            }
            // A:A
            if b.get(j) == Some(&b':')
                && let Some((k, ca2, ct2)) = part(j + 1, true)
                && ct2.len() <= 3
                && part(k, false).is_none()
            {
                return Some((k, format!("{}:{}", col(ca, ct)?, col(ca2, ct2)?)));
            }
        }
        return None;
    }
    // 1:1
    let (j, ra, rt) = part(0, false)?;
    if b.get(j) != Some(&b':') {
        return None;
    }
    let (k, ra2, rt2) = part(j + 1, false)?;
    Some((k, format!("{}:{}", row(ra, rt)?, row(ra2, rt2)?)))
}

fn col_number(letters: &str) -> Option<u32> {
    if letters.is_empty() || letters.len() > 3 {
        return None;
    }
    letters.bytes().try_fold(0u32, |n, c| {
        c.is_ascii_alphabetic()
            .then(|| n * 26 + (c.to_ascii_uppercase() - b'A') as u32 + 1)
    })
}

fn col_name(mut c: u32) -> String {
    let mut s = Vec::new();
    while c > 0 {
        let m = (c - 1) % 26;
        s.push(b'A' + m as u8);
        c = (c - 1) / 26;
    }
    s.reverse();
    String::from_utf8(s).unwrap_or_default()
}

fn a1(r: u32, c: u32) -> String {
    format!("{}{r}", col_name(c))
}

/// "B12" → (12, 2).
fn parse_ref(s: &str) -> Option<(u32, u32)> {
    let s = s.trim().replace('$', "");
    let split = s.find(|c: char| c.is_ascii_digit())?;
    let c = col_number(&s[..split])?;
    let r: u32 = s[split..].parse().ok()?;
    ((1..=MAX_ROW).contains(&r) && (1..=MAX_COL).contains(&c)).then_some((r, c))
}

fn parse_area(s: &str) -> Option<(u32, u32, u32, u32)> {
    let (a, b) = s.split_once(':').unwrap_or((s, s));
    let ((r1, c1), (r2, c2)) = (parse_ref(a)?, parse_ref(b)?);
    Some((r1.min(r2), c1.min(c2), r1.max(r2), c1.max(c2)))
}

// ---------------------------------------------------------------- values

#[derive(Debug, PartialEq)]
enum Input {
    Empty,
    Formula(String),
    Number(f64),
    Bool(bool),
    Text(String),
}

/// What a typed entry becomes, as Excel would read it. Dates become dates only in cells
/// formatted as dates, since a new format would mean changing the workbook's styles.
fn parse_input(s: &str, fmt: Fmt, date1904: bool) -> Input {
    if s.is_empty() {
        return Input::Empty;
    }
    if let Some(t) = s.strip_prefix('\'') {
        return Input::Text(t.into());
    }
    if s.len() > 1 && s.starts_with('=') {
        return Input::Formula(s[1..].into());
    }
    let t = s.trim();
    if t.eq_ignore_ascii_case("true") {
        return Input::Bool(true);
    }
    if t.eq_ignore_ascii_case("false") {
        return Input::Bool(false);
    }
    if let Some(n) = t.strip_suffix('%').and_then(number) {
        return Input::Number(n / 100.0);
    }
    if matches!(fmt, Fmt::Date | Fmt::DateTime | Fmt::Time)
        && let Some(n) = parse_date(t, date1904)
    {
        return Input::Number(n);
    }
    match number(t) {
        Some(n) => Input::Number(n),
        None => Input::Text(s.into()),
    }
}

fn number(t: &str) -> Option<f64> {
    let digits = t.trim_start_matches(['+', '-']);
    let plain = t
        .bytes()
        .all(|c| c.is_ascii_digit() || b"+-.eE".contains(&c))
        && t.bytes().any(|c| c.is_ascii_digit());
    // "007" is a code, not seven
    let code = digits.len() > 1 && digits.starts_with('0') && !digits.starts_with("0.");
    if !plain || code {
        return None;
    }
    t.parse::<f64>().ok().filter(|n| n.is_finite())
}

fn cell_xml(p: &str, r: u32, c: u32, style: Option<&str>, input: &Input) -> String {
    let s = style
        .map(|s| format!(r#" s="{}""#, escape(s)))
        .unwrap_or_default();
    let a = format!(r#"r="{}"{s}"#, a1(r, c));
    match input {
        Input::Empty if style.is_some() => format!("<{p}c {a}/>"),
        Input::Empty => String::new(),
        Input::Formula(f) => format!("<{p}c {a}><{p}f>{}</{p}f></{p}c>", escape(f)),
        Input::Number(n) => format!("<{p}c {a}><{p}v>{n}</{p}v></{p}c>"),
        Input::Bool(b) => format!(r#"<{p}c {a} t="b"><{p}v>{}</{p}v></{p}c>"#, *b as u8),
        Input::Text(t) => format!(
            r#"<{p}c {a} t="inlineStr"><{p}is><{p}t xml:space="preserve">{}</{p}t></{p}is></{p}c>"#,
            escape(&escape_ooxml(t))
        ),
    }
}

fn show_number(v: &str, fmt: Fmt, date1904: bool) -> String {
    let Ok(x) = v.trim().parse::<f64>() else {
        return v.to_string();
    };
    match fmt {
        Fmt::General => general(x),
        Fmt::Percent => format!("{}%", general(x * 100.0)),
        _ => show_date(x, fmt, date1904).unwrap_or_else(|| general(x)),
    }
}

/// A number with at most 15 significant digits, as Excel shows it.
fn general(x: f64) -> String {
    let r: f64 = format!("{x:.14e}").parse().unwrap_or(x);
    if r == 0.0 { "0".into() } else { format!("{r}") }
}

/// Days from 1970-01-01 to a date (H. Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + (m <= 2) as i64, m, d)
}

/// Day 0 of the workbook's calendar, in days from 1970. Excel's 1900 calendar counts a
/// 29 February 1900 that never was, so from day 61 on it is one day off from day 1.
fn epoch(serial_day: i64, date1904: bool) -> i64 {
    match (date1904, serial_day >= 61) {
        (true, _) => days_from_civil(1904, 1, 1),
        (false, true) => days_from_civil(1899, 12, 30),
        (false, false) => days_from_civil(1899, 12, 31),
    }
}

fn show_date(x: f64, fmt: Fmt, date1904: bool) -> Option<String> {
    if !(0.0..2_958_466.0).contains(&x) {
        return None;
    }
    let mut day = x.floor() as i64;
    let mut secs = ((x - x.floor()) * 86_400.0).round() as i64;
    if secs == 86_400 {
        day += 1;
        secs = 0;
    }
    let date = if !date1904 && day == 60 {
        "1900-02-29".to_string()
    } else {
        let (y, m, d) = civil_from_days(epoch(day, date1904) + day);
        format!("{y:04}-{m:02}-{d:02}")
    };
    let (h, mi, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    let time = if s == 0 {
        format!("{h:02}:{mi:02}")
    } else {
        format!("{h:02}:{mi:02}:{s:02}")
    };
    Some(match fmt {
        Fmt::Time => time,
        Fmt::DateTime => format!("{date} {time}"),
        _ => date,
    })
}

/// "2026-12-22", "2026-12-22 09:30", "09:30:15" → the workbook's serial number.
fn parse_date(t: &str, date1904: bool) -> Option<f64> {
    let (date, time) = match t.split_once(' ') {
        Some((d, t)) => (Some(d), Some(t.trim())),
        None if t.contains(':') => (None, Some(t)),
        None => (Some(t), None),
    };
    let mut serial = 0.0;
    if let Some(d) = date {
        let p: Vec<&str> = d.split('-').collect();
        let [y, m, dd] = p.as_slice() else {
            return None;
        };
        if y.len() != 4 {
            return None;
        }
        let (y, m, dd): (i64, i64, i64) = (y.parse().ok()?, m.parse().ok()?, dd.parse().ok()?);
        let days = days_from_civil(y, m, dd);
        if civil_from_days(days) != (y, m, dd) {
            return None; // 2026-02-30
        }
        let n = days - epoch(61, date1904);
        let n = if !date1904 && n < 61 {
            days - epoch(0, false)
        } else {
            n
        };
        if n < 0 {
            return None;
        }
        serial = n as f64;
    }
    if let Some(t) = time {
        let p: Vec<u32> = t
            .split(':')
            .map(|x| x.parse().ok())
            .collect::<Option<_>>()?;
        let (h, m, s) = match p.as_slice() {
            [h, m] => (*h, *m, 0),
            [h, m, s] => (*h, *m, *s),
            _ => return None,
        };
        if h > 23 || m > 59 || s > 59 {
            return None;
        }
        serial += (h * 3600 + m * 60 + s) as f64 / 86_400.0;
    }
    Some(serial)
}

fn styles(doc: &Document) -> Vec<Fmt> {
    let top = doc.root_element();
    let custom: HashMap<u32, Fmt> = kid(top, "numFmts")
        .into_iter()
        .flat_map(|n| kids(n, "numFmt"))
        .filter_map(|n| {
            let id = attr(n, "numFmtId")?.parse().ok()?;
            Some((id, fmt_of_code(attr(n, "formatCode")?)))
        })
        .collect();
    kid(top, "cellXfs")
        .into_iter()
        .flat_map(|n| kids(n, "xf"))
        .map(|xf| {
            let id: u32 = attr(xf, "numFmtId")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            custom.get(&id).copied().unwrap_or(match id {
                9 | 10 => Fmt::Percent,
                14..=17 | 27..=31 | 34..=36 | 50..=58 => Fmt::Date,
                18..=21 | 32 | 33 | 45..=47 => Fmt::Time,
                22 => Fmt::DateTime,
                _ => Fmt::General,
            })
        })
        .collect()
}

fn fmt_of_code(code: &str) -> Fmt {
    // the first section, without quoted text, [colours]/[locale] and \escapes
    let mut plain = String::new();
    let mut chars = code.chars();
    while let Some(c) = chars.next() {
        match c {
            ';' => break,
            '"' => {
                for c in chars.by_ref() {
                    if c == '"' {
                        break;
                    }
                }
            }
            '\\' | '_' | '*' => {
                chars.next();
            }
            '[' => {
                let inner: String = chars.by_ref().take_while(|&c| c != ']').collect();
                let l = inner.to_ascii_lowercase();
                if !l.is_empty() && l.chars().all(|c| "hms".contains(c)) {
                    plain.push('h'); // [h]:mm, a duration
                }
            }
            c => plain.push(c.to_ascii_lowercase()),
        }
    }
    let date = plain.contains('y') || plain.contains('d');
    let time = plain.contains('h') || plain.contains('s');
    match (date, time) {
        (true, true) => Fmt::DateTime,
        (true, false) => Fmt::Date,
        (false, true) => Fmt::Time,
        _ if plain.contains('%') => Fmt::Percent,
        _ => Fmt::General,
    }
}

// ---------------------------------------------------------------- XML helpers

fn parse(xml: &str) -> Result<Document<'_>> {
    Document::parse(xml).map_err(|_| bad())
}

fn kid<'a, 'i>(n: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    n.children()
        .find(|k| k.is_element() && k.tag_name().name() == name)
}

fn kids<'a, 'i: 'a>(n: Node<'a, 'i>, name: &'a str) -> impl Iterator<Item = Node<'a, 'i>> + 'a {
    n.children()
        .filter(move |k| k.is_element() && k.tag_name().name() == name)
}

/// An attribute by its local name, whatever its namespace (r:id is "id").
fn attr<'a>(n: Node<'a, '_>, name: &str) -> Option<&'a str> {
    n.attributes().find(|a| a.name() == name).map(|a| a.value())
}

/// The text of a shared or inline string: its runs, without phonetic guides.
fn rich_text(n: Node) -> String {
    let t: String = n
        .descendants()
        .filter(|d| d.is_element() && d.tag_name().name() == "t")
        .filter(|d| !d.ancestors().any(|a| a.tag_name().name() == "rPh"))
        .filter_map(|d| d.text())
        .collect();
    unescape_ooxml(&t)
}

/// OOXML writes some characters as `_xHHHH_`.
fn unescape_ooxml(s: &str) -> String {
    if !s.contains("_x") {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("_x") {
        out.push_str(&rest[..i]);
        let code = rest
            .get(i + 2..i + 7)
            .filter(|t| t.ends_with('_'))
            .and_then(|t| u32::from_str_radix(&t[..4], 16).ok())
            .and_then(char::from_u32);
        match code {
            Some(c) => {
                out.push(c);
                rest = &rest[i + 7..];
            }
            None => {
                out.push_str("_x");
                rest = &rest[i + 2..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn escape_ooxml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, c) in s.char_indices() {
        let literal = c == '_'
            && s[i..].len() >= 7
            && s[i + 1..].starts_with('x')
            && s[i + 2..i + 6].bytes().all(|b| b.is_ascii_hexdigit())
            && s[i + 6..].starts_with('_');
        if literal {
            out.push_str("_x005F_");
        } else if c.is_control() && !"\t\n\r".contains(c) {
            out.push_str(&format!("_x{:04X}_", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// "x:" when an element is written with a namespace prefix.
fn prefix<'s>(xml: &'s str, n: Node) -> &'s str {
    let start = n.range().start + 1;
    let name_end = xml[start..]
        .find(|c: char| c.is_whitespace() || c == '/' || c == '>')
        .map_or(xml.len(), |e| start + e);
    let qname = &xml[start..name_end];
    qname.find(':').map_or("", |i| &qname[..=i])
}

/// Where the start tag that begins at `from` ends (after its '>').
fn tag_end(xml: &str, from: usize) -> usize {
    let mut quote = None;
    for (i, c) in xml[from..].char_indices() {
        match (quote, c) {
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), c) if c == q => quote = None,
            (None, '>') => return from + i + 1,
            _ => {}
        }
    }
    xml.len()
}

fn drop_attr(tag: &str, name: &str) -> String {
    for q in ['"', '\''] {
        let key = format!(" {name}={q}");
        if let Some(i) = tag.find(&key)
            && let Some(len) = tag[i + key.len()..].find(q)
        {
            return format!("{}{}", &tag[..i], &tag[i + key.len() + len + 1..]);
        }
    }
    tag.to_string()
}

fn splice(src: &str, mut edits: Vec<(Range<usize>, String)>) -> String {
    edits.sort_by_key(|(r, _)| (r.start, r.end));
    let mut out = String::with_capacity(src.len() + 256);
    let mut pos = 0;
    for (r, text) in edits {
        out.push_str(&src[pos..r.start]);
        out.push_str(&text);
        pos = r.end;
    }
    out.push_str(&src[pos..]);
    out
}

/// Ask Excel to recalculate every formula when it opens the workbook.
fn full_calc_on_load(xml: &str) -> Result<String> {
    let doc = parse(xml)?;
    let top = doc.root_element();
    if let Some(cp) = kid(top, "calcPr") {
        if let Some(a) = cp.attributes().find(|a| a.name() == "fullCalcOnLoad") {
            return Ok(splice(xml, vec![(a.range_value(), "1".into())]));
        }
        let start = cp.range().start + 1;
        let at = xml[start..]
            .find(|c: char| c.is_whitespace() || c == '/' || c == '>')
            .map_or(xml.len(), |e| start + e);
        return Ok(splice(xml, vec![(at..at, r#" fullCalcOnLoad="1""#.into())]));
    }
    // calcPr comes right after these, in this order
    let after = [
        "definedNames",
        "externalReferences",
        "functionGroups",
        "sheets",
    ]
    .iter()
    .find_map(|n| kid(top, n))
    .ok_or_else(bad)?;
    let p = prefix(xml, top);
    let at = after.range().end;
    Ok(splice(
        xml,
        vec![(at..at, format!(r#"<{p}calcPr fullCalcOnLoad="1"/>"#))],
    ))
}

/// `xml` without the `element`s whose `key` attribute is `value`.
fn remove_elements(xml: &str, element: &str, key: &str, value: &str) -> Result<String> {
    let doc = parse(xml)?;
    let cuts = doc
        .descendants()
        .filter(|n| {
            n.is_element() && n.tag_name().name() == element && attr(*n, key) == Some(value)
        })
        .map(|n| (n.range(), String::new()))
        .collect();
    Ok(splice(xml, cuts))
}

struct Rel {
    id: String,
    kind: String,
    /// The part's path in the package, without a leading '/'.
    target: String,
}

fn rels(xml: &str, dir: &str) -> Result<Vec<Rel>> {
    let doc = parse(xml)?;
    Ok(kids(doc.root_element(), "Relationship")
        .filter(|r| attr(*r, "TargetMode") != Some("External"))
        .map(|r| Rel {
            id: attr(r, "Id").unwrap_or_default().into(),
            kind: attr(r, "Type").unwrap_or_default().into(),
            target: resolve(dir, attr(r, "Target").unwrap_or_default()),
        })
        .collect())
}

fn resolve(dir: &str, target: &str) -> String {
    let full = match target.strip_prefix('/') {
        Some(t) => t.to_string(),
        None => format!("{dir}{target}"),
    };
    let mut parts: Vec<&str> = Vec::new();
    for p in full.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    parts.join("/")
}

/// ("xl/", "workbook.xml")
fn split_path(path: &str) -> (&str, &str) {
    match path.rfind('/') {
        Some(i) => (&path[..=i], &path[i + 1..]),
        None => ("", path),
    }
}

/// The package with `changed` parts replaced and `removed` ones left out. Every other part
/// is copied as it is, still compressed.
fn write_zip(
    data: &[u8],
    changed: &HashMap<String, String>,
    removed: &HashSet<String>,
) -> Result<Vec<u8>> {
    let fail = |_| Error("could not write the spreadsheet".into());
    let mut zin = zip::ZipArchive::new(Cursor::new(data)).map_err(|_| bad())?;
    let mut out = zip::ZipWriter::new(Cursor::new(Vec::with_capacity(data.len() + 4096)));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for i in 0..zin.len() {
        let entry = zin.by_index_raw(i).map_err(|_| bad())?;
        let name = entry.name().map_err(|_| bad())?.to_string();
        if removed.contains(&name) {
            continue;
        }
        match changed.get(&name) {
            Some(xml) => {
                drop(entry);
                out.start_file(name, opts).map_err(fail)?;
                out.write_all(xml.as_bytes())?;
            }
            None => out.raw_copy_file(entry).map_err(fail)?,
        }
    }
    Ok(out.finish().map_err(fail)?.into_inner())
}

// ---------------------------------------------------------------- csv

struct Csv {
    rows: Vec<Vec<String>>,
    sep: char,
    newline: &'static str,
    bom: bool,
    ends_with_newline: bool,
}

fn csv_read(data: &[u8]) -> Result<Csv> {
    let bom = data.starts_with(b"\xEF\xBB\xBF");
    let text = std::str::from_utf8(&data[if bom { 3 } else { 0 }..])
        .map_err(|_| Error("this CSV is not UTF-8 text".into()))?;
    let first = text.lines().next().unwrap_or("");
    let sep = [',', ';', '\t']
        .into_iter()
        .max_by_key(|s| (first.matches(*s).count(), *s == ','))
        .unwrap_or(',');
    let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (quoted, c) {
            (true, '"') if chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            (true, '"') => quoted = false,
            (true, c) => field.push(c),
            (false, '"') if field.is_empty() => quoted = true,
            (false, c) if c == sep => row.push(std::mem::take(&mut field)),
            (false, '\r' | '\n') => {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
            }
            (false, c) => field.push(c),
        }
    }
    let ends_with_newline = text.ends_with(['\n', '\r']);
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    Ok(Csv {
        rows,
        sep,
        newline,
        bom,
        ends_with_newline,
    })
}

fn csv_open(name: &str, data: &[u8]) -> Result<Book> {
    let csv = csv_read(data)?;
    let mut cells = Vec::new();
    for (r, row) in csv.rows.iter().enumerate() {
        for (c, v) in row.iter().enumerate() {
            if !v.is_empty() {
                cells.push(Cell {
                    row: r as u32 + 1,
                    col: c as u32 + 1,
                    value: v.clone(),
                    formula: None,
                    locked: false,
                });
            }
        }
        if cells.len() > MAX_CELLS {
            return Err(Error(
                "this file is too large to edit here (over a million cells)".into(),
            ));
        }
    }
    let stem = std::path::Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Sheet1");
    Ok(Book {
        sheets: vec![Sheet {
            name: stem.into(),
            cells,
        }],
    })
}

fn csv_save(data: &[u8], edits: &[Edit]) -> Result<Vec<u8>> {
    let mut csv = csv_read(data)?;
    for e in edits {
        if e.sheet != 0 {
            return Err(Error("no such sheet".into()));
        }
        let (r, c) = (e.row as usize - 1, e.col as usize - 1);
        if csv.rows.len() <= r {
            csv.rows.resize(r + 1, Vec::new());
        }
        let row = &mut csv.rows[r];
        if row.len() <= c {
            row.resize(c + 1, String::new());
        }
        row[c] = e.input.clone(); // a CSV holds text: "=…" stays as typed
    }
    let sep = csv.sep.to_string();
    let field = |v: &String| {
        if v.contains([csv.sep, '"', '\n', '\r']) {
            format!("\"{}\"", v.replace('"', "\"\""))
        } else {
            v.clone()
        }
    };
    let lines: Vec<String> = csv
        .rows
        .iter()
        .map(|r| r.iter().map(field).collect::<Vec<_>>().join(&sep))
        .collect();
    let mut out = String::new();
    if csv.bom {
        out.push('\u{FEFF}');
    }
    out.push_str(&lines.join(csv.newline));
    if csv.ends_with_newline {
        out.push_str(csv.newline);
    }
    Ok(out.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NS: &str = r#"xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships""#;

    fn sample() -> Vec<u8> {
        let parts: Vec<(&str, String)> = vec![
            ("[Content_Types].xml", r#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="a"/><Override PartName="/xl/calcChain.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.calcChain+xml"/></Types>"#.into()),
            ("_rels/.rels", r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#.into()),
            ("xl/workbook.xml", format!(r#"<workbook {NS}><workbookPr/><sheets><sheet name="Budget" sheetId="1" r:id="rId1"/><sheet name="Chart" sheetId="3" r:id="rId9"/><sheet name="Other" sheetId="2" r:id="rId2"/></sheets><calcPr calcId="191029"/></workbook>"#)),
            ("xl/_rels/workbook.xml.rels", r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="/xl/worksheets/sheet2.xml"/><Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/chartsheet" Target="chartsheets/sheet1.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/><Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/><Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/calcChain" Target="calcChain.xml"/></Relationships>"#.into()),
            ("xl/sharedStrings.xml", format!(r#"<sst {NS}><si><t>Item</t></si><si><r><t>Rent </t></r><r><rPr><b/></rPr><t>&amp; bills</t></r><rPh><t>x</t></rPh></si><si><t>a_x000A_b</t></si></sst>"#)),
            ("xl/styles.xml", format!(r##"<styleSheet {NS}><numFmts><numFmt numFmtId="164" formatCode="&quot;due&quot; yyyy/mm/dd"/><numFmt numFmtId="165" formatCode="#,##0.00 &quot;h&quot;"/></numFmts><fills><fill><patternFill patternType="solid"/></fill></fills><cellXfs><xf numFmtId="0"/><xf numFmtId="14"/><xf numFmtId="10"/><xf numFmtId="164" fillId="0"/><xf numFmtId="165"/></cellXfs></styleSheet>"##)),
            ("xl/worksheets/sheet1.xml", format!(r#"<worksheet {NS}><dimension ref="A1:D6"/><sheetData><row r="1" spans="1:3"><c r="A1" t="s"><v>0</v></c><c r="B1" s="3"><v>45000</v></c></row><row r="2" spans="1:3"><c r="A2" t="s"><v>1</v></c><c r="B2" s="2"><v>0.125</v></c><c r="C2"><f>B2*2</f><v>0.25</v></c></row><row r="3"><c r="A3" t="inlineStr"><is><t>Food</t></is></c><c r="B3"><v>10</v></c><c r="C3"><f t="shared" ref="C3:C5" si="0">B3+$B$3</f><v>20</v></c></row><row r="4"><c r="B4" s="1"><v>45291.5</v></c><c r="C4"><f t="shared" si="0"/><v>1</v></c></row><row r="5"><c r="B5" s="4"><v>0.1</v></c><c r="C5"><f t="shared" si="0"/><v>2</v></c><c r="D5"><f t="array" ref="D5:D6">B5:B6*2</f><v>0.2</v></c></row><row r="6"><c r="A6" t="b"><v>1</v></c><c r="B6" t="str"><f>"x"&amp;A1</f><v>xItem</v></c><c r="C6" t="e"><v>#DIV/0!</v></c></row><row r="8"/></sheetData><mergeCells count="1"><mergeCell ref="A9:B9"/></mergeCells></worksheet>"#)),
            ("xl/worksheets/sheet2.xml", r#"<x:worksheet xmlns:x="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><x:sheetData/></x:worksheet>"#.to_string()),
            ("xl/chartsheets/sheet1.xml", "<chartsheet/>".into()),
            ("xl/calcChain.xml", format!(r#"<calcChain {NS}><c r="C2" i="1"/></calcChain>"#)),
            ("xl/charts/chart1.xml", "<chart>kept as it is</chart>".into()),
            ("xl/media/image1.png", "\u{89}PNG not really".into()),
        ];
        let mut buf = Cursor::new(Vec::new());
        let mut z = zip::ZipWriter::new(&mut buf);
        for (name, body) in parts {
            z.start_file(name, zip::write::SimpleFileOptions::default())
                .expect("start");
            z.write_all(body.as_bytes()).expect("write");
        }
        z.finish().expect("finish");
        buf.into_inner()
    }

    fn cell(b: &Book, s: usize, r: u32, c: u32) -> Option<&Cell> {
        b.sheets[s].cells.iter().find(|x| x.row == r && x.col == c)
    }

    fn v(b: &Book, s: usize, r: u32, c: u32) -> &str {
        cell(b, s, r, c).map_or("", |x| x.value.as_str())
    }

    fn part(data: &[u8], name: &str) -> Option<Vec<u8>> {
        let mut z = zip::ZipArchive::new(Cursor::new(data)).expect("zip");
        let mut f = z.by_name(name).ok()?;
        let mut out = Vec::new();
        f.read_to_end(&mut out).expect("read");
        Some(out)
    }

    fn edit(sheet: usize, at: &str, input: &str) -> Edit {
        let (row, col) = parse_ref(at).expect("ref");
        Edit {
            sheet,
            row,
            col,
            input: input.into(),
        }
    }

    #[test]
    fn reads_values_formats_and_formulas() {
        let b = open("a.xlsx", &sample()).expect("open");
        let names: Vec<_> = b.sheets.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["Budget", "Other"]); // the chart sheet has no cells
        assert_eq!(v(&b, 0, 1, 1), "Item");
        assert_eq!(v(&b, 0, 1, 2), "2023-03-15"); // a custom date format
        assert_eq!(v(&b, 0, 2, 1), "Rent & bills");
        assert_eq!(v(&b, 0, 2, 2), "12.5%");
        assert_eq!(v(&b, 0, 3, 1), "Food");
        assert_eq!(v(&b, 0, 4, 2), "2023-12-31"); // a date with a time, shown as a date
        assert_eq!(v(&b, 0, 5, 2), "0.1"); // "#,##0.00 "h"": a number, not a time
        assert_eq!(v(&b, 0, 6, 1), "TRUE");
        assert_eq!(v(&b, 0, 6, 2), "xItem");
        assert_eq!(v(&b, 0, 6, 3), "#DIV/0!");
        let f = |r, c| cell(&b, 0, r, c).and_then(|x| x.formula.clone());
        assert_eq!(f(2, 3).as_deref(), Some("=B2*2"));
        assert_eq!(f(3, 3).as_deref(), Some("=B3+$B$3"));
        assert_eq!(f(5, 3).as_deref(), Some("=B5+$B$3")); // a shared formula, moved
        assert!(cell(&b, 0, 5, 4).expect("D5").locked);
        assert!(!cell(&b, 0, 5, 3).expect("C5").locked);
        assert!(b.sheets[1].cells.is_empty());
        let t = text("a.xlsx", &sample()).expect("text");
        assert!(
            t.starts_with("Sheet: Budget\nItem\t2023-03-15\nRent & bills\t12.5%\t0.25\n"),
            "{t}"
        );
    }

    #[test]
    fn saves_only_what_changed() {
        let orig = sample();
        let edits = [
            edit(0, "A1", "Thing & <stuff>"),
            edit(0, "B1", "2026-12-22"), // a date cell: stays a date
            edit(0, "B3", "12.50"),
            edit(0, "C3", "=B3*3"), // the first cell of a shared formula
            edit(0, "A6", ""),
            edit(0, "E1", "007"),     // a new cell in a row
            edit(0, "A7", "new row"), // a row between rows 6 and 8
            edit(0, "B10", "50%"),    // a row after the last
            edit(1, "A1", "on a prefixed sheet"),
        ];
        let out = save("a.xlsx", &orig, &edits).expect("save");
        let b = open("a.xlsx", &out).expect("reopen");
        assert_eq!(v(&b, 0, 1, 1), "Thing & <stuff>");
        assert_eq!(v(&b, 0, 1, 2), "2026-12-22");
        assert_eq!(v(&b, 0, 3, 2), "12.5");
        assert_eq!(v(&b, 0, 1, 5), "007");
        assert_eq!(v(&b, 0, 7, 1), "new row");
        assert_eq!(v(&b, 0, 10, 2), "0.5");
        assert_eq!(v(&b, 1, 1, 1), "on a prefixed sheet");
        assert!(cell(&b, 0, 6, 1).is_none());
        let f = |r, c| cell(&b, 0, r, c).and_then(|x| x.formula.clone());
        assert_eq!(f(3, 3).as_deref(), Some("=B3*3"));
        assert_eq!(f(4, 3).as_deref(), Some("=B4+$B$3")); // the rest of the group keeps its own
        assert_eq!(f(5, 3).as_deref(), Some("=B5+$B$3"));
        assert_eq!(v(&b, 0, 5, 3), "2"); // with its saved result

        let sheet = String::from_utf8(part(&out, "xl/worksheets/sheet1.xml").expect("sheet"))
            .expect("utf8");
        assert!(
            sheet.contains(r#"<c r="B1" s="3"><v>46378</v></c>"#),
            "{sheet}"
        );
        assert!(sheet.contains(r#"<row r="1">"#)); // spans dropped where a cell was added
        assert!(sheet.contains(r#"<row r="2" spans="1:3">"#)); // untouched rows as they were
        assert!(sheet.contains(r#"<mergeCell ref="A9:B9"/>"#));
        assert!(!sheet.contains("si=\"0\""));
        let order: Vec<_> = ["r=\"6\"", "r=\"7\"", "r=\"8\"", "r=\"10\""]
            .iter()
            .map(|k| sheet.find(k).expect(k))
            .collect();
        assert!(order.windows(2).all(|w| w[0] < w[1]));
        assert!(
            String::from_utf8(part(&out, "xl/worksheets/sheet2.xml").expect("2"))
                .expect("u")
                .contains("<x:row r=\"1\"><x:c r=\"A1\" t=\"inlineStr\"><x:is>")
        );

        for same in [
            "xl/charts/chart1.xml",
            "xl/media/image1.png",
            "xl/styles.xml",
            "xl/sharedStrings.xml",
            "xl/chartsheets/sheet1.xml",
        ] {
            assert_eq!(part(&out, same), part(&orig, same), "{same}");
        }
        assert!(part(&out, "xl/calcChain.xml").is_none());
        let rels =
            String::from_utf8(part(&out, "xl/_rels/workbook.xml.rels").expect("rels")).expect("u");
        assert!(!rels.contains("calcChain") && rels.contains("sharedStrings"));
        let ct = String::from_utf8(part(&out, "[Content_Types].xml").expect("ct")).expect("u");
        assert!(!ct.contains("calcChain") && ct.contains("/xl/workbook.xml"));
        let wb = String::from_utf8(part(&out, "xl/workbook.xml").expect("wb")).expect("u");
        assert!(
            wb.contains(r#"<calcPr fullCalcOnLoad="1" calcId="191029"/>"#),
            "{wb}"
        );
        // saving again keeps working
        let again = save("a.xlsx", &out, &[edit(0, "A1", "x")]).expect("again");
        assert_eq!(v(&open("a.xlsx", &again).expect("open"), 0, 1, 1), "x");
    }

    /// Edits a workbook made by Excel and writes it next to it, to open in Excel:
    /// `SV_XLSX=C:\\path\\book.xlsx cargo test -p sv-client --lib real_workbook -- --ignored`
    #[test]
    #[ignore]
    fn real_workbook() {
        let path = std::env::var("SV_XLSX").expect("SV_XLSX");
        let data = std::fs::read(&path).expect("read");
        let before = open("a.xlsx", &data).expect("open");
        println!(
            "{:#?}",
            before.sheets[0]
                .cells
                .iter()
                .filter(|c| c.formula.is_some())
                .collect::<Vec<_>>()
        );
        let edits = [
            edit(0, "A2", "Groceries"),
            edit(0, "B2", "250"),
            edit(0, "C1", "=B1*3"),
            edit(0, "C4", "=B4*10"), // inside the shared formula Excel made for C2:C5
            edit(0, "D1", "2026-12-22"),
            edit(0, "D2", "50%"),
            edit(0, "E1", "new"),
            edit(0, "A8", "row 8"),
        ];
        let out = save("a.xlsx", &data, &edits).expect("save");
        std::fs::write(path.replace(".xlsx", ".edited.xlsx"), out).expect("write");
    }

    #[test]
    fn refuses_what_only_excel_can_change() {
        let e = save("a.xlsx", &sample(), &[edit(0, "D6", "1")]).expect_err("array");
        assert!(e.0.contains("D6 is part of an array formula"));
        assert!(save("a.xlsx", &sample(), &[edit(5, "A1", "1")]).is_err());
        assert!(
            save(
                "a.xlsx",
                &sample(),
                &[Edit {
                    sheet: 0,
                    row: 0,
                    col: 1,
                    input: "x".into()
                }]
            )
            .is_err()
        );
        assert!(
            open("a.xlsx", b"\xD0\xCF\x11\xE0rest")
                .expect_err("ole")
                .0
                .contains("password")
        );
        assert!(open("a.xlsx", b"not a zip").is_err());
        assert_eq!(save("a.xlsx", b"anything", &[]).expect("none"), b"anything");
    }

    #[test]
    fn formulas_move_like_excel() {
        let s = |f, dr, dc| shift_formula(f, dr, dc);
        assert_eq!(s("A1+$B$2+B$3+$C4", 1, 1), "B2+$B$2+C$3+$C5");
        assert_eq!(s("SUM(A1:B2)*LOG10(A1)", 2, 0), "SUM(A3:B4)*LOG10(A3)");
        assert_eq!(
            s("Sheet1!A1+'My Sheet 2'!B2&\"A1\"", 1, 0),
            "Sheet1!A2+'My Sheet 2'!B3&\"A1\""
        );
        assert_eq!(
            s("SUM(A:A)+SUM(1:2)+Table1[Col A1]", 1, 1),
            "SUM(B:B)+SUM(2:3)+Table1[Col A1]"
        );
        assert_eq!(s("TAX2025*2+A1", 0, 0), "TAX2025*2+A1");
        assert_eq!(s("my_name1+X1Y", 1, 0), "my_name1+X1Y");
        assert_eq!(s("A1", -1, 0), "#REF!");
        assert_eq!(s("Ünï+A1", 1, 0), "Ünï+A2");
    }

    #[test]
    fn typed_entries_and_dates() {
        let p = |s| parse_input(s, Fmt::General, false);
        assert_eq!(p(""), Input::Empty);
        assert_eq!(p("=A1"), Input::Formula("A1".into()));
        assert_eq!(p("="), Input::Text("=".into()));
        assert_eq!(p("'=A1"), Input::Text("=A1".into()));
        assert_eq!(p(" 12.5 "), Input::Number(12.5));
        assert_eq!(p("-3e2"), Input::Number(-300.0));
        assert_eq!(p("007"), Input::Text("007".into()));
        assert_eq!(p("0.5"), Input::Number(0.5));
        assert_eq!(p("inf"), Input::Text("inf".into()));
        assert_eq!(p("7%"), Input::Number(0.07));
        assert_eq!(p("true"), Input::Bool(true));
        assert_eq!(p("2026-12-22"), Input::Text("2026-12-22".into()));
        let d = |s, f| parse_input(s, f, false);
        assert_eq!(d("2023-03-15", Fmt::Date), Input::Number(45000.0));
        assert_eq!(d("1900-01-01", Fmt::Date), Input::Number(1.0));
        assert_eq!(d("1900-03-01", Fmt::Date), Input::Number(61.0));
        assert_eq!(d("2026-02-30", Fmt::Date), Input::Text("2026-02-30".into()));
        assert_eq!(d("12:00", Fmt::Time), Input::Number(0.5));
        assert_eq!(
            parse_input("1904-01-02", Fmt::Date, true),
            Input::Number(1.0)
        );
        for (x, want) in [
            (1.0, "1900-01-01"),
            (59.0, "1900-02-28"),
            (60.0, "1900-02-29"),
            (61.0, "1900-03-01"),
            (45000.0, "2023-03-15"),
        ] {
            assert_eq!(show_number(&x.to_string(), Fmt::Date, false), want);
        }
        assert_eq!(show_number("0.75", Fmt::Time, false), "18:00");
        assert_eq!(
            show_number("45000.25", Fmt::DateTime, false),
            "2023-03-15 06:00"
        );
        assert_eq!(show_number("0", Fmt::Date, true), "1904-01-01");
        assert_eq!(
            show_number("0.30000000000000004", Fmt::General, false),
            "0.3"
        );
        assert_eq!(show_number("-0", Fmt::General, false), "0");
        assert_eq!(
            show_number("123456789012", Fmt::General, false),
            "123456789012"
        );
        for code in ["yyyy-mm-dd", "d/m/yy", "[$-409]mmmm d, yyyy"] {
            assert_eq!(fmt_of_code(code), Fmt::Date, "{code}");
        }
        assert_eq!(fmt_of_code("h:mm AM/PM"), Fmt::Time);
        assert_eq!(fmt_of_code("[h]:mm"), Fmt::Time);
        assert_eq!(fmt_of_code("0.0%"), Fmt::Percent);
        assert_eq!(fmt_of_code("[Red]#,##0;\"days\""), Fmt::General);
        assert_eq!(fmt_of_code("_(* #,##0_);_(* (#,##0)"), Fmt::General);
    }

    #[test]
    fn ooxml_escapes() {
        assert_eq!(unescape_ooxml("a_x000A_b_x00zz_"), "a\nb_x00zz_");
        assert_eq!(escape_ooxml("a_x000A_b\u{1}"), "a_x005F_x000A_b_x0001_");
        assert_eq!(
            unescape_ooxml(&escape_ooxml("a_x000A_b\u{1}")),
            "a_x000A_b\u{1}"
        );
    }

    #[test]
    fn csv_round_trip() {
        let data =
            "\u{FEFF}name;note\r\n\"Smith; J\";\"said \"\"hi\"\"\"\r\nLee;\"two\r\nlines\"\r\n"
                .as_bytes();
        let b = open("people.csv", data).expect("open");
        assert_eq!(b.sheets[0].name, "people");
        assert_eq!(v(&b, 0, 2, 1), "Smith; J");
        assert_eq!(v(&b, 0, 2, 2), "said \"hi\"");
        assert_eq!(v(&b, 0, 3, 2), "two\r\nlines");
        assert_eq!(
            save("people.csv", data, &[edit(0, "A1", "name")]).expect("same"),
            data
        );
        let out = save(
            "people.csv",
            data,
            &[edit(0, "C3", "=1+1"), edit(0, "A5", "x;y")],
        )
        .expect("save");
        assert_eq!(
            String::from_utf8(out).expect("utf8"),
            "\u{FEFF}name;note\r\n\"Smith; J\";\"said \"\"hi\"\"\"\r\nLee;\"two\r\nlines\";=1+1\r\n\r\n\"x;y\"\r\n"
        );
        let plain = save("a.csv", b"a,b", &[edit(0, "B1", "c")]).expect("plain");
        assert_eq!(plain, b"a,c");
        assert!(open("a.csv", &[0xff, 0xfe]).is_err());
    }
}
