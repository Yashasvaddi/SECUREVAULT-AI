//! Text extraction for documents: TXT/MD/CSV, PDF and DOCX. Runs on the client only.

use std::io::{Cursor, Read};

use crate::{Error, Result};

/// Largest `word/document.xml` we will inflate (a zip bomb guard).
const MAX_DOCX_XML: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Text,
    Pdf,
    Docx,
    Other,
}

impl Kind {
    pub fn of(name: &str) -> Self {
        match crate::vault::ext_of(name).as_str() {
            "txt" | "md" | "markdown" | "csv" => Self::Text,
            "pdf" => Self::Pdf,
            "docx" => Self::Docx,
            _ => Self::Other,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Pdf => "pdf",
            Self::Docx => "docx",
            Self::Other => "other",
        }
    }
}

/// The document's text, or `Ok(None)` for unsupported types.
pub fn text(name: &str, data: &[u8]) -> Result<Option<String>> {
    match Kind::of(name) {
        Kind::Text => std::str::from_utf8(data)
            .map(|s| Some(s.to_string()))
            .map_err(|_| Error("not valid UTF-8 text".into())),
        Kind::Pdf => pdf(data).map(Some),
        Kind::Docx => docx(data).map(Some),
        Kind::Other => Ok(None),
    }
}

fn pdf(data: &[u8]) -> Result<String> {
    // pdf-extract can panic on unusual files; a bad PDF must not take the app down.
    let r = std::panic::catch_unwind(|| pdf_extract::extract_text_from_mem(data));
    match r {
        Ok(Ok(t)) if !t.trim().is_empty() => Ok(t),
        Ok(Ok(_)) => Err(Error(
            "the PDF has no extractable text (scanned PDFs need OCR)".into(),
        )),
        _ => Err(Error("could not read text from this PDF".into())),
    }
}

fn docx(data: &[u8]) -> Result<String> {
    let bad = || Error("could not read this DOCX file".into());
    let mut zip = zip::ZipArchive::new(Cursor::new(data)).map_err(|_| bad())?;
    let entry = zip.by_name("word/document.xml").map_err(|_| bad())?;
    let mut xml = String::new();
    entry
        .take(MAX_DOCX_XML + 1)
        .read_to_string(&mut xml)
        .map_err(|_| bad())?;
    if xml.len() as u64 > MAX_DOCX_XML {
        return Err(Error("DOCX text is too large".into()));
    }
    Ok(docx_xml_text(&xml))
}

/// Text runs (`<w:t>`), tabs, line breaks and paragraph ends from WordprocessingML.
fn docx_xml_text(xml: &str) -> String {
    let mut out = String::new();
    let mut rest = xml;
    while let Some(lt) = rest.find('<') {
        let Some(gt) = rest[lt..].find('>') else {
            break;
        };
        let tag = &rest[lt + 1..lt + gt];
        rest = &rest[lt + gt + 1..];
        let name = tag.split([' ', '/']).next().unwrap_or("");
        match name {
            "w:t" if !tag.ends_with('/') => {
                let end = rest.find('<').unwrap_or(rest.len());
                out.push_str(&unescape(&rest[..end]));
                rest = &rest[end..];
            }
            "w:tab" => out.push('\t'),
            "w:br" | "w:cr" => out.push('\n'),
            "" if tag == "/w:p" => out.push('\n'),
            _ => {}
        }
    }
    out
}

fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(semi) = rest.find(';') else { break };
        let ent = &rest[1..semi];
        let ch = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => ent
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| ent.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match ch {
            Some(c) => {
                out.push(c);
                rest = &rest[semi + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn kinds() {
        assert_eq!(Kind::of("a.MD"), Kind::Text);
        assert_eq!(Kind::of("a.pdf"), Kind::Pdf);
        assert_eq!(Kind::of("a.docx"), Kind::Docx);
        assert_eq!(Kind::of("a.png"), Kind::Other);
        assert_eq!(text("a.png", b"x").ok(), Some(None));
        assert!(text("a.txt", &[0xff, 0xfe]).is_err());
    }

    #[test]
    fn docx_text() {
        let xml = r#"<w:document><w:body><w:p><w:r><w:t>Hello</w:t></w:r><w:r><w:tab/><w:t xml:space="preserve"> A &amp; B &#x263A;</w:t></w:r></w:p><w:p><w:r><w:t>Line2</w:t><w:br/><w:t/><w:tbl/></w:r></w:p></w:body></w:document>"#;
        assert_eq!(docx_xml_text(xml), "Hello\t A & B \u{263A}\nLine2\n\n");
        assert_eq!(unescape("a &bogus; &lt;b&gt; &"), "a &bogus; <b> &");

        let mut buf = Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            z.start_file(
                "word/document.xml",
                zip::write::SimpleFileOptions::default(),
            )
            .expect("start");
            z.write_all(xml.as_bytes()).expect("write");
            z.finish().expect("finish");
        }
        assert_eq!(
            text("x.docx", buf.get_ref()).ok().flatten().as_deref(),
            Some("Hello\t A & B \u{263A}\nLine2\n\n")
        );
        assert!(text("x.docx", b"not a zip").is_err());
    }

    /// A minimal valid one-page PDF with a text object (xref offsets computed).
    fn tiny_pdf(text: &str) -> Vec<u8> {
        let stream = format!("BT /F1 12 Tf 72 720 Td ({text}) Tj ET");
        let objs = [
            "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>".to_string(),
            format!("<< /Length {} >>\nstream\n{stream}\nendstream", stream.len()),
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_string(),
        ];
        let mut out = b"%PDF-1.4\n".to_vec();
        let mut offsets = Vec::new();
        for (i, o) in objs.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n{o}\nendobj\n", i + 1).as_bytes());
        }
        let xref = out.len();
        out.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes(),
        );
        for off in offsets {
            out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                objs.len() + 1
            )
            .as_bytes(),
        );
        out
    }

    #[test]
    fn pdf_text() {
        let t = text("a.pdf", &tiny_pdf("Hello SecureVault PDF"))
            .ok()
            .flatten()
            .unwrap_or_default();
        assert!(t.contains("Hello SecureVault PDF"), "{t:?}");
    }

    #[test]
    fn bad_pdf_is_an_error_not_a_panic() {
        assert!(text("x.pdf", b"%PDF-1.4 garbage").is_err());
    }
}
