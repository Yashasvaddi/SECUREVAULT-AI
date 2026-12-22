//! Text extraction for documents: TXT/MD/CSV, PDF, DOCX and XLSX. Runs on the client only.

use std::io::{Cursor, Read};

use crate::{Error, Result};

/// Largest `word/document.xml` we will inflate (a zip bomb guard).
const MAX_DOCX_XML: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Text,
    Pdf,
    Docx,
    Xlsx,
    Image,
    Other,
}

impl Kind {
    pub fn of(name: &str) -> Self {
        match crate::vault::ext_of(name).as_str() {
            "txt" | "md" | "markdown" | "csv" => Self::Text,
            "pdf" => Self::Pdf,
            "docx" => Self::Docx,
            "xlsx" => Self::Xlsx,
            "jpg" | "jpeg" | "png" | "webp" | "gif" | "bmp" => Self::Image,
            _ => Self::Other,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Pdf => "pdf",
            Self::Docx => "docx",
            Self::Xlsx => "xlsx",
            Self::Image => "image",
            Self::Other => "other",
        }
    }
}

/// A file name for a picked file. `given` is the name Android tells for it, if any. Without one,
/// `link` often carries it: a path or, on Android, a `content://` URI
/// (`…/document/primary%3ADownload%2Freport.pdf`). Else (`…/document/msf%3A123`) it is generic.
/// A missing extension is told from the bytes.
pub fn upload_name(given: Option<&str>, link: &str, data: &[u8]) -> String {
    // only the last part, and nothing invisible: another app chose this name
    let given = given.map(|n| {
        let last = n.rsplit(['/', '\\']).next().unwrap_or_default();
        last.replace(char::is_control, "").trim().to_string()
    });
    let given = given.filter(|n| !n.is_empty());
    let decoded = percent_decode(link);
    let last = given.as_deref().unwrap_or_else(|| {
        decoded
            .rsplit(['/', '\\', ':'])
            .next()
            .unwrap_or_default()
            .trim()
    });
    if Kind::of(last) != Kind::Other || has_extension(last) {
        return last.to_string();
    }
    let (generic, ext) = if data.starts_with(b"\xFF\xD8\xFF") {
        ("Photo from phone", "jpg")
    } else if data.starts_with(b"\x89PNG") {
        ("Image from phone", "png")
    } else if data.starts_with(b"%PDF-") {
        ("Document from phone", "pdf")
    } else if data.starts_with(b"PK\x03\x04") && data.windows(5).any(|w| w == b"word/") {
        ("Document from phone", "docx")
    } else if data.starts_with(b"PK\x03\x04") && data.windows(3).any(|w| w == b"xl/") {
        ("Spreadsheet from phone", "xlsx")
    } else if std::str::from_utf8(data).is_ok() {
        ("Document from phone", "txt")
    } else {
        ("Document from phone", "bin")
    };
    format!("{}.{ext}", given.as_deref().unwrap_or(generic))
}

fn has_extension(name: &str) -> bool {
    matches!(name.rsplit_once('.'), Some((stem, ext))
        if !stem.is_empty() && (1..=5).contains(&ext.len()) && ext.chars().all(|c| c.is_ascii_alphanumeric()))
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        match (
            b[i],
            b.get(i + 1).copied().and_then(hex),
            b.get(i + 2).copied().and_then(hex),
        ) {
            (b'%', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            (c, _, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The document's text, or `Ok(None)` for unsupported types.
pub fn text(name: &str, data: &[u8]) -> Result<Option<String>> {
    match Kind::of(name) {
        Kind::Text => std::str::from_utf8(data)
            .map(|s| Some(s.to_string()))
            .map_err(|_| Error("not valid UTF-8 text".into())),
        Kind::Pdf => pdf(data).map(Some),
        Kind::Docx => docx(data).map(Some),
        Kind::Xlsx => crate::sheet::text(name, data).map(Some),
        Kind::Image | Kind::Other => Ok(None),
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
    fn upload_names() {
        let n = |link: &str, data: &[u8]| upload_name(None, link, data);
        let given = |name, data| upload_name(Some(name), "content://x/document/msf%3A7", data);
        assert_eq!(given("Marks 10:30.pdf", b""), "Marks 10:30.pdf");
        assert_eq!(given("Trip plan", b"%PDF-1.7"), "Trip plan.pdf");
        assert_eq!(given("../../a\n.pdf", b""), "a.pdf");
        assert_eq!(given(" ", b"%PDF-1.7"), "Document from phone.pdf");
        assert_eq!(n(r"C:\Users\a\Notes.md", b"x"), "Notes.md");
        assert_eq!(
            n(
                "content://com.android.externalstorage.documents/document/primary%3ADownload%2FTrip%20plan.pdf",
                b""
            ),
            "Trip plan.pdf"
        );
        assert_eq!(
            n(
                "content://com.android.providers.downloads.documents/document/msf%3A1000000033",
                b"%PDF-1.7"
            ),
            "Document from phone.pdf"
        );
        assert_eq!(
            n(
                "content://media/document/document%3A12",
                b"PK\x03\x04....word/document.xml"
            ),
            "Document from phone.docx"
        );
        assert_eq!(
            n("content://x/document/7", b"plain notes"),
            "Document from phone.txt"
        );
        assert_eq!(
            n("content://x/document/7", &[0xff, 0x00]),
            "Document from phone.bin"
        );
        assert_eq!(
            n("content://x/raw%3A%2Fstorage%2Fphoto.jpeg", b""),
            "photo.jpeg"
        );
        assert_eq!(
            n("content://x/document/8", b"\xFF\xD8\xFF\xE0"),
            "Photo from phone.jpg"
        );
        assert_eq!(percent_decode("a%2Fb%zz%4"), "a/b%zz%4");
    }

    #[test]
    fn kinds() {
        assert_eq!(Kind::of("a.MD"), Kind::Text);
        assert_eq!(Kind::of("a.pdf"), Kind::Pdf);
        assert_eq!(Kind::of("a.docx"), Kind::Docx);
        assert_eq!(Kind::of("a.XLSX"), Kind::Xlsx);
        assert_eq!(Kind::of("a.PNG"), Kind::Image);
        assert_eq!(Kind::of("a.heic"), Kind::Other);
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
