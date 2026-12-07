/// Builds a safe `Content-Disposition` value for an arbitrary (possibly Arabic)
/// filename. The ASCII fallback strips quotes/control characters, while
/// `filename*` carries the exact UTF-8 name per RFC 5987.
pub fn content_disposition(filename: &str) -> String {
    disposition("attachment", filename)
}

/// Same as [`content_disposition`] but for inline previews.
pub fn inline_content_disposition(filename: &str) -> String {
    disposition("inline", filename)
}

fn disposition(kind: &str, filename: &str) -> String {
    let fallback: String = filename
        .chars()
        .map(|c| {
            if c.is_ascii() && !c.is_control() && c != '"' && c != '\\' {
                c
            } else {
                '_'
            }
        })
        .collect();

    format!(
        "{}; filename=\"{}\"; filename*=UTF-8''{}",
        kind,
        fallback,
        percent_encode(filename)
    )
}

pub(crate) fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{:02X}", byte)),
        }
    }
    out
}
