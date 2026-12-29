use std::collections::HashSet;
use std::sync::OnceLock;

/// Valid 3-digit Vietnamese province/municipality codes for 12-digit CCCD.
const VN_PROVINCES: &[&str] = &[
    "001", "002", "004", "006", "008", "010", "011", "012", "014", "015", "017", "019", "020",
    "022", "024", "025", "026", "027", "030", "031", "033", "034", "035", "036", "037", "038",
    "040", "042", "044", "045", "046", "048", "049", "051", "052", "054", "056", "058", "060",
    "062", "064", "066", "067", "068", "070", "072", "074", "075", "077", "079", "080", "082",
    "083", "084", "086", "087", "089", "091", "092", "093", "094", "095", "096",
];

fn province_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| VN_PROVINCES.iter().copied().collect())
}

/// Validates a payment card number with Luhn mod-10 (13–19 digits).
pub fn luhn_valid(v: &str) -> bool {
    let digits: Vec<u32> = v.bytes().filter(u8::is_ascii_digit).map(|b| (b - b'0') as u32).collect();
    if digits.len() < 13 || digits.len() > 19 {
        return false;
    }
    // Reject all-identical digits like 0000000000000000.
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    let mut sum = 0u32;
    let mut alt = false;
    for &d in digits.iter().rev() {
        let mut n = d;
        if alt {
            n *= 2;
            if n > 9 {
                n -= 9;
            }
        }
        sum += n;
        alt = !alt;
    }
    sum % 10 == 0
}

/// Validates an IBAN via ISO 7064 mod-97.
pub fn iban_valid(v: &str) -> bool {
    let clean: Vec<u8> = v
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| b.to_ascii_uppercase())
        .collect();
    if clean.len() < 15 || clean.len() > 34 {
        return false;
    }
    if !clean[0].is_ascii_alphabetic()
        || !clean[1].is_ascii_alphabetic()
        || !clean[2].is_ascii_digit()
        || !clean[3].is_ascii_digit()
    {
        return false;
    }
    let mut rem = 0u32;
    for &ch in clean[4..].iter().chain(&clean[..4]) {
        if ch.is_ascii_digit() {
            rem = (rem * 10 + (ch - b'0') as u32) % 97;
        } else if ch.is_ascii_uppercase() {
            let num = (ch - b'A' + 10) as u32;
            rem = (rem * 10 + num / 10) % 97;
            rem = (rem * 10 + num % 10) % 97;
        } else {
            return false;
        }
    }
    rem == 1
}

/// Validates a 12-digit Vietnamese Citizen ID (CCCD).
pub fn cccd_valid(v: &str) -> bool {
    let digits: String = v.chars().filter(char::is_ascii_digit).collect();
    if digits.len() != 12 {
        return false;
    }
    let b = digits.as_bytes();
    province_set().contains(&digits[..3]) && matches!(b[3], b'0'..=b'3')
}

/// Shannon entropy in bits per byte. Used to avoid masking placeholder strings like `xxxxxxxx`.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut freq = [0u32; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        freq[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Returns true if a string looks like a common non-secret placeholder (e.g. `YOUR_API_KEY`, `example`, `xxxx`).
pub fn is_placeholder_secret(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    if lower.len() < 6 {
        return true;
    }
    if lower.starts_with("your_")
        || lower.starts_with("replace_")
        || lower.starts_with("example")
        || lower.starts_with("dummy")
        || lower.starts_with("placeholder")
        || lower.contains("changeme")
        || lower.contains("redacted")
        || lower.contains("xxxx")
        || lower.contains("****")
    {
        return true;
    }
    // Single repeated character
    let first = lower.as_bytes()[0];
    lower.bytes().all(|b| b == first)
}

/// Strips Vietnamese diacritics and maps đ/Đ to d/D for syllable and exclusion checks.
pub fn deaccent_vi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let mapped = match ch {
            'à' | 'á' | 'ạ' | 'ả' | 'ã' | 'â' | 'ầ' | 'ấ' | 'ậ' | 'ẩ' | 'ẫ' | 'ă' | 'ằ' | 'ắ'
            | 'ặ' | 'ẳ' | 'ẵ' => 'a',
            'À' | 'Á' | 'Ạ' | 'Ả' | 'Ã' | 'Â' | 'Ầ' | 'Ấ' | 'Ậ' | 'Ẩ' | 'Ẫ' | 'Ă' | 'Ằ' | 'Ắ'
            | 'Ặ' | 'Ẳ' | 'Ẵ' => 'A',
            'è' | 'é' | 'ẹ' | 'ẻ' | 'ẽ' | 'ê' | 'ề' | 'ế' | 'ệ' | 'ể' | 'ễ' => 'e',
            'È' | 'É' | 'Ẹ' | 'Ẻ' | 'Ẽ' | 'Ê' | 'Ề' | 'Ế' | 'Ệ' | 'Ể' | 'Ễ' => 'E',
            'ì' | 'í' | 'ị' | 'ỉ' | 'ĩ' => 'i',
            'Ì' | 'Í' | 'Ị' | 'Ỉ' | 'Ĩ' => 'I',
            'ò' | 'ó' | 'ọ' | 'ỏ' | 'õ' | 'ô' | 'ồ' | 'ố' | 'ộ' | 'ổ' | 'ỗ' | 'ơ' | 'ờ' | 'ớ'
            | 'ợ' | 'ở' | 'ỡ' => 'o',
            'Ò' | 'Ó' | 'Ọ' | 'Ỏ' | 'Õ' | 'Ô' | 'Ồ' | 'Ố' | 'Ộ' | 'Ổ' | 'Ỗ' | 'Ơ' | 'Ờ' | 'Ớ'
            | 'Ợ' | 'Ở' | 'Ỡ' => 'O',
            'ù' | 'ú' | 'ụ' | 'ủ' | 'ũ' | 'ư' | 'ừ' | 'ứ' | 'ự' | 'ử' | 'ữ' => 'u',
            'Ù' | 'Ú' | 'Ụ' | 'Ủ' | 'Ũ' | 'Ư' | 'Ừ' | 'Ứ' | 'Ự' | 'Ử' | 'Ữ' => 'U',
            'ỳ' | 'ý' | 'ỵ' | 'ỷ' | 'ỹ' => 'y',
            'Ỳ' | 'Ý' | 'Ỵ' | 'Ỷ' | 'Ỹ' => 'Y',
            'đ' => 'd',
            'Đ' => 'D',
            // Skip combining diacritic marks (NFD)
            '\u{0300}'..='\u{036f}' => continue,
            other => other,
        };
        out.push(mapped);
    }
    out
}

/// Validates whether every whitespace-separated word fits Vietnamese syllable phonotactics.
pub fn is_vn_name(v: &str) -> bool {
    static SYL: OnceLock<regex::Regex> = OnceLock::new();
    let re = SYL.get_or_init(|| {
        regex::Regex::new(r"^(ngh|ng|nh|ch|gh|gi|kh|ph|qu|th|tr|[bcdghklmnprstvx])?[aeiouy]{1,3}(nh|ng|ch|[cmnpt])?$")
            .expect("valid VN syllable regex")
    });
    let mut count = 0usize;
    for w in v.split(|c: char| c == ' ' || c == '\u{00A0}' || c == '\t').filter(|s| !s.is_empty()) {
        let d = deaccent_vi(w).to_ascii_lowercase();
        if d.len() > 7 || !re.is_match(&d) {
            return false;
        }
        count += 1;
    }
    count >= 2
}

/// Normalizes a detected value for canonical deduplication in reversible tokenization.
pub fn norm_key(category: &str, value: &str) -> String {
    match category {
        "PHONE" => {
            let mut d: String = value.chars().filter(char::is_ascii_digit).collect();
            if d.starts_with("84") && d.len() >= 11 {
                d = format!("0{}", &d[2..]);
            } else if d.len() == 9 && !d.starts_with('0') {
                d = format!("0{d}");
            }
            d
        }
        "EMAIL" => value.trim().to_ascii_lowercase(),
        "VN_CCCD" | "VN_CMND" | "NATIONAL_ID" | "SSN" | "MY_NUMBER" | "TAX_ID" | "BANK_ACCOUNT"
        | "CARD" => value.chars().filter(char::is_ascii_digit).collect(),
        _ => value
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase(),
    }
}
