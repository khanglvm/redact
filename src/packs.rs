use crate::rules::{BoundaryMode, PackSpec, PresetSpec, RuleKind, RuleSpec, ValidatorKind};
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Registry holding built-in and consumer-registered reusable packs and presets.
#[derive(Debug, Clone, Default)]
pub struct Registry {
    packs: BTreeMap<String, PackSpec>,
    presets: BTreeMap<String, PresetSpec>,
}

impl Registry {
    /// Creates an empty registry with no built-in packs (for fully custom setups).
    pub fn empty() -> Self {
        Self::default()
    }

    /// Creates a registry pre-populated with all built-in reusable packs and presets.
    pub fn with_builtins() -> Self {
        builtin_registry().clone()
    }

    pub fn register_pack(&mut self, pack: PackSpec) {
        self.packs.insert(pack.id.clone(), pack);
    }

    pub fn register_preset(&mut self, preset: PresetSpec) {
        self.presets.insert(preset.id.clone(), preset);
    }

    pub fn pack(&self, id: &str) -> Option<&PackSpec> {
        self.packs.get(id)
    }

    pub fn preset(&self, id: &str) -> Option<&PresetSpec> {
        self.presets.get(id)
    }

    pub fn packs(&self) -> impl Iterator<Item = &PackSpec> {
        self.packs.values()
    }

    pub fn presets(&self) -> impl Iterator<Item = &PresetSpec> {
        self.presets.values()
    }
}

/// Shared read-only singleton of the built-in pack and preset registry.
pub fn builtin_registry() -> &'static Registry {
    static REG: OnceLock<Registry> = OnceLock::new();
    REG.get_or_init(|| {
        let mut r = Registry::empty();
        r.register_pack(pack_secrets());
        r.register_pack(pack_credentials());
        r.register_pack(pack_pii_strict());
        r.register_pack(pack_pii_contact());
        r.register_pack(pack_pii_vn());
        r.register_pack(pack_pii_us());
        r.register_pack(pack_pii_jp());
        r.register_pack(pack_names_vn());
        r.register_pack(pack_network());

        // Generic, global presets composed purely from packs
        r.register_preset(PresetSpec {
            id: "default".into(),
            description: "High-precision secrets, credentials, and checksum-validated PII".into(),
            packs: vec!["secrets".into(), "credentials".into(), "pii-strict".into()],
            disable_rules: Vec::new(),
            allow_values: Vec::new(),
            allow_patterns: vec![
                // UUIDs should never be misread as secrets or numeric IDs.
                r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
                    .into(),
            ],
        });
        r.register_preset(PresetSpec {
            id: "secrets".into(),
            description: "API keys, tokens, private keys, DB URIs, cookies, and inline passwords"
                .into(),
            packs: vec!["secrets".into(), "credentials".into()],
            disable_rules: Vec::new(),
            allow_values: Vec::new(),
            allow_patterns: vec![
                r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
                    .into(),
            ],
        });
        r.register_preset(PresetSpec {
            id: "pii".into(),
            description: "Secrets, credentials, global contact/financial PII, and regional ID packs"
                .into(),
            packs: vec![
                "secrets".into(),
                "credentials".into(),
                "pii-strict".into(),
                "pii-contact".into(),
                "pii-vn".into(),
                "pii-us".into(),
                "pii-jp".into(),
            ],
            disable_rules: Vec::new(),
            allow_values: Vec::new(),
            allow_patterns: Vec::new(),
        });
        r.register_preset(PresetSpec {
            id: "strict".into(),
            description: "All built-in packs including person names, private IPs, and local paths"
                .into(),
            packs: vec![
                "secrets".into(),
                "credentials".into(),
                "pii-strict".into(),
                "pii-contact".into(),
                "pii-vn".into(),
                "pii-us".into(),
                "pii-jp".into(),
                "names-vn".into(),
                "network".into(),
            ],
            disable_rules: Vec::new(),
            allow_values: Vec::new(),
            allow_patterns: Vec::new(),
        });
        r
    })
}

fn r(id: &str, category: &str, priority: u8, pattern: &str) -> RuleSpec {
    RuleSpec {
        id: id.into(),
        category: category.into(),
        kind: RuleKind::Regex,
        enabled: true,
        priority,
        pattern: Some(pattern.into()),
        case_insensitive: false,
        multiline: false,
        capture_group: None,
        boundary: BoundaryMode::None,
        entries: Vec::new(),
        keywords: Vec::new(),
        window: 48,
        side: crate::rules::KeywordSide::Before,
        not_near: Vec::new(),
        exclude: Vec::new(),
        validator: None,
        min_entropy: None,
        triggers: Vec::new(),
    }
}

fn pack_secrets() -> PackSpec {
    let mut pack = PackSpec::new(
        "secrets",
        "API keys, cloud/git tokens, JWTs, PEM private keys, auth headers, DB URIs, and .env secrets",
    );

    let mut pem = r(
        "private-key-pem",
        "PRIVATE_KEY",
        1,
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{16,8192}?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    );
    pem.triggers = vec!["PRIVATE KEY-----".into()];

    let mut jwt = r(
        "jwt",
        "JWT",
        1,
        r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{12,}\b",
    );
    jwt.triggers = vec!["eyJ".into()];

    let mut aws = r(
        "aws-access-key",
        "AWS_KEY",
        1,
        r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b",
    );
    aws.triggers = vec!["AKIA".into(), "ASIA".into(), "AIDA".into(), "AROA".into()];

    let mut aws_secret = r(
        "aws-secret-key",
        "AWS_SECRET",
        1,
        r#"(?i)(?:aws_secret_access_key|aws_secret_key)\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?"#,
    );
    aws_secret.capture_group = Some(1);
    aws_secret.validator = Some(ValidatorKind::HighEntropy);
    aws_secret.min_entropy = Some(3.5);
    aws_secret.triggers = vec!["aws_secret".into()];

    let mut gcp = r("gcp-api-key", "GCP_API_KEY", 1, r"\bAIza[0-9A-Za-z_-]{35}\b");
    gcp.triggers = vec!["AIza".into()];

    let mut gh = r(
        "github-token",
        "GITHUB_TOKEN",
        1,
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b",
    );
    gh.triggers = vec![
        "ghp_".into(),
        "gho_".into(),
        "ghu_".into(),
        "ghs_".into(),
        "ghr_".into(),
        "github_pat_".into(),
    ];

    let mut gl = r(
        "gitlab-token",
        "GITLAB_TOKEN",
        1,
        r"\b(?:glpat|gldt|glrt|glsoat|glcbt)-[A-Za-z0-9_-]{18,}\b",
    );
    gl.triggers = vec![
        "glpat-".into(),
        "gldt-".into(),
        "glrt-".into(),
        "glsoat-".into(),
        "glcbt-".into(),
    ];

    let mut llm = r(
        "llm-api-key",
        "API_KEY",
        1,
        r"\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,})\b",
    );
    llm.triggers = vec!["sk-".into()];

    let mut slack = r("slack-token", "SLACK_TOKEN", 1, r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b");
    slack.triggers = vec!["xox".into()];

    let mut stripe = r(
        "stripe-key",
        "STRIPE_KEY",
        1,
        r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b",
    );
    stripe.triggers = vec![
        "sk_live_".into(),
        "sk_test_".into(),
        "rk_live_".into(),
        "rk_test_".into(),
    ];

    let mut npm = r("npm-token", "NPM_TOKEN", 1, r"\bnpm_[A-Za-z0-9]{30,}\b");
    npm.triggers = vec!["npm_".into()];

    let mut outline = r("outline-api-key", "API_KEY", 1, r"\bol_api_[A-Za-z0-9]{20,}\b");
    outline.triggers = vec!["ol_api_".into()];

    let mut bearer = r(
        "auth-bearer",
        "AUTH_TOKEN",
        1,
        r"(?i)(?:authorization\s*[:=]\s*|\b)(?:Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{16,})",
    );
    bearer.capture_group = Some(1);
    bearer.validator = Some(ValidatorKind::HighEntropy);
    bearer.min_entropy = Some(3.0);
    bearer.triggers = vec!["bearer".into(), "basic".into()];

    let mut db_uri = r(
        "db-connection-uri",
        "DB_PASSWORD",
        1,
        r#"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql)://[^:\s/@]+:([^@\s/]+)@[^\s'")\]>]+"#,
    );
    db_uri.capture_group = Some(1);
    db_uri.triggers = vec!["://".into()];

    let mut env_secret = r(
        "env-secret-assignment",
        "SECRET",
        1,
        r##"(?im)^[ \t]*(?:export[ \t]+)?[A-Z][A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|CLIENT_SECRET|SIGNING_KEY|ENCRYPTION_KEY|WEBHOOK_SECRET|JWT_SECRET|DATABASE_PASSWORD|DB_PASSWORD|DB_PASS|REDIS_PASSWORD|SMTP_PASSWORD|GITHUB_TOKEN|GITLAB_TOKEN)\s*=\s*['"]?([^\s'"#]{8,})['"]?"##,
    );
    env_secret.capture_group = Some(1);
    env_secret.validator = Some(ValidatorKind::HighEntropy);
    env_secret.min_entropy = Some(2.8);
    env_secret.triggers = vec!["=".into()];

    let mut generic_kv = r(
        "generic-api-key-kv",
        "API_KEY",
        1,
        r#"(?i)(?:api[_-]?key|access[_-]?token|secret[_-]?key|client[_-]?secret|x-api-key)\s*[:=]\s*['"]?([A-Za-z0-9._\-/+=]{16,})['"]?"#,
    );
    generic_kv.capture_group = Some(1);
    generic_kv.validator = Some(ValidatorKind::HighEntropy);
    generic_kv.min_entropy = Some(3.3);
    generic_kv.triggers = vec!["key".into(), "token".into(), "secret".into()];

    pack.rules = vec![
        pem, jwt, aws, aws_secret, gcp, gh, gl, llm, slack, stripe, npm, outline, bearer, db_uri,
        env_secret, generic_kv,
    ];
    pack
}

fn pack_credentials() -> PackSpec {
    let mut pack = PackSpec::new(
        "credentials",
        "HTTP cookies, inline password assignments, and OTP/TOTP seeds",
    );

    let mut cookie = r(
        "http-cookie",
        "COOKIE",
        1,
        r"(?im)^[ \t]*(?:Set-Cookie|Cookie)\s*:\s*([^\r\n]{16,})",
    );
    cookie.capture_group = Some(1);
    cookie.triggers = vec!["cookie".into()];

    let mut pwd = r(
        "inline-password",
        "PASSWORD",
        1,
        r#"(?i)\b(?:password|passwd|passcode|pwd)\s*(?:[:=]|is\s+)\s*['"]?([^\s'",;)}\]]{6,})['"]?"#,
    );
    pwd.capture_group = Some(1);
    pwd.triggers = vec!["pass".into(), "pwd".into()];
    pwd.exclude = vec![
        "reset".into(),
        "forgot".into(),
        "expired".into(),
        "required".into(),
        "invalid".into(),
        "change".into(),
        "policy".into(),
        "strength".into(),
        "string".into(),
        "boolean".into(),
        "hidden".into(),
        "masked".into(),
        "manager".into(),
        "field".into(),
    ];

    let mut otp = r(
        "totp-seed",
        "OTP_SECRET",
        1,
        r#"(?i)(?:totp[_-]?secret|otp[_-]?seed|otpauth://[^\s]+secret=)\s*[:=]?\s*['"]?([A-Z2-7]{16,64})['"]?"#,
    );
    otp.capture_group = Some(1);
    otp.triggers = vec!["otp".into(), "totp".into()];

    pack.rules = vec![cookie, pwd, otp];
    pack
}

fn pack_pii_strict() -> PackSpec {
    let mut pack = PackSpec::new(
        "pii-strict",
        "High-confidence checksum/format-validated PII: payment cards (Luhn), IBAN (mod-97), passports (with keyword)",
    );

    let mut card = r("payment-card", "CARD", 2, r"\d(?:[ \-]?\d){12,18}");
    card.boundary = BoundaryMode::NumberStandalone;
    card.validator = Some(ValidatorKind::Luhn);
    card.not_near = vec![
        "order".into(),
        "invoice".into(),
        "timestamp".into(),
        "tracking".into(),
    ];

    let mut iban = r(
        "iban",
        "BANK_ACCOUNT",
        2,
        r"[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?",
    );
    iban.boundary = BoundaryMode::NotAlphaNum;
    iban.validator = Some(ValidatorKind::Iban);

    let mut passport = r("passport", "PASSPORT", 2, r"[A-Z]{1,2}\d{6,8}");
    passport.boundary = BoundaryMode::NotAlphaNum;
    passport.keywords = vec![
        "passport".into(),
        "hộ chiếu".into(),
        "ho chieu".into(),
        "旅券".into(),
        "パスポート".into(),
    ];
    passport.window = 40;

    let mut bank_kw = r(
        "bank-account-labeled",
        "BANK_ACCOUNT",
        2,
        r"\d(?:[ .\-]?\d){7,18}",
    );
    bank_kw.boundary = BoundaryMode::NumberStandalone;
    bank_kw.keywords = vec![
        "bank account".into(),
        "account no".into(),
        "account number".into(),
        "stk".into(),
        "số tài khoản".into(),
        "so tai khoan".into(),
        "口座番号".into(),
    ];
    bank_kw.window = 45;
    bank_kw.not_near = vec![
        "order".into(),
        "invoice".into(),
        "mã đơn".into(),
        "đơn hàng".into(),
        "hóa đơn".into(),
    ];

    pack.rules = vec![card, iban, passport, bank_kw];
    pack
}

fn pack_pii_contact() -> PackSpec {
    let mut pack = PackSpec::new(
        "pii-contact",
        "Global contact & personal attributes: emails, international E.164 phones, labeled DOB and salary",
    );

    let mut email = r(
        "email",
        "EMAIL",
        2,
        r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}",
    );
    email.triggers = vec!["@".into()];

    let mut phone_intl = r(
        "phone-intl",
        "PHONE",
        2,
        r"\+\d{1,3}[ .\-]?(?:\(\d{1,4}\)[ .\-]?)?\d{2,4}(?:[ .\-]?\d{2,4}){2,4}",
    );
    phone_intl.boundary = BoundaryMode::NumberStandalone;
    phone_intl.triggers = vec!["+".into()];

    let mut dob = r(
        "dob",
        "DOB",
        2,
        r"(?:0?[1-9]|[12]\d|3[01])[/\-.](?:0?[1-9]|1[0-2])[/\-.](?:19|20)\d{2}|(?:19|20)\d{2}[/\-.](?:0?[1-9]|1[0-2])[/\-.](?:0?[1-9]|[12]\d|3[01])",
    );
    dob.boundary = BoundaryMode::NumberStandalone;
    dob.keywords = vec![
        "dob".into(),
        "date of birth".into(),
        "birth".into(),
        "ngày sinh".into(),
        "ngay sinh".into(),
        "生年月日".into(),
    ];
    dob.window = 36;

    let mut salary = r(
        "salary",
        "SALARY",
        2,
        r"(?i)(?:\d{1,3}(?:[.,]\d{3})+(?:[ ]?(?:USD|EUR|GBP|VND|VNĐ|JPY|SGD|\$|€|£|¥|đồng|đ))?|\d+(?:[.,]\d+)?[ ]?(?:million|thousand|triệu|tr|USD|EUR|GBP|JPY|万円|\$)|[$€£¥][ ]?\d[\d,.]*(?:[ ]?[kKmM])?)",
    );
    salary.boundary = BoundaryMode::NotAlphaNum;
    salary.keywords = vec![
        "salary".into(),
        "compensation".into(),
        "bonus".into(),
        "gross".into(),
        "net".into(),
        "lương".into(),
        "luong".into(),
        "thu nhập".into(),
        "年収".into(),
        "給与".into(),
    ];
    salary.window = 50;

    pack.rules = vec![email, phone_intl, dob, salary];
    pack
}

fn pack_pii_vn() -> PackSpec {
    let mut pack = PackSpec::new(
        "pii-vn",
        "Vietnamese regional PII: 12-digit CCCD (province validated), 9-digit CMND, mobile phones, MST tax ID, addresses, Vietnamese password labels",
    );

    let mut cccd = r("vn-cccd", "NATIONAL_ID", 2, r"\d(?:[ .]?\d){11}");
    cccd.boundary = BoundaryMode::NumberStandalone;
    cccd.validator = Some(ValidatorKind::VnCccd);
    cccd.not_near = vec![
        "mã đơn".into(),
        "đơn hàng".into(),
        "số hợp đồng".into(),
        "hóa đơn".into(),
        "invoice".into(),
        "order".into(),
        "timestamp".into(),
        "epoch".into(),
    ];

    let mut cmnd = r("vn-cmnd", "NATIONAL_ID", 2, r"\d{9}");
    cmnd.boundary = BoundaryMode::NumberStandalone;
    cmnd.keywords = vec![
        "cmnd".into(),
        "chứng minh".into(),
        "chung minh".into(),
        "cmt".into(),
    ];
    cmnd.window = 40;

    let mut phone = r(
        "vn-phone-mobile",
        "PHONE",
        2,
        r"(?:\+84|84|0)[ .\-]?[35789]\d(?:[ .\-]?\d){7}",
    );
    phone.boundary = BoundaryMode::NumberStandalone;
    phone.not_near = vec!["commit".into(), "build".into(), "port".into(), "timestamp".into()];

    let mut mst = r("vn-mst", "TAX_ID", 2, r"\d{10}(?:-\d{3})?");
    mst.boundary = BoundaryMode::NumberStandalone;
    mst.keywords = vec![
        "mst".into(),
        "mã số thuế".into(),
        "ma so thue".into(),
        "tax code".into(),
        "mã số doanh nghiệp".into(),
    ];
    mst.window = 40;

    let mut addr = r(
        "vn-address",
        "ADDRESS",
        2,
        r"(?:[Ss]ố[ ]+)?\d+[A-Za-z]?(?:/\d+[A-Za-z]?)*[ ][\p{L}0-9 .]{2,40}?,[ ]*(?:Phường|phường|P\.|Xã|xã|Quận|quận|Q\.|Huyện|huyện|Thị trấn|thị trấn)[ ]*[\p{L}0-9 .]{1,30}(?:,[ ]*[\p{L}0-9 .]{2,30}){0,3}",
    );
    addr.triggers = vec![
        "phường".into(),
        "p.".into(),
        "quận".into(),
        "q.".into(),
        "xã".into(),
        "huyện".into(),
    ];

    let mut pwd_vi = r(
        "vn-password-label",
        "PASSWORD",
        1,
        r#"(?i)(?:mật\s*khẩu|mat\s*khau)\s*(?:[:=]|là\s+)\s*['"]?([^\s'",;)}\]]{6,})['"]?"#,
    );
    pwd_vi.capture_group = Some(1);
    pwd_vi.triggers = vec!["khẩu".into(), "khau".into()];

    pack.rules = vec![cccd, cmnd, phone, mst, addr, pwd_vi];
    pack
}

fn pack_pii_us() -> PackSpec {
    let mut pack = PackSpec::new("pii-us", "US regional PII: Social Security Numbers (SSN)");
    let mut ssn = r(
        "us-ssn",
        "SSN",
        2,
        r"(?:00[1-9]|0[1-9]\d|[1-578]\d\d|6[0-57-9]\d|66[0-57-9])-(?:0[1-9]|[1-9]\d)-(?:000[1-9]|00[1-9]\d|0[1-9]\d\d|[1-9]\d{3})",
    );
    ssn.boundary = BoundaryMode::NumberStandalone;
    pack.rules = vec![ssn];
    pack
}

fn pack_pii_jp() -> PackSpec {
    let mut pack = PackSpec::new(
        "pii-jp",
        "Japanese regional PII: My Number (with keyword) and postal addresses",
    );

    let mut my_number = r("jp-my-number", "MY_NUMBER", 2, r"\d{4}[ \-]?\d{4}[ \-]?\d{4}");
    my_number.boundary = BoundaryMode::NumberStandalone;
    my_number.keywords = vec![
        "マイナンバー".into(),
        "個人番号".into(),
        "my number".into(),
        "mynumber".into(),
    ];
    my_number.window = 40;

    let mut jp_postal = r("jp-postal-code", "ADDRESS", 2, r"〒[ \u{3000}]?\d{3}[\-－]\d{4}");
    jp_postal.triggers = vec!["〒".into()];

    pack.rules = vec![my_number, jp_postal];
    pack
}

const VN_SURNAMES: &str = "Nguyễn|Trần|Lê|Phạm|Hoàng|Huỳnh|Phan|Vũ|Võ|Đặng|Bùi|Đỗ|Hồ|Ngô|Dương|Lý|Đào|Đinh|Mai|Trương|Lâm|Cao|Tạ|Hà|Lương|Tôn|Thái|Châu|Phùng|Kiều|Triệu|Quách|Lưu|Từ|Chu|Tăng|Trịnh|Đoàn|Đàm|Mạc|Khúc|La|Âu|Diệp|Giang|Tô|Thân|Vương|Doãn|Lại|Nghiêm|Ông|Quan|Tống|Viên|Hứa|Lã|Lục|Mã|Ninh|Phó|Khổng|Kim|Thạch|Sầm|Tiêu|Nhan|Bạch|Giáp|Hàn|Khương";
const VN_SURNAMES_UPPER: &str = "NGUYỄN|TRẦN|LÊ|PHẠM|HOÀNG|HUỲNH|PHAN|VŨ|VÕ|ĐẶNG|BÙI|ĐỖ|HỒ|NGÔ|DƯƠNG|LÝ|ĐÀO|ĐINH|MAI|TRƯƠNG|LÂM|CAO|TẠ|HÀ|LƯƠNG|TÔN|THÁI|CHÂU|PHÙNG|KIỀU|TRIỆU|QUÁCH|LƯU|TỪ|CHU|TĂNG|TRỊNH|ĐOÀN|ĐÀM|MẠC|KHÚC|LA|ÂU|DIỆP|GIANG|TÔ|THÂN|VƯƠNG|DOÃN|LẠI|NGHIÊM|ÔNG|QUAN|TỐNG|VIÊN|HỨA|LÃ|LỤC|MÃ|NINH|PHÓ|KHỔNG|KIM|THẠCH|SẦM|TIÊU|NHAN|BẠCH|GIÁP|HÀN|KHƯƠNG";
const VN_NAME_EXCLUDES: &[&str] = &[
    "Hà Nội", "Hồ Chí Minh", "Đà Nẵng", "Hải Phòng", "Cần Thơ", "Bình Dương", "Đồng Nai",
    "Bình Định", "Bình Thuận", "Ninh Bình", "Ninh Thuận", "Lâm Đồng", "Thái Nguyên", "Thái Bình",
    "Quảng Ninh", "Quảng Nam", "Quảng Ngãi", "Trà Vinh", "Vĩnh Long", "Long An", "Tiền Giang",
    "Bến Tre", "Kiên Giang", "An Giang", "Tây Ninh", "Hồ Sơ", "Hồ Tây", "Hồ Bơi", "Lý Do",
    "Lý Thuyết", "Lý Lịch", "Từ Ngày", "Từ Năm", "Quan Hệ", "Đăng Ký", "Đăng Nhập", "Đào Tạo",
    "Phân Tích", "Phân Loại", "Phân Bổ", "Phân Công", "Phân Phối", "Trường Học", "Trường Hợp",
    "Lương Cơ", "Lương Tháng", "Lương Thưởng", "Mai Châu", "Bùi Viện", "Kim Loại", "Vương Quốc",
];

fn pack_names_vn() -> PackSpec {
    let mut pack = PackSpec::new(
        "names-vn",
        "Vietnamese person names (syllable-validated) and labeled person names",
    );

    let mut vn_title = r(
        "vn-person-title",
        "PERSON",
        2,
        &format!(r"(?:{VN_SURNAMES})(?:[ \u{{00A0}}]+\p{{Lu}}\p{{M}}*(?:\p{{Ll}}\p{{M}}*)+){{1,4}}"),
    );
    vn_title.boundary = BoundaryMode::NotLetter;
    vn_title.validator = Some(ValidatorKind::VnName);
    vn_title.exclude = VN_NAME_EXCLUDES.iter().map(|s| (*s).into()).collect();

    let mut vn_upper = r(
        "vn-person-upper",
        "PERSON",
        2,
        &format!(r"(?:{VN_SURNAMES_UPPER})(?:[ \u{{00A0}}]+(?:\p{{Lu}}\p{{M}}*)+){{1,4}}"),
    );
    vn_upper.boundary = BoundaryMode::NotLetter;
    vn_upper.validator = Some(ValidatorKind::VnName);
    vn_upper.exclude = VN_NAME_EXCLUDES.iter().map(|s| (*s).into()).collect();

    let mut labeled = r(
        "person-after-label",
        "PERSON",
        2,
        r"(?im)(?:^|[|\n;])[ \t]*(?:Họ và tên|Họ tên|Full name|Candidate name|Employee name|Customer name|Client name|氏名|お名前)[ \t]*[:：][ \t]*(\p{Lu}[\p{L}\p{M}'’\-]*(?:[ ]+\p{Lu}[\p{L}\p{M}'’\-]*){1,4})",
    );
    labeled.capture_group = Some(1);
    labeled.exclude = VN_NAME_EXCLUDES.iter().map(|s| (*s).into()).collect();

    pack.rules = vec![vn_title, vn_upper, labeled];
    pack
}

fn pack_network() -> PackSpec {
    let mut pack = PackSpec::new(
        "network",
        "Private RFC1918 IPv4 addresses and local OS user home-directory paths",
    );

    let mut priv_ip = r(
        "private-ipv4",
        "INTERNAL_IP",
        2,
        r"\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b",
    );
    priv_ip.boundary = BoundaryMode::NumberStandalone;

    let mut home_path = r(
        "local-home-path",
        "LOCAL_PATH",
        2,
        r"(?:/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|C:\\Users\\[A-Za-z0-9._-]+)",
    );
    home_path.triggers = vec!["/Users/".into(), "/home/".into(), r"C:\Users\".into()];

    pack.rules = vec![priv_ip, home_path];
    pack
}
