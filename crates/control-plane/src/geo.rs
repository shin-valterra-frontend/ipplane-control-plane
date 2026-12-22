//! GeoIP: which country a proxy's IP really belongs to, compared with the `region` an operator
//! declared. Offline and local: a MaxMind `GeoLite2-Country.mmdb` placed next to `policy.toml`
//! is read from disk, so a lookup never generates network traffic. A missing database is a
//! normal state ("Chưa có DB GeoIP"), never an error that stops anything.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

use ipplane_domain::accounts_loader::AccountId;
use maxminddb::{path, Reader};
use parking_lot::Mutex;

use crate::fleet::FleetPlan;

/// File name looked up next to `policy.toml`.
pub const DB_FILE: &str = "GeoLite2-Country.mmdb";

/// The DB-IP Lite Country database the installer ships (CC BY, see `assets/geo/ATTRIBUTION.txt`).
pub const BUNDLED_DB_FILE: &str = "dbip-country-lite.mmdb";

/// Anything that can name the country of an IP (ISO 3166-1 alpha-2, upper case).
pub trait CountryLookup {
    fn country(&self, ip: IpAddr) -> Option<String>;
}

/// Why a database could not be opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoError(pub String);

impl std::fmt::Display for GeoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for GeoError {}

/// A loaded MaxMind country database.
pub struct MmdbDb {
    reader: Reader<Vec<u8>>,
}

impl MmdbDb {
    /// Open a `.mmdb` file.
    ///
    /// # Errors
    /// [`GeoError`] when the file is missing or not a valid MaxMind DB.
    pub fn open(file: &Path) -> Result<Self, GeoError> {
        Reader::open_readfile(file)
            .map(|reader| Self { reader })
            .map_err(|e| GeoError(format!("{}: {e}", file.display())))
    }

    /// Read a database from memory.
    ///
    /// # Errors
    /// [`GeoError`] when the bytes are not a valid MaxMind DB.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, GeoError> {
        Reader::from_source(bytes)
            .map(|reader| Self { reader })
            .map_err(|e| GeoError(e.to_string()))
    }
}

impl CountryLookup for MmdbDb {
    fn country(&self, ip: IpAddr) -> Option<String> {
        let r = self.reader.lookup(ip).ok()?;
        r.decode_path::<String>(&path!["country", "iso_code"])
            .ok()
            .flatten()
            .map(|c| c.to_ascii_uppercase())
    }
}

/// File name of the optional city-level database next to `policy.toml`.
pub const CITY_DB_FILE: &str = "GeoLite2-City.mmdb";

/// Where an IP sits on the geo hierarchy, as the city database sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CityInfo {
    pub country: String,
    /// Full ISO 3166-2 code, e.g. `US-CA`.
    pub subdivision: Option<String>,
    pub city: Option<String>,
}

impl MmdbDb {
    /// Country, subdivision and city of `ip` (None when the database has no record).
    #[must_use]
    pub fn city(&self, ip: IpAddr) -> Option<CityInfo> {
        let r = self.reader.lookup(ip).ok()?;
        let country = r
            .decode_path::<String>(&path!["country", "iso_code"])
            .ok()
            .flatten()?
            .to_ascii_uppercase();
        let subdivision = r
            .decode_path::<String>(&path!["subdivisions", 0, "iso_code"])
            .ok()
            .flatten()
            .map(|s| format!("{country}-{}", s.to_ascii_uppercase()));
        let city = r
            .decode_path::<String>(&path!["city", "names", "en"])
            .ok()
            .flatten();
        Some(CityInfo {
            country,
            subdivision,
            city,
        })
    }
}

/// The optional `GeoLite2-City.mmdb`.
pub enum CityDb {
    Loaded(MmdbDb),
    Missing,
    Broken(String),
}

impl CityDb {
    #[must_use]
    pub fn load_from_root(root: &Path) -> Self {
        let file = root.join(CITY_DB_FILE);
        if !file.exists() {
            return Self::Missing;
        }
        match MmdbDb::open(&file) {
            Ok(db) => Self::Loaded(db),
            Err(e) => Self::Broken(e.to_string()),
        }
    }

    #[must_use]
    pub fn lookup(&self, ip: IpAddr) -> Option<CityInfo> {
        match self {
            Self::Loaded(db) => db.city(ip),
            _ => None,
        }
    }
}

/// Banner text for the databases: `missing`, `loaded (Country)`, `loaded (Country+City)` or
/// `broken`. A missing city database is fine; a missing country database wins.
#[must_use]
pub fn db_banner(country: &GeoDb, city: &CityDb) -> &'static str {
    match (country, city) {
        (GeoDb::Broken(_), _) | (_, CityDb::Broken(_)) => "broken",
        (GeoDb::Loaded(_), CityDb::Loaded(_)) => "loaded (Country+City)",
        (GeoDb::Loaded(_), _) => "loaded (Country)",
        (GeoDb::Missing, CityDb::Loaded(_)) => "loaded (City)",
        (GeoDb::Missing, _) => "missing",
    }
}

/// The database the app uses: present, or reported missing (the app keeps working either way).
pub enum GeoDb {
    Loaded(MmdbDb),
    /// No `.mmdb` next to `policy.toml`.
    Missing,
    /// A file exists but could not be read; the message says why.
    Broken(String),
}

impl GeoDb {
    /// Look for `GeoLite2-Country.mmdb` under `root`.
    #[must_use]
    pub fn load_from_root(root: &Path) -> Self {
        // GeoLite2 wins when the operator placed it; otherwise the DB-IP Lite file that the
        // installer ships. A broken first choice falls back to the second instead of failing.
        let mut broken = None;
        for name in [DB_FILE, BUNDLED_DB_FILE] {
            let file = root.join(name);
            if !file.exists() {
                continue;
            }
            match MmdbDb::open(&file) {
                Ok(db) => return Self::Loaded(db),
                Err(e) => broken = Some(e.to_string()),
            }
        }
        broken.map_or(Self::Missing, Self::Broken)
    }

    /// `loaded`, `missing` or `broken` for the UI.
    #[must_use]
    pub fn status(&self) -> &'static str {
        match self {
            Self::Loaded(_) => "loaded",
            Self::Missing => "missing",
            Self::Broken(_) => "broken",
        }
    }
}

impl CountryLookup for GeoDb {
    fn country(&self, ip: IpAddr) -> Option<String> {
        match self {
            Self::Loaded(db) => db.country(ip),
            _ => None,
        }
    }
}

/// Per-IP memo in front of any lookup (the GUI refreshes every few seconds).
pub struct CachedLookup<L: CountryLookup> {
    inner: L,
    cache: Mutex<HashMap<IpAddr, Option<String>>>,
}

impl<L: CountryLookup> CachedLookup<L> {
    #[must_use]
    pub fn new(inner: L) -> Self {
        Self {
            inner,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// The wrapped lookup.
    #[must_use]
    pub fn inner(&self) -> &L {
        &self.inner
    }
}

impl<L: CountryLookup> CountryLookup for CachedLookup<L> {
    fn country(&self, ip: IpAddr) -> Option<String> {
        if let Some(hit) = self.cache.lock().get(&ip) {
            return hit.clone();
        }
        let v = self.inner.country(ip);
        self.cache.lock().insert(ip, v.clone());
        v
    }
}

/// Operator-facing code for an ISO country: the UK is `UK` in `accounts.yaml`, `GB` in GeoIP.
#[must_use]
pub fn normalize(iso: &str) -> String {
    let up = iso.trim().to_ascii_uppercase();
    if up == "GB" {
        "UK".to_owned()
    } else {
        up
    }
}

/// Declared region versus detected country.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeoVerdict {
    Match,
    Mismatch {
        declared: String,
        detected: String,
    },
    /// Nothing to compare (no database, private address, unknown IP).
    Unknown,
}

/// Compare the declared region code (`US`, `UK`…) with a detected ISO country.
#[must_use]
pub fn verdict(declared: &str, detected: Option<&str>) -> GeoVerdict {
    let Some(d) = detected else {
        return GeoVerdict::Unknown;
    };
    let (declared, detected) = (normalize(declared), normalize(d));
    if declared == detected {
        GeoVerdict::Match
    } else {
        GeoVerdict::Mismatch { declared, detected }
    }
}

/// One account's check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoFinding {
    pub account: AccountId,
    pub declared: String,
    pub ip: Option<IpAddr>,
    pub detected: Option<String>,
    pub verdict: GeoVerdict,
}

/// Check every account of `plan` against `lookup` using the lane IP (the proxy's address).
#[must_use]
pub fn check_plan(plan: &FleetPlan, lookup: &dyn CountryLookup) -> Vec<GeoFinding> {
    plan.entries
        .iter()
        .map(|e| {
            let ip = e.lane.as_ref().map(|l| l.ip);
            let detected = ip.and_then(|ip| lookup.country(ip)).map(|c| normalize(&c));
            let declared = e.account.region.code().to_owned();
            GeoFinding {
                account: e.id.clone(),
                verdict: verdict(&declared, detected.as_deref()),
                declared,
                ip,
                detected,
            }
        })
        .collect()
}

/// `[Khai: US | Thực: CA]`.
#[must_use]
pub fn mismatch_label(declared: &str, detected: &str) -> String {
    format!("[Khai: {declared} | Thực: {detected}]")
}

/// Report lines for `validate` and the dry-run: only mismatches, plus the database status when
/// no comparison was possible.
#[must_use]
pub fn render_findings(db_status: &str, findings: &[GeoFinding]) -> String {
    let mut out = String::new();
    if db_status != "loaded" {
        out.push_str(&format!(
            "GEO: Chưa có DB GeoIP ({DB_FILE} cạnh policy.toml, trạng thái: {db_status}); bỏ qua kiểm tra quốc gia\n"
        ));
        return out;
    }
    for f in findings {
        if let GeoVerdict::Mismatch { declared, detected } = &f.verdict {
            out.push_str(&format!(
                "GEO-MISMATCH {}: {}\n",
                f.account.0,
                mismatch_label(declared, detected)
            ));
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod testdb {
    //! Builds a tiny valid IPv4 MaxMind DB so the real reader is exercised without shipping
    //! (or downloading) a licensed database.

    fn string(s: &str, out: &mut Vec<u8>) {
        out.push((2 << 5) | u8::try_from(s.len()).unwrap());
        out.extend_from_slice(s.as_bytes());
    }

    fn uint(type_id: u8, v: u64, out: &mut Vec<u8>) {
        let bytes: Vec<u8> = v
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        let size = u8::try_from(bytes.len()).unwrap();
        if type_id <= 7 {
            out.push((type_id << 5) | size);
        } else {
            out.push(size); // extended type: ctrl type bits are 0
            out.push(type_id - 7);
        }
        out.extend_from_slice(&bytes);
    }

    fn map_header(n: usize, out: &mut Vec<u8>) {
        out.push((7 << 5) | u8::try_from(n).unwrap());
    }

    enum Rec {
        Empty,
        Node(usize),
        Data(usize),
    }

    /// `(a.b.c.d, prefix, "CA")` networks to a complete country `.mmdb` image.
    pub fn build(nets: &[([u8; 4], u8, &str)]) -> Vec<u8> {
        let mut recs = Vec::new();
        for (_, _, iso) in nets {
            let mut r = Vec::new();
            map_header(1, &mut r);
            string("country", &mut r);
            map_header(1, &mut r);
            string("iso_code", &mut r);
            string(iso, &mut r);
            recs.push(r);
        }
        let n: Vec<([u8; 4], u8)> = nets.iter().map(|(ip, p, _)| (*ip, *p)).collect();
        image(&n, &recs, "GeoLite2-Country")
    }

    /// `(net, prefix, country, subdivision suffix, city)` records to a city `.mmdb` image
    /// shaped like GeoLite2-City (`subdivisions[0].iso_code`, `city.names.en`).
    pub fn build_city(nets: &[([u8; 4], u8, &str, &str, &str)]) -> Vec<u8> {
        let mut recs = Vec::new();
        for (_, _, iso, sub, city) in nets {
            let mut r = Vec::new();
            map_header(3, &mut r);
            string("city", &mut r);
            map_header(1, &mut r);
            string("names", &mut r);
            map_header(1, &mut r);
            string("en", &mut r);
            string(city, &mut r);
            string("country", &mut r);
            map_header(1, &mut r);
            string("iso_code", &mut r);
            string(iso, &mut r);
            string("subdivisions", &mut r);
            r.push(1); // array of 1 (extended type 11)
            r.push(11 - 7);
            map_header(1, &mut r);
            string("iso_code", &mut r);
            string(sub, &mut r);
            recs.push(r);
        }
        let n: Vec<([u8; 4], u8)> = nets.iter().map(|(ip, p, ..)| (*ip, *p)).collect();
        image(&n, &recs, "GeoLite2-City")
    }

    fn image(nets: &[([u8; 4], u8)], recs: &[Vec<u8>], db_type: &str) -> Vec<u8> {
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        for r in recs {
            offsets.push(data.len());
            data.extend_from_slice(r);
        }
        let mut nodes: Vec<[Rec; 2]> = vec![[Rec::Empty, Rec::Empty]];
        for (i, (ip, prefix)) in nets.iter().enumerate() {
            let bits = u32::from_be_bytes(*ip);
            let mut cur = 0;
            for b in 0..*prefix {
                let bit = usize::from((bits >> (31 - u32::from(b))) & 1 == 1);
                if b == prefix - 1 {
                    nodes[cur][bit] = Rec::Data(offsets[i]);
                } else {
                    let next = match nodes[cur][bit] {
                        Rec::Node(n) => n,
                        _ => {
                            nodes.push([Rec::Empty, Rec::Empty]);
                            let n = nodes.len() - 1;
                            nodes[cur][bit] = Rec::Node(n);
                            n
                        }
                    };
                    cur = next;
                }
            }
        }
        let count = nodes.len();
        let mut out = Vec::new();
        let enc = |r: &Rec| -> u32 {
            u32::try_from(match r {
                Rec::Empty => count,
                Rec::Node(n) => *n,
                Rec::Data(off) => count + 16 + off,
            })
            .unwrap()
        };
        for n in &nodes {
            for r in n {
                out.extend_from_slice(&enc(r).to_be_bytes()[1..]);
            }
        }
        out.extend_from_slice(&[0; 16]);
        out.extend_from_slice(&data);
        out.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
        map_header(9, &mut out);
        string("node_count", &mut out);
        uint(6, count as u64, &mut out);
        string("record_size", &mut out);
        uint(5, 24, &mut out);
        string("ip_version", &mut out);
        uint(5, 4, &mut out);
        string("database_type", &mut out);
        string(db_type, &mut out);
        string("languages", &mut out);
        out.push(1); // array of 1 (extended type 11)
        out.push(11 - 7);
        string("en", &mut out);
        string("binary_format_major_version", &mut out);
        uint(5, 2, &mut out);
        string("binary_format_minor_version", &mut out);
        uint(5, 0, &mut out);
        string("build_epoch", &mut out);
        uint(9, 1_700_000_000, &mut out);
        string("description", &mut out);
        map_header(0, &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_dbip_file_is_a_valid_database_and_loads_as_the_fallback() {
        let f = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../assets/geo/dbip-country-lite.mmdb");
        let db = MmdbDb::open(&f).expect("bundled DB-IP file opens");
        assert_eq!(
            db.country("8.8.8.8".parse().unwrap()).as_deref(),
            Some("US")
        );
        assert_eq!(db.country("1.1.1.1".parse().unwrap()).is_some(), true);
        let d = tempfile::tempdir().unwrap();
        assert!(matches!(GeoDb::load_from_root(d.path()), GeoDb::Missing));
        std::fs::copy(&f, d.path().join(BUNDLED_DB_FILE)).unwrap();
        assert_eq!(GeoDb::load_from_root(d.path()).status(), "loaded");
        // a broken GeoLite2 file does not hide the bundled one
        std::fs::write(d.path().join(DB_FILE), b"not a database").unwrap();
        assert_eq!(GeoDb::load_from_root(d.path()).status(), "loaded");
    }

    use crate::fleet::FleetConfig;
    use crate::policy_loader::{parse_policy, parse_presets};
    use ipplane_domain::accounts_loader::parse_accounts;

    fn db() -> MmdbDb {
        MmdbDb::from_bytes(testdb::build(&[
            ([203, 0, 113, 0], 24, "CA"),
            ([198, 51, 100, 0], 24, "GB"),
            ([192, 0, 2, 0], 24, "US"),
        ]))
        .expect("valid test mmdb")
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn reads_country_from_a_real_mmdb_image() {
        let d = db();
        assert_eq!(d.country(ip("203.0.113.77")).as_deref(), Some("CA"));
        assert_eq!(d.country(ip("198.51.100.1")).as_deref(), Some("GB"));
        assert_eq!(d.country(ip("8.8.8.8")), None, "not in the database");
        assert_eq!(
            d.country(ip("2001:db8::1")),
            None,
            "ipv6 in an ipv4 db is not a crash"
        );
    }

    #[test]
    fn missing_or_broken_database_never_panics_and_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let g = GeoDb::load_from_root(dir.path());
        assert_eq!(g.status(), "missing");
        assert_eq!(g.country(ip("203.0.113.1")), None);
        std::fs::write(dir.path().join(DB_FILE), b"not a database").unwrap();
        let g = GeoDb::load_from_root(dir.path());
        assert_eq!(g.status(), "broken");
        assert_eq!(g.country(ip("203.0.113.1")), None);
        std::fs::write(
            dir.path().join(DB_FILE),
            testdb::build(&[([203, 0, 113, 0], 24, "CA")]),
        )
        .unwrap();
        let g = GeoDb::load_from_root(dir.path());
        assert_eq!(g.status(), "loaded");
        assert_eq!(g.country(ip("203.0.113.9")).as_deref(), Some("CA"));
    }

    #[test]
    fn verdicts_treat_gb_as_uk_and_unknown_as_unknown() {
        assert_eq!(verdict("UK", Some("GB")), GeoVerdict::Match);
        assert_eq!(verdict("US", Some("us")), GeoVerdict::Match);
        assert_eq!(
            verdict("US", Some("CA")),
            GeoVerdict::Mismatch {
                declared: "US".into(),
                detected: "CA".into()
            }
        );
        assert_eq!(verdict("US", None), GeoVerdict::Unknown);
        assert_eq!(mismatch_label("US", "CA"), "[Khai: US | Thực: CA]");
    }

    struct Counting(std::cell::Cell<u32>);
    impl CountryLookup for Counting {
        fn country(&self, _: IpAddr) -> Option<String> {
            self.0.set(self.0.get() + 1);
            Some("CA".into())
        }
    }

    #[test]
    fn lookups_are_cached_per_ip() {
        let c = CachedLookup::new(Counting(std::cell::Cell::new(0)));
        for _ in 0..5 {
            assert_eq!(c.country(ip("203.0.113.1")).as_deref(), Some("CA"));
        }
        c.country(ip("203.0.113.2"));
        assert_eq!(c.inner().0.get(), 2);
    }

    fn plan(yaml: &str) -> FleetPlan {
        let accounts = parse_accounts(yaml).unwrap();
        FleetPlan::build(&FleetConfig {
            accounts,
            presets: parse_presets(include_str!("../../../presets.toml")).unwrap(),
            policy: parse_policy(include_str!("../../../policy.toml")).unwrap(),
            resolved: Default::default(),
        })
        .unwrap()
    }

    const ACCOUNTS: &str = "accounts:\n  - {id: us_ok, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://192.0.2.5:1080\"}\n  - {id: us_but_ca, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://203.0.113.5:1080\"}\n  - {id: acc_uk_01, region: Uk, locked_region: true, asn: 5089, proxy_url: \"socks5://198.51.100.9:1080\"}\n  - {id: unknown_ip, region: Jp, locked_region: false, asn: 1, proxy_url: \"socks5://8.8.4.4:1080\"}\n";

    #[test]
    fn plan_check_flags_only_real_mismatches() {
        let p = plan(ACCOUNTS);
        let f = check_plan(&p, &db());
        let by = |id: &str| f.iter().find(|x| x.account.0 == id).unwrap();
        assert_eq!(by("us_ok").verdict, GeoVerdict::Match);
        assert_eq!(
            by("us_but_ca").verdict,
            GeoVerdict::Mismatch {
                declared: "US".into(),
                detected: "CA".into()
            }
        );
        assert_eq!(by("acc_uk_01").verdict, GeoVerdict::Match, "GB == UK");
        assert_eq!(by("unknown_ip").verdict, GeoVerdict::Unknown);
        let text = render_findings("loaded", &f);
        assert!(
            text.contains("GEO-MISMATCH us_but_ca: [Khai: US | Thực: CA]"),
            "{text}"
        );
        assert_eq!(text.lines().count(), 1, "{text}");
    }

    #[test]
    fn report_says_db_is_missing_instead_of_failing() {
        let p = plan(ACCOUNTS);
        let f = check_plan(&p, &GeoDb::Missing);
        assert!(f.iter().all(|x| x.verdict == GeoVerdict::Unknown));
        assert!(render_findings("missing", &f).contains("Chưa có DB GeoIP"));
    }
}
