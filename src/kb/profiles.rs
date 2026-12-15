//! Compliance profiles: regulatory migration timelines and strength requirements.
//!
//! Besides the built-in profiles, a configuration may define one custom profile
//! (`[risk.custom_profile]`, selected with `profile = "custom"`). It is
//! registered once per process and recorded in the report, so `report`, `plan`
//! and `merge` resolve it without the configuration file.

use crate::i18n::Lang;
use serde::{Deserialize, Serialize};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy)]
pub struct Milestone {
    pub date: &'static str,
    pub en: &'static str,
    pub tr: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct Profile {
    pub id: &'static str,
    pub name: &'static str,
    pub region: &'static str,
    /// Deadline for quantum-vulnerable key establishment (harvest-now-decrypt-later exposure).
    pub kex_deadline: &'static str,
    /// Deadline for quantum-vulnerable signatures.
    pub signature_deadline: &'static str,
    /// Date by which everything quantum-vulnerable must be gone.
    pub final_deadline: &'static str,
    pub min_aes_bits: u32,
    pub min_hash_bits: u32,
    /// Minimum ML-KEM parameter (512 / 768 / 1024).
    pub min_mlkem: u32,
    /// Minimum ML-DSA parameter (44 / 65 / 87).
    pub min_mldsa: u32,
    /// Lattice post-quantum algorithms must be combined with a classical one
    /// (hybrid key exchange, composite signatures); stand-alone ML-KEM / ML-DSA
    /// fall short. Hash-based signatures are exempt.
    pub hybrid_required: bool,
    pub milestones: &'static [Milestone],
    pub references: &'static [&'static str],
    pub note_en: &'static str,
    pub note_tr: &'static str,
}

impl Profile {
    pub fn note(&self, lang: Lang) -> &'static str {
        match lang {
            Lang::En => self.note_en,
            Lang::Tr => self.note_tr,
        }
    }
}

const fn m(date: &'static str, en: &'static str, tr: &'static str) -> Milestone {
    Milestone { date, en, tr }
}

pub static PROFILES: &[Profile] = &[
    Profile {
        id: "nist",
        name: "NIST IR 8547 (final)",
        region: "US / global",
        kex_deadline: "2030-12-31",
        signature_deadline: "2030-12-31",
        final_deadline: "2035-12-31",
        min_aes_bits: 128,
        min_hash_bits: 256,
        min_mlkem: 512,
        min_mldsa: 44,
        hybrid_required: false,
        milestones: &[
            m(
                "2030-12-31",
                "Quantum-vulnerable public-key algorithms deprecated (all key sizes); 112-bit algorithms disallowed",
                "Kuantuma karşı savunmasız açık anahtar algoritmaları önerilmez (tüm anahtar boyutları); 112 bit algoritmalar yasak",
            ),
            m(
                "2035-12-31",
                "Quantum-vulnerable public-key algorithms disallowed",
                "Kuantuma karşı savunmasız açık anahtar algoritmaları yasak",
            ),
        ],
        references: &[
            "https://csrc.nist.gov/pubs/ir/8547/final",
            "https://csrc.nist.gov/pubs/fips/203/final",
            "https://csrc.nist.gov/pubs/fips/204/final",
            "https://csrc.nist.gov/pubs/fips/205/final",
        ],
        note_en: "NIST IR 8547 (final, 2026): RSA, ECDSA, EdDSA, (EC)DH are deprecated after 2030 and disallowed after 2035 regardless of key size. Hybrid modes pairing an approved PQC algorithm remain acceptable. On 3 Dec 2026 NIST announced a revised, more aggressive deprecation timeline; treat these dates as a ceiling.",
        note_tr: "NIST IR 8547 (nihai, 2026): RSA, ECDSA, EdDSA ve (EC)DH anahtar boyutundan bağımsız olarak 2030 sonrası önerilmez, 2035 sonrası yasaktır. Onaylı bir PQC algoritmasıyla eşleşen hibrit modlar kabul edilebilir kalır. NIST 3 Aralık 2026'da daha agresif, revize bir takvim açıkladı; bu tarihleri üst sınır olarak görün.",
    },
    Profile {
        id: "cnsa2",
        name: "NSA CNSA 2.0",
        region: "US national security systems",
        kex_deadline: "2030-12-31",
        signature_deadline: "2030-12-31",
        final_deadline: "2033-12-31",
        min_aes_bits: 256,
        min_hash_bits: 384,
        min_mlkem: 1024,
        min_mldsa: 87,
        hybrid_required: false,
        milestones: &[
            m(
                "2025-12-31",
                "Software/firmware signing and web/cloud services: support & prefer CNSA 2.0",
                "Yazılım/firmware imzalama ve web/bulut hizmetleri: CNSA 2.0'ı destekle ve tercih et",
            ),
            m(
                "2026-12-31",
                "Traditional networking equipment (VPNs, routers): support & prefer",
                "Geleneksel ağ ekipmanları (VPN, yönlendirici): destekle ve tercih et",
            ),
            m(
                "2027-01-01",
                "New NSS acquisitions must support CNSA 2.0 algorithms (NSA acquisition milestones)",
                "Yeni ulusal güvenlik sistemi alımları CNSA 2.0 algoritmalarını desteklemeli (NSA satın alma kilometre taşları)",
            ),
            m(
                "2027-12-31",
                "Operating systems: support & prefer",
                "İşletim sistemleri: destekle ve tercih et",
            ),
            m(
                "2030-12-31",
                "Software/firmware signing and networking equipment: CNSA 2.0 exclusively",
                "Yazılım/firmware imzalama ve ağ ekipmanları: yalnızca CNSA 2.0",
            ),
            m(
                "2033-12-31",
                "Web browsers/servers, cloud services, operating systems, custom applications: exclusively",
                "Web tarayıcı/sunucuları, bulut hizmetleri, işletim sistemleri, özel uygulamalar: yalnızca CNSA 2.0",
            ),
            m(
                "2035-12-31",
                "All national security systems quantum-resistant (NSM-10)",
                "Tüm ulusal güvenlik sistemleri kuantuma dayanıklı (NSM-10)",
            ),
        ],
        references: &[
            "https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF",
        ],
        note_en: "CNSA 2.0 requires ML-KEM-1024, ML-DSA-87, LMS/XMSS (firmware), AES-256 and SHA-384/512.",
        note_tr: "CNSA 2.0; ML-KEM-1024, ML-DSA-87, LMS/XMSS (firmware), AES-256 ve SHA-384/512 gerektirir.",
    },
    Profile {
        id: "eu",
        name: "EU Coordinated PQC Roadmap (NIS CG, 2025)",
        region: "European Union",
        kex_deadline: "2030-12-31",
        signature_deadline: "2035-12-31",
        final_deadline: "2035-12-31",
        min_aes_bits: 128,
        min_hash_bits: 256,
        min_mlkem: 768,
        min_mldsa: 65,
        hybrid_required: false,
        milestones: &[
            m(
                "2026-12-31",
                "First steps: inventory (CBOM), risk analysis and national/organisational transition plans",
                "İlk adımlar: envanter (CBOM), risk analizi ve ulusal/kurumsal geçiş planları",
            ),
            m(
                "2030-12-31",
                "High-risk use cases and critical infrastructure migrated",
                "Yüksek riskli kullanım alanları ve kritik altyapı taşınmış olmalı",
            ),
            m(
                "2035-12-31",
                "Medium/low-risk systems migrated as far as feasible",
                "Orta/düşük riskli sistemler mümkün olduğunca taşınmış olmalı",
            ),
        ],
        references: &[
            "https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography",
        ],
        note_en: "EU Member States (NIS Cooperation Group, June 2025): start by end of 2026, high-risk by end of 2030, the rest by 2035. Hybrid schemes are recommended during the transition.",
        note_tr: "AB üye devletleri (NIS İşbirliği Grubu, Haziran 2025): 2026 sonuna kadar başla, yüksek riskliler 2030 sonuna, kalanlar 2035'e kadar. Geçiş döneminde hibrit şemalar önerilir.",
    },
    Profile {
        id: "us-federal",
        name: "US Federal (EO 14412, 2026)",
        region: "United States federal",
        kex_deadline: "2030-12-31",
        signature_deadline: "2031-12-31",
        final_deadline: "2035-12-31",
        min_aes_bits: 128,
        min_hash_bits: 256,
        min_mlkem: 768,
        min_mldsa: 65,
        hybrid_required: false,
        milestones: &[
            m(
                "2030-12-31",
                "HVAs & high-impact systems: PQC key establishment; contractors comply with PQC FIPS",
                "Yüksek değerli varlıklar ve yüksek etkili sistemler: PQC anahtar kurulumu; yükleniciler PQC FIPS'e uyar",
            ),
            m(
                "2031-12-31",
                "HVAs & high-impact systems: PQC digital signatures",
                "Yüksek değerli varlıklar ve yüksek etkili sistemler: PQC dijital imzalar",
            ),
            m(
                "2035-12-31",
                "All federal systems quantum-resistant (NSM-10)",
                "Tüm federal sistemler kuantuma dayanıklı (NSM-10)",
            ),
        ],
        references: &[
            "https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks",
        ],
        note_en: "Executive Order 14412 (June 2026) accelerates federal migration: key establishment by end of 2030, signatures by end of 2031.",
        note_tr: "14412 sayılı Başkanlık Kararnamesi (Haziran 2026) federal geçişi hızlandırır: anahtar kurulumu 2030 sonuna, imzalar 2031 sonuna kadar.",
    },
    Profile {
        id: "uk",
        name: "UK NCSC PQC migration timeline",
        region: "United Kingdom",
        kex_deadline: "2031-12-31",
        signature_deadline: "2035-12-31",
        final_deadline: "2035-12-31",
        min_aes_bits: 128,
        min_hash_bits: 256,
        min_mlkem: 768,
        min_mldsa: 65,
        hybrid_required: false,
        milestones: &[
            m(
                "2028-12-31",
                "Discovery complete, migration goals and initial plan defined",
                "Keşif tamamlanmış, geçiş hedefleri ve ilk plan tanımlanmış",
            ),
            m(
                "2031-12-31",
                "Highest-priority migration activities complete",
                "En yüksek öncelikli geçiş faaliyetleri tamamlanmış",
            ),
            m("2035-12-31", "Migration complete", "Geçiş tamamlanmış"),
        ],
        references: &["https://www.ncsc.gov.uk/guidance/pqc-migration-timelines"],
        note_en: "NCSC (March 2025): discovery by 2028, priority migrations by 2031, complete by 2035.",
        note_tr: "NCSC (Mart 2025): keşif 2028'e, öncelikli geçişler 2031'e, tamamlanma 2035'e kadar.",
    },
    Profile {
        id: "au",
        name: "Australia ASD ISM",
        region: "Australia",
        kex_deadline: "2030-12-31",
        signature_deadline: "2030-12-31",
        final_deadline: "2030-12-31",
        min_aes_bits: 256,
        min_hash_bits: 384,
        min_mlkem: 1024,
        min_mldsa: 87,
        hybrid_required: false,
        milestones: &[m(
            "2030-12-31",
            "Cease use of traditional asymmetric cryptography",
            "Geleneksel asimetrik kriptografinin kullanımına son ver",
        )],
        references: &[
            "https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism/cyber-security-guidelines/guidelines-cryptography",
        ],
        note_en: "ASD ISM: traditional asymmetric cryptography (RSA, ECDH, ECDSA) must not be used beyond 2030.",
        note_tr: "ASD ISM: geleneksel asimetrik kriptografi (RSA, ECDH, ECDSA) 2030'dan sonra kullanılmamalıdır.",
    },
    Profile {
        id: "ca",
        name: "Canada (CCCS) PQC roadmap",
        region: "Canada",
        kex_deadline: "2031-12-31",
        signature_deadline: "2035-12-31",
        final_deadline: "2035-12-31",
        min_aes_bits: 128,
        min_hash_bits: 256,
        min_mlkem: 768,
        min_mldsa: 65,
        hybrid_required: false,
        milestones: &[
            m(
                "2026-04-30",
                "Departmental PQC migration plans",
                "Kurum PQC geçiş planları",
            ),
            m(
                "2031-12-31",
                "High-priority systems migrated",
                "Yüksek öncelikli sistemler taşınmış",
            ),
            m(
                "2035-12-31",
                "Remaining systems migrated",
                "Kalan sistemler taşınmış",
            ),
        ],
        references: &[
            "https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001",
        ],
        note_en: "Government of Canada: high-priority systems by end of 2031, all systems by end of 2035.",
        note_tr: "Kanada Hükümeti: yüksek öncelikli sistemler 2031 sonuna, tüm sistemler 2035 sonuna kadar.",
    },
    Profile {
        id: "bsi",
        name: "BSI TR-02102-1 (2026-01)",
        region: "Germany",
        kex_deadline: "2031-12-31",
        signature_deadline: "2035-12-31",
        final_deadline: "2035-12-31",
        min_aes_bits: 128,
        min_hash_bits: 256,
        min_mlkem: 768,
        min_mldsa: 65,
        hybrid_required: true,
        milestones: &[
            m(
                "2030-12-31",
                "EU roadmap: high-risk use cases migrated (BSI co-signed the NIS CG roadmap)",
                "AB yol haritası: yüksek riskli kullanım alanları taşınmış (BSI, NIS CG yol haritasını imzaladı)",
            ),
            m(
                "2031-12-31",
                "Classical key agreement on its own no longer recommended: only in hybrid with ML-KEM-768/1024",
                "Klasik anahtar anlaşması tek başına artık önerilmez: yalnızca ML-KEM-768/1024 ile hibrit",
            ),
            m(
                "2035-12-31",
                "Classical signatures on their own no longer recommended",
                "Klasik imzalar tek başına artık önerilmez",
            ),
        ],
        references: &[
            "https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html",
        ],
        note_en: "BSI TR-02102-1 (2026-01): post-quantum key establishment only as a hybrid with a classical scheme (ML-KEM-768 or ML-KEM-1024, e.g. X25519MLKEM768 / SecP384r1MLKEM1024 in TLS); stand-alone classical key agreement is recommended until the end of 2031, classical signatures until the end of 2035. Hash-based signatures (LMS/XMSS, SLH-DSA) may be used alone.",
        note_tr: "BSI TR-02102-1 (2026-01): post-kuantum anahtar kurulumu yalnızca klasik bir şemayla hibrit olarak (ML-KEM-768 veya ML-KEM-1024; TLS'te ör. X25519MLKEM768 / SecP384r1MLKEM1024); tek başına klasik anahtar anlaşması 2031 sonuna, klasik imzalar 2035 sonuna kadar önerilir. Hash tabanlı imzalar (LMS/XMSS, SLH-DSA) tek başına kullanılabilir.",
    },
    Profile {
        id: "anssi",
        name: "ANSSI (France) — hybrid mandatory",
        region: "France",
        kex_deadline: "2030-12-31",
        signature_deadline: "2030-12-31",
        final_deadline: "2030-12-31",
        min_aes_bits: 128,
        min_hash_bits: 256,
        min_mlkem: 768,
        min_mldsa: 65,
        hybrid_required: true,
        milestones: &[
            m(
                "2027-01-01",
                "Quantum threat part of ANSSI qualification requirements for the most critical products",
                "Kuantum tehdidi en kritik ürünler için ANSSI nitelendirme gerekliliklerinin parçası",
            ),
            m(
                "2028-01-01",
                "Quantum threat part of qualification requirements for the other products concerned",
                "Kuantum tehdidi ilgili diğer ürünler için nitelendirme gerekliliklerinin parçası",
            ),
            m(
                "2030-12-31",
                "Sensitive systems migrated; no new products without post-quantum mechanisms after this date",
                "Hassas sistemler taşınmış; bu tarihten sonra post-kuantum mekanizması olmayan ürün devreye alınmaz",
            ),
        ],
        references: &[
            "https://cyber.gouv.fr/cryptographie-post-quantique-faq",
            "https://cyber.gouv.fr/sites/default/files/document/follow_up_position_paper_on_post_quantum_cryptography.pdf",
        ],
        note_en: "ANSSI requires post-quantum algorithms to be hybridised with a classical one wherever they are deployed (mandatory in the regulated scope); only hash-based signatures may be used alone. Its December 2026 notice keeps the end of 2030 as the deadline for sensitive systems.",
        note_tr: "ANSSI, post-kuantum algoritmaların kullanıldığı her yerde klasik bir algoritmayla hibrit olmasını şart koşar (düzenlemeye tabi kapsamda zorunlu); yalnızca hash tabanlı imzalar tek başına kullanılabilir. Aralık 2026 duyurusu hassas sistemler için son tarihi 2030 sonu olarak korur.",
    },
    Profile {
        id: "pci",
        name: "PCI DSS v4.0.1 / financial sector",
        region: "Payment card industry / finance",
        kex_deadline: "2030-12-31",
        signature_deadline: "2035-12-31",
        final_deadline: "2035-12-31",
        min_aes_bits: 128,
        min_hash_bits: 256,
        min_mlkem: 768,
        min_mldsa: 65,
        hybrid_required: false,
        milestones: &[
            m(
                "2025-03-31",
                "Requirement 12.3.3 in force: documented inventory of cipher suites and protocols, reviewed at least every 12 months, with a plan for anticipated changes",
                "Gereklilik 12.3.3 yürürlükte: şifre takımları ve protokollerin belgelenmiş envanteri, en az 12 ayda bir gözden geçirilir ve beklenen değişiklikler için plan yapılır",
            ),
            m(
                "2030-12-31",
                "Harvest-now-decrypt-later exposed key exchange (cardholder data in transit) migrated — NIST IR 8547 deprecation",
                "Şimdi topla-sonra çöz riskine açık anahtar değişimi (aktarılan kart sahibi verisi) taşınmış — NIST IR 8547 kullanımdan kaldırma",
            ),
            m(
                "2035-12-31",
                "Quantum-vulnerable algorithms disallowed (NIST IR 8547)",
                "Kuantuma karşı savunmasız algoritmalar yasak (NIST IR 8547)",
            ),
        ],
        references: &[
            "https://www.pcisecuritystandards.org/document_library/",
            "https://csrc.nist.gov/pubs/ir/8547/final",
        ],
        note_en: "PCI DSS sets no post-quantum deadline of its own: it requires \"strong cryptography\" per industry standards and, in requirement 12.3.3, a yearly reviewed cryptographic inventory with a response plan. This profile applies the NIST IR 8547 dates to that inventory; card data in transit is treated as harvest-now-decrypt-later exposed.",
        note_tr: "PCI DSS'in kendine ait bir post-kuantum son tarihi yoktur: sektör standartlarına göre \"güçlü kriptografi\" ve 12.3.3 gerekliliğinde yılda bir gözden geçirilen, müdahale planı olan bir kriptografik envanter ister. Bu profil NIST IR 8547 tarihlerini bu envantere uygular; aktarılan kart verisi şimdi topla-sonra çöz riskine açık kabul edilir.",
    },
    Profile {
        id: "tr",
        name: "Türkiye (recommended, EU-aligned)",
        region: "Türkiye",
        kex_deadline: "2030-12-31",
        signature_deadline: "2035-12-31",
        final_deadline: "2035-12-31",
        min_aes_bits: 128,
        min_hash_bits: 256,
        min_mlkem: 768,
        min_mldsa: 65,
        hybrid_required: false,
        milestones: &[
            m(
                "2026-12-31",
                "Recommended: cryptographic inventory and transition plan (EU-aligned)",
                "Önerilen: kriptografik envanter ve geçiş planı (AB ile uyumlu)",
            ),
            m(
                "2030-12-31",
                "Recommended: critical / HNDL-exposed systems migrated",
                "Önerilen: kritik / şimdi-topla-sonra-çöz riskine açık sistemler taşınmış",
            ),
            m(
                "2035-12-31",
                "Recommended: migration complete",
                "Önerilen: geçiş tamamlanmış",
            ),
        ],
        references: &[
            "https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography",
        ],
        note_en: "Türkiye has no binding PQC timeline yet (the 2026-2028 Medium Term Programme mentions PQC preparation). This profile follows the EU roadmap, which is relevant for companies serving EU customers.",
        note_tr: "Türkiye'de henüz bağlayıcı bir PQC takvimi yok (2026-2028 Orta Vadeli Program'da PQC hazırlığından söz ediliyor). Bu profil, AB müşterilerine hizmet veren şirketler için de geçerli olan AB yol haritasını izler.",
    },
];

/// Id of the profile defined in `[risk.custom_profile]`.
pub const CUSTOM_ID: &str = "custom";

/// A profile defined in the configuration (`[risk.custom_profile]`). Every field
/// left out is taken from `base` (default `nist`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CustomProfile {
    /// Built-in profile the unset fields come from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Deadline for quantum-vulnerable key establishment (YYYY-MM-DD).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kex_deadline: Option<String>,
    /// Deadline for quantum-vulnerable signatures (YYYY-MM-DD).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_deadline: Option<String>,
    /// Date by which everything quantum-vulnerable must be gone (YYYY-MM-DD).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_deadline: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_aes_bits: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_hash_bits: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_mlkem: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_mldsa: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hybrid_required: Option<bool>,
}

fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

impl CustomProfile {
    /// Builds the profile, checking dates and parameter sets.
    pub fn build(&self) -> anyhow::Result<Profile> {
        use anyhow::{bail, ensure};
        let base_id = self.base.as_deref().unwrap_or("nist");
        let Some(base) = PROFILES
            .iter()
            .find(|p| p.id == base_id.trim().to_ascii_lowercase())
        else {
            bail!(
                "[risk.custom_profile] base: unknown profile '{base_id}' (available: {})",
                PROFILES.iter().map(|p| p.id).collect::<Vec<_>>().join(", ")
            );
        };
        let fmt = time::macros::format_description!("[year]-[month]-[day]");
        let check_date = |field: &str, v: Option<&str>| -> anyhow::Result<()> {
            if let Some(d) = v {
                time::Date::parse(d.trim(), &fmt).map_err(|_| {
                    anyhow::anyhow!("[risk.custom_profile] {field}: '{d}' is not a YYYY-MM-DD date")
                })?;
            }
            Ok(())
        };
        check_date("kex_deadline", self.kex_deadline.as_deref())?;
        check_date("signature_deadline", self.signature_deadline.as_deref())?;
        check_date("final_deadline", self.final_deadline.as_deref())?;
        let kex_s = self
            .kex_deadline
            .as_deref()
            .map(str::trim)
            .unwrap_or(base.kex_deadline);
        let sig_s = self
            .signature_deadline
            .as_deref()
            .map(str::trim)
            .unwrap_or(base.signature_deadline);
        let fin_s = self
            .final_deadline
            .as_deref()
            .map(str::trim)
            .unwrap_or(base.final_deadline);
        ensure!(
            kex_s <= fin_s && sig_s <= fin_s,
            "[risk.custom_profile] final_deadline ({fin_s}) must not be earlier than kex_deadline ({kex_s}) or signature_deadline ({sig_s})"
        );
        let pick =
            |field: &str, v: Option<u32>, dflt: u32, allowed: &[u32]| -> anyhow::Result<u32> {
                let v = v.unwrap_or(dflt);
                ensure!(
                    allowed.contains(&v),
                    "[risk.custom_profile] {field} = {v}: expected one of {allowed:?}"
                );
                Ok(v)
            };
        let min_aes_bits = pick(
            "min_aes_bits",
            self.min_aes_bits,
            base.min_aes_bits,
            &[128, 192, 256],
        )?;
        let min_hash_bits = pick(
            "min_hash_bits",
            self.min_hash_bits,
            base.min_hash_bits,
            &[224, 256, 384, 512],
        )?;
        let min_mlkem = pick(
            "min_mlkem",
            self.min_mlkem,
            base.min_mlkem,
            &[512, 768, 1024],
        )?;
        let min_mldsa = pick("min_mldsa", self.min_mldsa, base.min_mldsa, &[44, 65, 87])?;
        let base_name = base.name;
        let kex = match self.kex_deadline.as_deref() {
            Some(d) => leak(d.trim().to_string()),
            None => base.kex_deadline,
        };
        let sig = match self.signature_deadline.as_deref() {
            Some(d) => leak(d.trim().to_string()),
            None => base.signature_deadline,
        };
        let fin = match self.final_deadline.as_deref() {
            Some(d) => leak(d.trim().to_string()),
            None => base.final_deadline,
        };
        Ok(Profile {
            id: CUSTOM_ID,
            name: leak(
                self.name
                    .clone()
                    .filter(|n| !n.trim().is_empty())
                    .unwrap_or_else(|| format!("Custom ({base_name})")),
            ),
            region: base.region,
            kex_deadline: kex,
            signature_deadline: sig,
            final_deadline: fin,
            min_aes_bits,
            min_hash_bits,
            min_mlkem,
            min_mldsa,
            hybrid_required: self.hybrid_required.unwrap_or(base.hybrid_required),
            milestones: &[],
            references: base.references,
            note_en: "Custom profile from [risk.custom_profile] in .pqtools.toml.",
            note_tr: ".pqtools.toml içindeki [risk.custom_profile] ile tanımlanan özel profil.",
        })
    }
}

/// The registered custom profile and the definition it was built from.
static CUSTOM: Mutex<Option<(CustomProfile, &'static Profile)>> = Mutex::new(None);

/// Registers `[risk.custom_profile]` so `get("custom")` finds it. Registering the
/// same definition again returns the profile built the first time.
pub fn register_custom(def: &CustomProfile) -> anyhow::Result<&'static Profile> {
    let mut slot = CUSTOM.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((d, p)) = slot.as_ref()
        && d == def
    {
        return Ok(p);
    }
    let p: &'static Profile = Box::leak(Box::new(def.build()?));
    *slot = Some((def.clone(), p));
    Ok(p)
}

/// The custom profile registered in this process, if any.
pub fn custom() -> Option<&'static Profile> {
    CUSTOM
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|(_, p)| *p)
}

pub fn get(id: &str) -> Option<&'static Profile> {
    let id = id.trim().to_ascii_lowercase();
    if id == CUSTOM_ID {
        return custom();
    }
    PROFILES.iter().find(|p| p.id == id)
}

pub fn ids() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = PROFILES.iter().map(|p| p.id).collect();
    v.push(CUSTOM_ID);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_have_valid_dates() {
        let fmt = time::macros::format_description!("[year]-[month]-[day]");
        for p in PROFILES {
            for d in [p.kex_deadline, p.signature_deadline, p.final_deadline] {
                time::Date::parse(d, &fmt).unwrap_or_else(|_| panic!("{}: bad date {d}", p.id));
            }
            for ms in p.milestones {
                time::Date::parse(ms.date, &fmt).unwrap();
            }
            assert!(p.kex_deadline <= p.final_deadline);
        }
        assert!(get("CNSA2").is_some());
        assert!(get("nope").is_none());
        for id in ["bsi", "anssi", "pci"] {
            assert!(get(id).is_some(), "{id}");
        }
        assert!(get("bsi").unwrap().hybrid_required);
        assert!(get("anssi").unwrap().hybrid_required);
        assert!(!get("pci").unwrap().hybrid_required);
    }

    #[test]
    fn custom_profile_inherits_and_validates() {
        let def = CustomProfile {
            base: Some("cnsa2".into()),
            name: Some("Acme Bank 2029".into()),
            kex_deadline: Some("2029-06-30".into()),
            min_mlkem: Some(768),
            ..Default::default()
        };
        let p = def.build().unwrap();
        assert_eq!(p.id, CUSTOM_ID);
        assert_eq!(p.name, "Acme Bank 2029");
        assert_eq!(p.kex_deadline, "2029-06-30");
        assert_eq!(p.signature_deadline, "2030-12-31", "from cnsa2");
        assert_eq!(p.min_aes_bits, 256, "from cnsa2");
        assert_eq!(p.min_mlkem, 768);
        let bad = |d: CustomProfile| d.build().unwrap_err().to_string();
        assert!(
            bad(CustomProfile {
                kex_deadline: Some("2029-13-01".into()),
                ..Default::default()
            })
            .contains("kex_deadline")
        );
        assert!(
            bad(CustomProfile {
                min_mlkem: Some(700),
                ..Default::default()
            })
            .contains("min_mlkem")
        );
        assert!(
            bad(CustomProfile {
                base: Some("nope".into()),
                ..Default::default()
            })
            .contains("base")
        );
        assert!(
            bad(CustomProfile {
                final_deadline: Some("2029-01-01".into()),
                ..Default::default()
            })
            .contains("final_deadline")
        );
        let reg = register_custom(&def).unwrap();
        assert!(std::ptr::eq(reg, register_custom(&def).unwrap()));
        assert_eq!(get("custom").unwrap().name, "Acme Bank 2029");
    }
}
