//! Compliance profiles: regulatory migration timelines and strength requirements.

use crate::i18n::Lang;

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

pub fn get(id: &str) -> Option<&'static Profile> {
    let id = id.trim().to_ascii_lowercase();
    PROFILES.iter().find(|p| p.id == id)
}

pub fn ids() -> Vec<&'static str> {
    PROFILES.iter().map(|p| p.id).collect()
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
    }
}
