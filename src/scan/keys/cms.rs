//! PKCS#7 / CMS `SignedData`: certificate chains (.p7b, .p7c, PEM `PKCS7`)
//! and signer algorithms (detached signatures, JAR signature blocks).

use super::*;

const SIGNED_DATA: &str = "1.2.840.113549.1.7.2";

/// Certificates and signer algorithms of a `ContentInfo` holding `SignedData`.
pub(super) struct SignedData<'a> {
    /// Complete DER encodings of the embedded certificates.
    pub certs: Vec<&'a [u8]>,
    /// (digest algorithm OID, signature algorithm OID) per `SignerInfo`.
    pub signers: Vec<(Option<String>, Option<String>)>,
}

pub(super) fn signed_data(data: &[u8]) -> Option<SignedData<'_>> {
    let (ci, _) = der::read(data)?;
    if ci.tag != SEQUENCE {
        return None;
    }
    let ch = der::children(ci.value);
    let oid = ch
        .first()
        .filter(|t| t.tag == OID)
        .and_then(|t| der::oid_string(t.value))?;
    if oid != SIGNED_DATA {
        return None;
    }
    let (sd, _) = der::read(ch.get(1).filter(|t| t.tag == 0xa0)?.value)?;
    if sd.tag != SEQUENCE {
        return None;
    }
    // SignedData: version, digestAlgorithms, encapContentInfo,
    // [0] certificates OPTIONAL, [1] crls OPTIONAL, signerInfos.
    let parts = der::children(sd.value);
    if parts.len() < 4 {
        return None;
    }
    let certs = parts[3..]
        .iter()
        .find(|t| t.tag == 0xa0)
        .map(|t| {
            der::children_raw(t.value)
                .into_iter()
                .filter(|(t, _)| t.tag == SEQUENCE)
                .map(|(_, raw)| raw)
                .collect()
        })
        .unwrap_or_default();
    let mut signers = Vec::new();
    if let Some(set) = parts.last().filter(|t| t.tag == 0x31) {
        for si in der::children(set.value) {
            // SignerInfo: version, sid, digestAlgorithm, [0] signedAttrs OPTIONAL,
            // signatureAlgorithm, signature, ...
            let f = der::children(si.value);
            let digest = f.get(2).and_then(der::algorithm_identifier).map(|(o, _)| o);
            let signature = f
                .iter()
                .skip(3)
                .find(|t| t.tag == SEQUENCE)
                .and_then(der::algorithm_identifier)
                .map(|(o, _)| o);
            signers.push((digest, signature));
        }
    }
    Some(SignedData { certs, signers })
}

/// Signature algorithm (and hash) of a signer, from its OIDs.
fn signer_algorithms(
    digest: Option<&str>,
    signature: Option<&str>,
) -> (Option<AlgorithmRef>, Option<AlgorithmRef>) {
    let k = kb();
    let sig = signature.and_then(oids::lookup);
    let alg = sig.map(|i| {
        let id = match i.algorithm {
            "ecc" => "ecdsa",
            a => a,
        };
        k.algorithm_ref(id, i.param, None)
    });
    let alg = alg.or_else(|| {
        signature
            .filter(|o| oids::is_composite_mldsa(o))
            .map(|_| k.algorithm_ref("composite-ml-dsa", None, None))
    });
    let hash = sig
        .and_then(|i| i.hash)
        .map(|h| {
            let (id, p) = oids::hash_ref(h);
            k.algorithm_ref(id, p.as_deref(), None)
        })
        .or_else(|| {
            digest
                .and_then(oids::lookup)
                .map(|i| k.algorithm_ref(i.algorithm, i.param, None))
        });
    (alg, hash)
}

/// Findings and assets for a PKCS#7 / CMS blob; `false` if it is not `SignedData`.
pub(super) fn emit(em: &mut Emitter<'_>, data: &[u8], format: &str, loc: Location) -> bool {
    let Some(sd) = signed_data(data) else {
        return false;
    };
    for c in &sd.certs {
        em.certificate(c, format, loc.clone());
    }
    for (digest, signature) in &sd.signers {
        let (alg, hash) = signer_algorithms(digest.as_deref(), signature.as_deref());
        let Some(alg) = alg else { continue };
        let mut d = em.draft(
            "cms.signer",
            Category::Certificate,
            alg,
            Operation::Sign,
            loc.clone(),
        );
        d.primitive = Some(Primitive::Signature);
        d.context.insert("format".into(), format.into());
        if let Some(h) = hash
            && matches!(
                kb().classify(&h).status,
                QuantumStatus::Broken | QuantumStatus::Weak
            )
        {
            let mut hd = d.clone();
            hd.rule_id = "cms.signer#hash".into();
            hd.algorithm = h;
            hd.operation = Operation::Digest;
            hd.primitive = Some(Primitive::Hash);
            em.push(hd);
        }
        em.push(d);
    }
    true
}
