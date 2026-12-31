//! Catalogs, which sign many files at once: a signed list with the hash of each file. Windows signs most of its drivers
//! this way, so a copy at another place is only known by its hash.

use super::*;

const LIST: &[u8] = &[0x2b, 6, 1, 4, 1, 0x82, 0x37, 10, 1];

/// Hashes of a file as catalogs list them, the usual one first.
pub struct Sums([(Hash, Vec<u8>); 2]);

impl Sums {
    pub fn of(d: &[u8]) -> Option<Sums> {
        let signed = match Parts::of(d) {
            Some(p) => p.signed,
            None => unsigned(d)?,
        };
        Some(Sums([Hash::Sha256, Hash::Sha1].map(|h| (h, h.of(&signed)))))
    }

    pub fn each(&self) -> impl Iterator<Item = &[u8]> {
        self.0.iter().map(|s| &s.1[..])
    }
}

/// What a signature would cover in a file without one.
fn unsigned(d: &[u8]) -> Option<[&[u8]; 4]> {
    let word = |at: usize| Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?) as usize);
    let optional = word(0x3c)? + 24;
    let first = optional + if d.get(optional..optional + 2)? == [0x0b, 2] { 112 } else { 96 };
    let (sum, entry) = (optional + 64, first + 4 * 8);
    if word(first - 4)? < 5 || word(entry)? != 0 || word(entry + 4)? != 0 {
        return None;
    }
    Some([d.get(..sum)?, d.get(sum + 4..entry)?, d.get(entry + 8..)?, &[]])
}

fn sum_in(member: &[u8]) -> Option<(Hash, &[u8])> {
    let mut content = Der(attribute(member, INDIRECT)?).seq()?;
    content.seq()?;
    let mut d = content.seq()?;
    Some((Hash::named(d.seq()?.want(6)?)?, d.want(4)?))
}

fn has(list: &[u8], sums: &Sums) -> bool {
    let mut parts = Der(list);
    while let Some(p) = parts.next() {
        // the members are the only sequence whose items are sequences that begin with an octet string
        let mut members = Der(if p.tag == 0x30 { p.body } else { &[] });
        while let Some(mut one) = members.seq() {
            if one.want(4).is_none() {
                break;
            }
            let sum = one.want(0x31).and_then(sum_in);
            if sum.is_some_and(|(h, v)| sums.0.iter().any(|s| s.0 == h && s.1 == v)) {
                return true;
            }
        }
    }
    false
}

/// Signer and root of a catalog, if it lists the file and the kernel trusts it.
pub fn listed(catalog: &[u8], sums: &Sums, roots: &Roots) -> Option<(String, String)> {
    let m = Message::read(catalog).filter(|m| m.kind == LIST)?;
    let i = m.certs.iter().position(|c| c.issuer == m.issuer && c.serial == m.serial)?;
    let c = &m.certs[i];
    if !has(m.content, sums) || !c.signs_code || m.holds(c) != Some(true) {
        return None;
    }
    match m.chain(i, roots) {
        End::Root(root) => Some((called(c.subject), called(root))),
        _ => None,
    }
}

#[cfg(test)]
pub(in crate::kernel::load) mod tests {
    use super::*;
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use p256::ecdsa::SigningKey;

    const SHA256: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1];
    const EC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
    const ROOT: u8 = 3;
    const MAKER: u8 = 5;
    const SUM: usize = 0x80 + 24 + 64;

    fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let body = parts.concat();
        let n = body.len();
        let head = if n < 128 { vec![tag, n as u8] } else { vec![tag, 0x82, (n >> 8) as u8, n as u8] };
        [head, body].concat()
    }

    fn seq(parts: &[&[u8]]) -> Vec<u8> {
        tlv(0x30, parts)
    }

    fn oid(b: &[u8]) -> Vec<u8> {
        tlv(6, &[b])
    }

    fn name(n: &str) -> Vec<u8> {
        seq(&[&tlv(0x31, &[&seq(&[&oid(&[0x55, 4, 3]), &tlv(0x0c, &[n.as_bytes()])])])])
    }

    fn key(n: u8) -> SigningKey {
        SigningKey::from_slice(&[n; 32]).unwrap()
    }

    fn public(n: u8) -> Vec<u8> {
        let point = key(n).verifying_key().to_sec1_point(false).as_bytes().to_vec();
        seq(&[&seq(&[&oid(EC), &oid(P256)]), &tlv(3, &[&[0], &point])])
    }

    fn signs(by: u8, d: &[u8]) -> Vec<u8> {
        let sum = Sha256::digest(d);
        let sig: Signature = key(by).sign_prehash(&sum).unwrap();
        sig.to_der().as_bytes().to_vec()
    }

    fn certificate(by: u8) -> Vec<u8> {
        let how = seq(&[&oid(EC_SHA256)]);
        let uses = seq(&[&oid(&[0x55, 0x1d, 37]), &tlv(4, &[&seq(&[&oid(FOR_CODE[2])])])]);
        let days = seq(&[&tlv(0x17, &[b"200101000000Z"]), &tlv(0x17, &[b"300101000000Z"])]);
        let body = seq(&[
            &tlv(0xa0, &[&[2, 1, 2]]),
            &[2, 1, 7],
            &how,
            &name("Kernel Root"),
            &days,
            &name("Maker"),
            &public(MAKER),
            &tlv(0xa3, &[&seq(&[&uses])]),
        ]);
        seq(&[&body, &how, &tlv(3, &[&[0], &signs(by, &body)])])
    }

    /// A catalog with this file and another one. `by` certified its signer.
    fn signed(file: &[u8], by: u8) -> Vec<u8> {
        let hash = seq(&[&oid(SHA256), &[5, 0]]);
        let member = |sum: &[u8]| {
            let data = seq(&[&seq(&[&oid(&[0x2b, 6])]), &seq(&[&hash, &tlv(4, &[sum])])]);
            seq(&[&tlv(4, &[sum]), &tlv(0x31, &[&seq(&[&oid(INDIRECT), &tlv(0x31, &[&data])])])])
        };
        let list = [
            seq(&[&oid(&[0x2b, 6, 1])]),
            tlv(4, &[&[1; 16]]),
            tlv(0x17, &[b"260101000000Z"]),
            seq(&[&oid(&[0x2b, 6, 2]), &[5, 0]]),
            seq(&[&member(&[9; 32]), &member(&Sha256::digest(covered(file)))]),
        ]
        .concat();
        let field = |id: &[u8], value: &[u8]| seq(&[&oid(id), &tlv(0x31, &[value])]);
        let fields = [field(CONTENT_TYPE, &oid(LIST)), field(DIGEST, &tlv(4, &[&Sha256::digest(&list)]))].concat();
        let signer = seq(&[
            &[2, 1, 1],
            &seq(&[&name("Kernel Root"), &[2, 1, 7]]),
            &hash,
            &tlv(0xa0, &[&fields]),
            &seq(&[&oid(EC_SHA256)]),
            &tlv(4, &[&signs(MAKER, &tlv(0x31, &[&fields]))]),
        ]);
        let inner = seq(&[&oid(LIST), &tlv(0xa0, &[&seq(&[&list])])]);
        let all =
            seq(&[&[2, 1, 1], &tlv(0x31, &[&hash]), &inner, &tlv(0xa0, &[&certificate(by)]), &tlv(0x31, &[&signer])]);
        seq(&[&oid(SIGNED), &tlv(0xa0, &[&all])])
    }

    fn covered(d: &[u8]) -> Vec<u8> {
        let entry = 0x80 + 24 + 112 + 32;
        [&d[..SUM], &d[SUM + 4..entry], &d[entry + 8..]].concat()
    }

    pub(in crate::kernel::load) fn plain() -> Vec<u8> {
        let mut d = vec![7; 0x400];
        for (at, v) in [(0x3c, 0x80u32), (0x98, 0x20b), (0x98 + 108, 16), (0x98 + 144, 0), (0x98 + 148, 0)] {
            d[at..at + 4].copy_from_slice(&v.to_le_bytes())
        }
        d
    }

    pub(in crate::kernel::load) fn library() -> Roots {
        Roots::read(Arc::new([public(ROOT), vec![0; 40]].concat()))
    }

    pub(in crate::kernel::load) fn catalog(file: &[u8]) -> Vec<u8> {
        signed(file, ROOT)
    }

    #[test]
    fn a_file_is_known_by_its_hash_in_a_trusted_catalog() {
        let (d, roots) = (plain(), library());
        let known = |d: &[u8], c: &[u8]| listed(c, &Sums::of(d).unwrap(), &roots);
        let good = Some(("Maker".to_string(), "Kernel Root".to_string()));
        let c = catalog(&d);
        assert_eq!(known(&d, &c), good);
        assert_eq!(known(&d, &signed(&d, MAKER)), None);
        // the checksum in the header is not covered
        let mut other = d.clone();
        other[SUM] ^= 1;
        assert_eq!(known(&other, &c), good);
        other[0x300] ^= 1;
        assert_eq!(known(&other, &c), None);
        // the list is signed as a whole, so no hash can be added
        let mut more = c.clone();
        let at = more.windows(32).rposition(|w| w == [9; 32]).unwrap();
        more[at..at + 32].copy_from_slice(&Sha256::digest(covered(&other)));
        assert_eq!(known(&other, &more), None);
        for n in (0..c.len()).step_by(37) {
            assert_eq!(known(&d, &c[..n]), None, "{n}")
        }
    }
}
