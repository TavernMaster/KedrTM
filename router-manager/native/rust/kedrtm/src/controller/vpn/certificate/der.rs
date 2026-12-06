use rustls::pki_types::CertificateDer;

const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];

fn take<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let [actual, first, body @ ..] = *input else {
        return None;
    };
    if *actual != tag {
        return None;
    }
    let (length, body) = if *first < 128 {
        (usize::from(*first), body)
    } else {
        let count = usize::from(*first & 0x7f);
        // The caller already bounds the whole upload to 32 KiB.
        if !(1..=2).contains(&count) {
            return None;
        }
        let (length, body) = body.split_at_checked(count)?;
        (length.iter().fold(0, |result, byte| result * 256 + usize::from(*byte)), body)
    };
    let (value, rest) = body.split_at_checked(length)?;
    *input = rest;
    Some(value)
}

fn signed_data(mut envelope: &[u8]) -> Option<Vec<CertificateDer<'static>>> {
    if take(&mut envelope, 0x06)? != SIGNED_DATA {
        return None;
    }
    let mut wrapper = take(&mut envelope, 0xa0)?;
    let mut data = take(&mut wrapper, 0x30)?;
    take(&mut data, 0x02)?; // version
    take(&mut data, 0x31)?; // digest algorithms
    take(&mut data, 0x30)?; // encapsulated content
    let mut bag = take(&mut data, 0xa0)?;
    let mut certificates = Vec::new();
    while !bag.is_empty() {
        let before = bag;
        take(&mut bag, 0x30)?;
        certificates.push(CertificateDer::from(before[..before.len() - bag.len()].to_vec()));
    }
    Some(certificates)
}

pub(super) fn certificates(mut input: &[u8]) -> Option<Vec<CertificateDer<'static>>> {
    let mut certificates = Vec::new();
    while !input.is_empty() {
        let before = input;
        let certificate = take(&mut input, 0x30)?;
        if certificate.starts_with(&[0x06]) {
            certificates.extend(signed_data(certificate)?);
        } else {
            certificates.push(CertificateDer::from(before[..before.len() - input.len()].to_vec()));
        }
    }
    Some(certificates)
}
